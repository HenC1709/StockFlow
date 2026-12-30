using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Domain.Entities;
using TiendaBodegas.Domain.Interfaces;

namespace TiendaBodegas.Application.Services;

/// <summary>
/// Server-trusted authenticated actor descriptor passed exclusively by host authentication middleware/scopes
/// to initialize a <see cref="RemoteRequestAuthService"/> instance. Never populated from client-supplied claims.
/// </summary>
public sealed record ServerValidatedSessionActor(
    Guid UserGuid,
    string PasswordHashFingerprint,
    string? SessionId = null,
    long PersistedSecurityVersion = 0);

/// <summary>
/// Scoped per-request <see cref="IAuthService"/> implementation for remote LAN operations.
/// Maintains strict object-level identity isolation per DI scope without touching local WPF
/// <see cref="AuthManager"/> state or relying on global <c>AsyncLocal</c> overrides.
/// </summary>
public sealed class RemoteRequestAuthService : IAuthService
{
    private const string LocalOnlyErrorMessage =
        "Esta operación de sesión local de escritorio no está permitida en un contexto de solicitud remota.";

    private readonly IUserRepository _users;
    private readonly ISessionRevocationSink? _revocationSink;
    private readonly IUserSecurityVersionStore? _securityVersionStore;

    private Guid _boundUserGuid;
    private string _boundPasswordHashFingerprint = string.Empty;
    private string? _boundSessionId;
    private long _boundPersistedSecurityVersion;
    private User? _currentUser;

    public RemoteRequestAuthService(
        IUserRepository users,
        ISessionRevocationSink? revocationSink = null,
        IUserSecurityVersionStore? securityVersionStore = null)
    {
        _users = users ?? throw new ArgumentNullException(nameof(users));
        _revocationSink = revocationSink;
        _securityVersionStore = securityVersionStore;
    }

    /// <summary>Gets whether this scoped instance has been initialized with a server-validated actor.</summary>
    public bool IsInitialized => _boundUserGuid != Guid.Empty;

    /// <summary>Gets the server session identifier bound to this request scope, if any.</summary>
    public string? BoundSessionId => _boundSessionId;

    /// <inheritdoc />
    public event Action<User?>? CurrentUserChanged
    {
        add => throw new NotSupportedException(LocalOnlyErrorMessage);
        remove => throw new NotSupportedException(LocalOnlyErrorMessage);
    }

    /// <inheritdoc />
    public User? CurrentUser => _currentUser;

    /// <summary>
    /// Initializes this scoped instance once from a server-trusted authenticated session actor,
    /// loading the authoritative <see cref="User"/> (including current Role and IsOwner) from persistence.
    /// </summary>
    public User InitializeFromValidatedSession(ServerValidatedSessionActor actor)
    {
        ArgumentNullException.ThrowIfNull(actor);

        if (actor.UserGuid == Guid.Empty)
            throw new ArgumentException("El identificador UserGuid autenticado por el servidor es obligatorio.", nameof(actor));

        if (string.IsNullOrWhiteSpace(actor.PasswordHashFingerprint))
            throw new ArgumentException("La huella de credenciales de la sesión es obligatoria.", nameof(actor));

        if (_boundUserGuid != Guid.Empty)
            throw new InvalidOperationException("La identidad de este ámbito remoto ya fue inicializada y no puede reasignarse.");

        var persisted = _users.GetByGuid(actor.UserGuid);
        ValidatePersistedActor(persisted, actor.UserGuid, actor.PasswordHashFingerprint, actor.SessionId, actor.PersistedSecurityVersion);

        _boundUserGuid = actor.UserGuid;
        _boundPasswordHashFingerprint = actor.PasswordHashFingerprint;
        _boundSessionId = actor.SessionId;
        _boundPersistedSecurityVersion = actor.PersistedSecurityVersion;
        _currentUser = persisted;
        return persisted!;
    }

    /// <inheritdoc />
    public bool HasAnyUser() => _users.GetAll().Any();

    /// <inheritdoc />
    public bool RevalidateCurrentSession()
    {
        if (_boundUserGuid == Guid.Empty)
            return false;

        try
        {
            return EnsureActiveSessionUser() != null;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    /// <inheritdoc />
    public User? EnsureActiveSessionUser()
    {
        if (_boundUserGuid == Guid.Empty)
            return null;

        var persisted = _users.GetByGuid(_boundUserGuid);
        try
        {
            ValidatePersistedActor(persisted, _boundUserGuid, _boundPasswordHashFingerprint, _boundSessionId, _boundPersistedSecurityVersion);
        }
        catch
        {
            _currentUser = null;
            throw;
        }

        _currentUser = persisted;
        return persisted;
    }

    /// <inheritdoc />
    public User RegisterInitialAdministrator(string username, string displayName, string password) =>
        throw new NotSupportedException(LocalOnlyErrorMessage);

    /// <inheritdoc />
    public User Login(string username, string password) =>
        throw new NotSupportedException(LocalOnlyErrorMessage);

    /// <inheritdoc />
    public void Logout() =>
        throw new NotSupportedException(LocalOnlyErrorMessage);

    /// <inheritdoc />
    public string? GetRememberedUsername() =>
        throw new NotSupportedException(LocalOnlyErrorMessage);

    /// <inheritdoc />
    public void SetRememberedUsername(string? username) =>
        throw new NotSupportedException(LocalOnlyErrorMessage);

    /// <inheritdoc />
    public string? ConsumePendingRecoveryKey() =>
        throw new NotSupportedException(LocalOnlyErrorMessage);

    /// <inheritdoc />
    public string ResetAdminPasswordWithRecoveryKey(string username, string recoveryKey, string newPassword) =>
        throw new NotSupportedException(LocalOnlyErrorMessage);

    private void ValidatePersistedActor(
        User? persisted,
        Guid userGuid,
        string expectedPasswordHashFingerprint,
        string? sessionId,
        long expectedPersistedSecurityVersion)
    {
        if (persisted == null)
        {
            NotifySessionInvalidatedSafely(sessionId, userGuid, SessionRevocationReason.UserDeleted);
            throw new InvalidOperationException("La cuenta del usuario actual ya no existe. Inicie sesión nuevamente.");
        }

        if (!persisted.IsActive)
        {
            NotifySessionInvalidatedSafely(sessionId, userGuid, SessionRevocationReason.UserDeactivated);
            throw new InvalidOperationException("La cuenta del usuario actual ya no está activa. Inicie sesión nuevamente.");
        }

        if (!AuthManager.VerifyPasswordHashFingerprint(persisted.PasswordHash, expectedPasswordHashFingerprint))
        {
            NotifySessionInvalidatedSafely(sessionId, userGuid, SessionRevocationReason.CredentialsChanged);
            throw new InvalidOperationException("Las credenciales de la cuenta cambiaron. Inicie sesión nuevamente.");
        }

        if (_securityVersionStore != null
            && _securityVersionStore.GetSecurityVersion(userGuid) != expectedPersistedSecurityVersion)
        {
            NotifySessionInvalidatedSafely(sessionId, userGuid, SessionRevocationReason.UserDeactivated);
            throw new InvalidOperationException("La sesión fue invalidada por un cambio de seguridad de la cuenta. Inicie sesión nuevamente.");
        }
    }

    private void NotifySessionInvalidatedSafely(string? sessionId, Guid userGuid, SessionRevocationReason reason)
    {
        if (_revocationSink == null)
            return;

        try
        {
            _revocationSink.NotifySessionInvalidated(sessionId, userGuid, reason);
        }
        catch
        {
            // Never mask the authoritative revalidation rejection if the sink throws.
        }
    }
}
