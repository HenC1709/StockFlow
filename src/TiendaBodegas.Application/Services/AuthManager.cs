using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Domain.Entities;
using TiendaBodegas.Domain.Enums;
using TiendaBodegas.Domain.Interfaces;

namespace TiendaBodegas.Application.Services;

/// <summary>
/// Authentication and user-management service enforcing credential rules, single-employer role checks,
/// high-entropy master recovery keys, and local WPF desktop session state.
/// </summary>
public sealed partial class AuthManager : IAuthService, IUserService, ICredentialAuthenticator
{
    /// <summary>Minimum required password length for local user accounts.</summary>
    public const int MinPasswordLength = 8;

    private const int MaxLoginAttempts = 5;
    private const int MaxRecoveryAttempts = 5;
    private const int RecoveryKeyGroupCount = 7;
    private const int RecoveryKeyGroupLength = 4;
    private const string RecoveryKeyAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static readonly TimeSpan LoginLockoutDuration = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan RecoveryLockoutDuration = TimeSpan.FromMinutes(15);
    private const string InvalidCredentialsMessage = "Usuario o contraseña incorrectos.";
    private const string InvalidRecoveryMessage =
        "No fue posible verificar los datos de recuperación. Verifique el usuario titular y la clave maestra.";

    private readonly IUserRepository _users;
    private readonly IPasswordHasher _hasher;
    private readonly IUnitOfWork? _unitOfWork;
    private readonly ISessionRevocationSink? _revocationSink;
    private readonly IUserSecurityVersionStore? _securityVersionStore;
    private readonly IAppLogger? _logger;
    private readonly UserManagementManager _userManagement;
    private readonly string _dataDirectory;
    private readonly Func<DateTime> _utcNow;
    private readonly string _dummyHash;

    private string? _pendingInitialRecoveryKey;

    /// <inheritdoc />
    public event Action<User?>? CurrentUserChanged;

    /// <inheritdoc />
    public User? CurrentUser { get; private set; }

    /// <summary>
    /// Initializes the service with its repository, password hasher, local data directory, and optional clock/revocation sink.
    /// </summary>
    public AuthManager(
        IUserRepository users,
        IPasswordHasher hasher,
        string? dataDirectory = null,
        Func<DateTime>? utcNow = null,
        IUnitOfWork? unitOfWork = null,
        ISessionRevocationSink? revocationSink = null,
        IAppLogger? logger = null,
        IUserSecurityVersionStore? securityVersionStore = null)
    {
        _users = users;
        _hasher = hasher;
        _unitOfWork = unitOfWork;
        _revocationSink = revocationSink;
        _securityVersionStore = securityVersionStore;
        _logger = logger;
        _dataDirectory = string.IsNullOrWhiteSpace(dataDirectory)
            ? Path.Combine(Path.GetTempPath(), "StockFlow")
            : dataDirectory;
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
        _dummyHash = _hasher is Pbkdf2PasswordHasher pbkdf2
            ? pbkdf2.CreateConstantWorkDummyHash()
            : _hasher.Hash("stockflow-constant-work-sentinel");
        _userManagement = new UserManagementManager(
            _users,
            _hasher,
            this,
            _unitOfWork,
            _revocationSink,
            _logger,
            _utcNow,
            _securityVersionStore);

        CleanupLegacyRecoveryFile();
    }

    /// <summary>Computes a non-reversible SHA-256 fingerprint of a persisted password hash for session credential binding.</summary>
    public static string ComputePasswordHashFingerprint(string passwordHash)
    {
        if (string.IsNullOrWhiteSpace(passwordHash))
            return string.Empty;

        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(passwordHash)));
    }

    /// <summary>Verifies a persisted password hash against a session credential fingerprint in constant time.</summary>
    public static bool VerifyPasswordHashFingerprint(string passwordHash, string expectedFingerprint)
    {
        if (string.IsNullOrWhiteSpace(passwordHash) || string.IsNullOrWhiteSpace(expectedFingerprint))
            return false;

        var actualBytes = SHA256.HashData(Encoding.UTF8.GetBytes(passwordHash));
        byte[] expectedBytes;
        try
        {
            expectedBytes = Convert.FromHexString(expectedFingerprint.Trim());
        }
        catch (FormatException)
        {
            return false;
        }

        return actualBytes.Length == expectedBytes.Length
            && CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
    }

    /// <inheritdoc />
    public bool HasAnyUser() => _users.GetAll().Any();

    /// <inheritdoc />
    public User RegisterInitialAdministrator(string username, string displayName, string password)
    {
        var user = BuildUser(_users, _hasher, username, displayName, password, UserRole.Administrator, isOwner: true);
        var recoveryKey = GenerateMasterRecoveryKey();
        user.SetRecoveryKeyHash(_hasher.Hash(NormalizeRecoveryKey(recoveryKey)));

        void PersistInitialAdmin()
        {
            if (HasAnyUser())
                throw new InvalidOperationException("Ya existe una cuenta registrada. Inicie sesión para continuar.");

            _users.Add(user);
        }

        if (_unitOfWork != null)
            _unitOfWork.ExecuteInTransaction(PersistInitialAdmin);
        else
            PersistInitialAdmin();

        _pendingInitialRecoveryKey = recoveryKey;
        SetCurrent(user);
        return user;
    }

    /// <inheritdoc />
    public string? ConsumePendingRecoveryKey()
    {
        var key = _pendingInitialRecoveryKey;
        _pendingInitialRecoveryKey = null;
        return key;
    }

    /// <inheritdoc />
    public CredentialAuthenticationResult AuthenticateCredentials(string username, string password)
    {
        var now = _utcNow();
        var user = string.IsNullOrWhiteSpace(username) ? null : _users.GetByUsername(username.Trim());

        if (user != null && user.IsLoginLocked(now))
        {
            _ = _hasher.Verify(password ?? string.Empty, _dummyHash);
            var remainingMinutes = Math.Max(1, (int)Math.Ceiling((user.LoginLockedUntilUtc!.Value - now).TotalMinutes));
            throw new InvalidOperationException(
                $"Demasiados intentos fallidos. Esta cuenta está bloqueada temporalmente; intente nuevamente en {remainingMinutes} minuto(s).");
        }

        // Run PBKDF2 outside SQLite write locks to preserve Lote 0 concurrency guarantees.
        var hash = user?.PasswordHash ?? _dummyHash;
        var valid = _hasher.Verify(password ?? string.Empty, hash);

        if (user is null || !valid)
        {
            if (user != null)
            {
                var lockedNow = ExecuteInTransaction(() =>
                {
                    var latest = _users.GetByGuid(user.UserGuid);
                    if (latest == null)
                        return false;

                    latest.RecordLoginFailure(now, MaxLoginAttempts, LoginLockoutDuration);
                    _users.Update(latest);
                    return latest.IsLoginLocked(now);
                });

                if (lockedNow)
                {
                    throw new InvalidOperationException(
                        $"Demasiados intentos fallidos. Esta cuenta quedó bloqueada temporalmente durante {(int)LoginLockoutDuration.TotalMinutes} minutos.");
                }
            }

            throw new InvalidOperationException(InvalidCredentialsMessage);
        }

        if (!user.IsActive)
            throw new InvalidOperationException("La cuenta está desactivada. Contacte a un administrador.");

        // Authoritative post-PBKDF2 consistency point serialized via BEGIN IMMEDIATE (closes L2-D05 login-vs-revocation races).
        return ExecuteInTransaction(() =>
        {
            var latest = _users.GetByGuid(user.UserGuid)
                ?? throw new InvalidOperationException(InvalidCredentialsMessage);

            if (!latest.IsActive)
                throw new InvalidOperationException("La cuenta está desactivada. Contacte a un administrador.");

            if (latest.IsLoginLocked(now))
            {
                var remainingMinutes = Math.Max(1, (int)Math.Ceiling((latest.LoginLockedUntilUtc!.Value - now).TotalMinutes));
                throw new InvalidOperationException(
                    $"Demasiados intentos fallidos. Esta cuenta está bloqueada temporalmente; intente nuevamente en {remainingMinutes} minuto(s).");
            }

            if (!string.Equals(latest.PasswordHash, hash, StringComparison.Ordinal))
                throw new InvalidOperationException(InvalidCredentialsMessage);

            if (latest.FailedLoginAttempts > 0 || latest.LoginLockedUntilUtc.HasValue)
            {
                latest.ResetLoginLockout();
                _users.Update(latest);
            }

            var securityRevision = _revocationSink?.GetUserSecurityRevision(latest.UserGuid) ?? 0L;
            var persistedSecurityVersion = _securityVersionStore?.GetSecurityVersion(latest.UserGuid) ?? 0L;
            var passwordFingerprint = ComputePasswordHashFingerprint(latest.PasswordHash);
            return new CredentialAuthenticationResult(latest, passwordFingerprint, securityRevision, persistedSecurityVersion);
        });
    }

    /// <inheritdoc />
    public User AuthorizeSessionIssuance(
        CredentialAuthenticationResult authenticationResult,
        Action<User>? commitSessionRegistration = null)
    {
        ArgumentNullException.ThrowIfNull(authenticationResult);
        if (authenticationResult.User == null || authenticationResult.User.UserGuid == Guid.Empty)
            throw new ArgumentException("El resultado de autenticación no contiene un usuario válido.", nameof(authenticationResult));

        var now = _utcNow();
        var userGuid = authenticationResult.User.UserGuid;

        // Strict lock order: Lock 1 (SQLite BEGIN IMMEDIATE) -> Lock 2 (SecurityRevisionTracker._sync).
        // Closes L2-B-F01 even if SQLite committed a deactivation/password reset before the revocation sink ran or if the sink threw.
        return ExecuteInTransaction(() =>
        {
            var latest = _users.GetByGuid(userGuid)
                ?? throw new InvalidOperationException("La cuenta del usuario ya no existe. Inicie sesión nuevamente.");

            if (!latest.IsActive)
                throw new InvalidOperationException("La cuenta está desactivada. Contacte a un administrador.");

            if (latest.IsLoginLocked(now))
            {
                var remainingMinutes = Math.Max(1, (int)Math.Ceiling((latest.LoginLockedUntilUtc!.Value - now).TotalMinutes));
                throw new InvalidOperationException(
                    $"Demasiados intentos fallidos. Esta cuenta está bloqueada temporalmente; intente nuevamente en {remainingMinutes} minuto(s).");
            }

            if (!VerifyPasswordHashFingerprint(latest.PasswordHash, authenticationResult.PasswordHashFingerprint))
                throw new InvalidOperationException("Las credenciales de la cuenta cambiaron. Inicie sesión nuevamente.");

            var latestPersistedVersion = _securityVersionStore?.GetSecurityVersion(latest.UserGuid) ?? 0L;
            if (latestPersistedVersion != authenticationResult.PersistedSecurityVersion)
                throw new InvalidOperationException("El estado de seguridad de la cuenta cambió. Inicie sesión nuevamente.");

            if (_revocationSink is SecurityRevisionTracker tracker)
            {
                var accepted = tracker.TryExecuteIfRevisionMatches(
                    latest.UserGuid,
                    authenticationResult.SecurityRevision,
                    () => commitSessionRegistration?.Invoke(latest));

                if (!accepted)
                    throw new InvalidOperationException("El estado de seguridad de la cuenta cambió concurrentemente. Inicie sesión nuevamente.");
            }
            else
            {
                if (_revocationSink != null
                    && _revocationSink.GetUserSecurityRevision(latest.UserGuid) != authenticationResult.SecurityRevision)
                {
                    throw new InvalidOperationException("El estado de seguridad de la cuenta cambió concurrentemente. Inicie sesión nuevamente.");
                }

                commitSessionRegistration?.Invoke(latest);
            }

            return latest;
        });
    }

    /// <inheritdoc />
    public User Login(string username, string password)
    {
        var authenticated = AuthenticateCredentials(username, password);
        SetCurrent(authenticated.User);
        return authenticated.User;
    }

    /// <inheritdoc />
    public void Logout()
    {
        _pendingInitialRecoveryKey = null;
        SetCurrent(null);
    }

    /// <inheritdoc />
    public bool RevalidateCurrentSession()
    {
        var current = CurrentUser;
        if (current == null)
            return true;

        var reloaded = _users.GetByGuid(current.UserGuid);
        if (reloaded == null || !reloaded.IsActive)
        {
            Logout();
            return false;
        }

        SetCurrent(reloaded);
        return true;
    }

    /// <inheritdoc />
    public User? EnsureActiveSessionUser()
    {
        var current = CurrentUser;
        if (current == null)
            return null;

        var persisted = _users.GetByGuid(current.UserGuid);
        if (persisted == null || !persisted.IsActive)
        {
            Logout();
            throw new InvalidOperationException("La cuenta del usuario actual ya no está activa. Inicie sesión nuevamente.");
        }

        if (persisted.Role != current.Role
            || persisted.IsOwner != current.IsOwner
            || !string.Equals(persisted.DisplayName, current.DisplayName, StringComparison.Ordinal))
        {
            SetCurrent(persisted);
        }
        else
        {
            CurrentUser = persisted;
        }

        return persisted;
    }

    /// <inheritdoc />
    public string? GetRememberedUsername()
    {
        var path = GetRememberedUserPath();
        if (!File.Exists(path))
            return null;

        var content = File.ReadAllText(path, Encoding.UTF8).Trim();
        return string.IsNullOrWhiteSpace(content) ? null : content;
    }

    /// <inheritdoc />
    public void SetRememberedUsername(string? username)
    {
        var path = GetRememberedUserPath();
        if (string.IsNullOrWhiteSpace(username))
        {
            if (File.Exists(path))
                File.Delete(path);
            return;
        }

        Directory.CreateDirectory(_dataDirectory);
        File.WriteAllText(path, username.Trim(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    /// <inheritdoc />
    public string ResetAdminPasswordWithRecoveryKey(string username, string recoveryKey, string newPassword)
    {
        CleanupLegacyRecoveryFile();

        var now = _utcNow();
        var soleAdmin = _users.GetAll().FirstOrDefault(u => u.Role == UserRole.Administrator);

        // Enforce lockout before checking username to avoid leaking whether a given username is the employer.
        if (soleAdmin != null && soleAdmin.IsRecoveryLocked(now))
            throw new InvalidOperationException("Demasiados intentos de recuperación fallidos. Espere 15 minutos antes de intentar de nuevo.");

        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(recoveryKey))
            throw new InvalidOperationException("Ingrese el usuario del empleador y la clave maestra de recuperación.");

        ValidatePassword(newPassword);

        var trimmedUsername = username.Trim();
        var normalizedKey = NormalizeRecoveryKey(recoveryKey);
        var isEligibleAdmin = soleAdmin != null
            && soleAdmin.IsActive
            && soleAdmin.HasRecoveryKey
            && string.Equals(trimmedUsername, soleAdmin.Username, StringComparison.OrdinalIgnoreCase);

        var candidateHash = isEligibleAdmin ? soleAdmin!.RecoveryKeyHash! : _dummyHash;
        var verified = _hasher.Verify(normalizedKey, candidateHash);

        if (!isEligibleAdmin || !verified)
        {
            if (soleAdmin != null)
            {
                ExecuteInTransaction(() =>
                {
                    var latestAdmin = _users.GetByGuid(soleAdmin.UserGuid);
                    if (latestAdmin == null)
                        return;

                    latestAdmin.RecordRecoveryFailure(now, MaxRecoveryAttempts, RecoveryLockoutDuration);
                    _users.Update(latestAdmin);
                });
            }

            throw new InvalidOperationException(InvalidRecoveryMessage);
        }

        // Rotate the key on use so a previously viewed or entered recovery key cannot be replayed.
        var rotatedKey = GenerateMasterRecoveryKey();
        var newPasswordHash = _hasher.Hash(newPassword);
        var newRecoveryHash = _hasher.Hash(NormalizeRecoveryKey(rotatedKey));

        ExecuteInTransaction(() =>
        {
            var latestAdmin = _users.GetByGuid(soleAdmin!.UserGuid);
            if (latestAdmin == null || !latestAdmin.IsActive)
                throw new InvalidOperationException(InvalidRecoveryMessage);

            if (latestAdmin.IsRecoveryLocked(now))
                throw new InvalidOperationException("Demasiados intentos de recuperación fallidos. Espere 15 minutos antes de intentar de nuevo.");

            if (!string.Equals(latestAdmin.RecoveryKeyHash, candidateHash, StringComparison.Ordinal))
                throw new InvalidOperationException(InvalidRecoveryMessage);

            latestAdmin.SetPasswordHash(newPasswordHash);
            latestAdmin.SetRecoveryKeyHash(newRecoveryHash);
            latestAdmin.ResetLoginLockout();
            _users.Update(latestAdmin);
            _securityVersionStore?.IncrementSecurityVersion(latestAdmin.UserGuid);

            var adminGuid = latestAdmin.UserGuid;
            RegisterPostCommit(() => NotifyRevocationSafely(new SessionRevocationNotification(
                adminGuid,
                SessionRevocationReason.AdminRecoveryPasswordReset,
                _utcNow())));
        });

        return rotatedKey;
    }

    /// <inheritdoc />
    public IReadOnlyList<User> GetUsers() => _userManagement.GetUsers();

    /// <inheritdoc />
    public User CreateUser(string username, string displayName, string password, UserRole role = UserRole.Seller) =>
        _userManagement.CreateUser(username, displayName, password, role);

    /// <inheritdoc />
    public void SetActive(int userId, bool isActive) =>
        _userManagement.SetActive(userId, isActive);

    /// <inheritdoc />
    public void ResetPassword(int userId, string newPassword) =>
        _userManagement.ResetPassword(userId, newPassword);

    /// <inheritdoc />
    public bool HasAdminRecoveryKey() =>
        _userManagement.HasAdminRecoveryKey();

    /// <inheritdoc />
    public string RotateAdminRecoveryKey()
    {
        var recoveryKey = _userManagement.RotateAdminRecoveryKey();
        if (CurrentUser != null)
        {
            var refreshed = _users.GetByGuid(CurrentUser.UserGuid);
            if (refreshed != null)
                CurrentUser = refreshed;
        }

        return recoveryKey;
    }

    /// <summary>
    /// Formats a 140-bit master recovery key into 7 groups of 4 unambiguous Base32 characters.
    /// </summary>
    internal static string GenerateMasterRecoveryKey()
    {
        var totalLength = RecoveryKeyGroupCount * RecoveryKeyGroupLength;
        var builder = new StringBuilder(totalLength + RecoveryKeyGroupCount - 1);

        for (var i = 0; i < totalLength; i++)
        {
            if (i > 0 && i % RecoveryKeyGroupLength == 0)
                builder.Append('-');

            builder.Append(RecoveryKeyAlphabet[RandomNumberGenerator.GetInt32(RecoveryKeyAlphabet.Length)]);
        }

        return builder.ToString();
    }

    internal static string NormalizeRecoveryKey(string recoveryKey)
    {
        var builder = new StringBuilder(recoveryKey.Length);
        foreach (var ch in recoveryKey)
        {
            if (char.IsWhiteSpace(ch) || ch == '-')
                continue;

            builder.Append(char.ToUpperInvariant(ch));
        }

        return builder.ToString();
    }

    private void CleanupLegacyRecoveryFile()
    {
        var legacyPath = Path.Combine(_dataDirectory, "recovery-code.txt");
        if (!File.Exists(legacyPath))
            return;

        try
        {
            File.Delete(legacyPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best-effort cleanup of legacy plaintext recovery files.
        }
    }

    private string GetRememberedUserPath() => Path.Combine(_dataDirectory, "last-user.txt");

    internal static User BuildUser(
        IUserRepository users,
        IPasswordHasher hasher,
        string username,
        string displayName,
        string password,
        UserRole role,
        bool isOwner = false)
    {
        if (string.IsNullOrWhiteSpace(username) || !UsernamePattern().IsMatch(username.Trim()))
            throw new InvalidOperationException("El usuario debe tener entre 3 y 30 caracteres (letras, números, punto, guion o guion bajo).");

        if (string.IsNullOrWhiteSpace(displayName))
            throw new InvalidOperationException("El nombre a mostrar es obligatorio.");

        ValidatePassword(password);

        if (users.GetByUsername(username.Trim()) != null)
            throw new InvalidOperationException("Ya existe un usuario con ese nombre.");

        return new User(username, displayName, hasher.Hash(password), role, isOwner: isOwner);
    }

    internal static void ValidatePassword(string? password)
    {
        if (string.IsNullOrWhiteSpace(password) || password.Trim().Length < MinPasswordLength)
            throw new InvalidOperationException($"La contraseña debe tener al menos {MinPasswordLength} caracteres.");

        if (!password.Any(char.IsLetter) || !password.Any(char.IsDigit))
            throw new InvalidOperationException("La contraseña debe incluir al menos una letra y un número.");

        if (password.Trim().Distinct().Count() < 4)
            throw new InvalidOperationException("La contraseña es demasiado simple. Use una combinación más variada de caracteres.");
    }

    private void RegisterPostCommit(Action action)
    {
        if (_unitOfWork != null)
            _unitOfWork.RegisterPostCommitAction(action);
        else
            action();
    }

    private void NotifyRevocationSafely(SessionRevocationNotification notification)
    {
        if (_revocationSink == null)
            return;

        try
        {
            _revocationSink.NotifyUserSecurityChanged(notification);
        }
        catch (Exception ex)
        {
            _logger?.Error(
                $"Error al notificar revocación de sesión ({notification.Reason}) para UserGuid={notification.UserGuid:D}; el cambio persistido permanece confirmado.",
                ex);
        }
    }

    private void ExecuteInTransaction(Action work)
    {
        if (_unitOfWork != null)
            _unitOfWork.ExecuteInTransaction(work);
        else
            work();
    }

    private T ExecuteInTransaction<T>(Func<T> work) =>
        _unitOfWork != null ? _unitOfWork.ExecuteInTransaction(work) : work();

    private void SetCurrent(User? user)
    {
        CurrentUser = user;
        CurrentUserChanged?.Invoke(user);
    }

    [GeneratedRegex("^[A-Za-z0-9._-]{3,30}$")]
    private static partial Regex UsernamePattern();
}
