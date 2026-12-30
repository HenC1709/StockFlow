using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Domain.Entities;
using TiendaBodegas.Domain.Enums;
using TiendaBodegas.Domain.Interfaces;

namespace TiendaBodegas.Application.Services;

/// <summary>
/// Identity-scoped user management service implementing <see cref="IUserService"/> on top of any
/// <see cref="IAuthService"/> (local singleton <see cref="AuthManager"/> or scoped <see cref="RemoteRequestAuthService"/>)
/// and notifying <see cref="ISessionRevocationSink"/> strictly after committed security changes.
/// </summary>
public sealed class UserManagementManager : IUserService
{
    private readonly IUserRepository _users;
    private readonly IPasswordHasher _hasher;
    private readonly IAuthService _authService;
    private readonly IUnitOfWork? _unitOfWork;
    private readonly ISessionRevocationSink? _revocationSink;
    private readonly IUserSecurityVersionStore? _securityVersionStore;
    private readonly IAppLogger? _logger;
    private readonly Func<DateTime> _utcNow;

    public UserManagementManager(
        IUserRepository users,
        IPasswordHasher hasher,
        IAuthService authService,
        IUnitOfWork? unitOfWork = null,
        ISessionRevocationSink? revocationSink = null,
        IAppLogger? logger = null,
        Func<DateTime>? utcNow = null,
        IUserSecurityVersionStore? securityVersionStore = null)
    {
        _users = users ?? throw new ArgumentNullException(nameof(users));
        _hasher = hasher ?? throw new ArgumentNullException(nameof(hasher));
        _authService = authService ?? throw new ArgumentNullException(nameof(authService));
        _unitOfWork = unitOfWork;
        _revocationSink = revocationSink;
        _securityVersionStore = securityVersionStore;
        _logger = logger;
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
    }

    /// <inheritdoc />
    public IReadOnlyList<User> GetUsers()
    {
        RequireAdministrator();
        return _users.GetAll().OrderBy(u => u.Username, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <inheritdoc />
    public User CreateUser(string username, string displayName, string password, UserRole role = UserRole.Seller)
    {
        RequireAdministrator();

        if (role == UserRole.Administrator)
            throw new InvalidOperationException("El rol de administrador es exclusivo del empleador titular creado en la configuración inicial.");

        var user = AuthManager.BuildUser(_users, _hasher, username, displayName, password, role);
        return ExecuteInTransaction(() =>
        {
            RequireAdministrator();
            if (_users.GetByUsername(user.Username) != null)
                throw new InvalidOperationException("Ya existe un usuario con ese nombre.");

            _users.Add(user);
            return user;
        });
    }

    /// <inheritdoc />
    public void SetActive(int userId, bool isActive)
    {
        RequireAdministrator();

        ExecuteInTransaction(() =>
        {
            var actor = RequireAdministrator();
            var user = _users.GetById(userId) ?? throw new InvalidOperationException("El usuario no existe.");

            if (!isActive)
            {
                if (actor.Id == user.Id)
                    throw new InvalidOperationException("No puede desactivar su propia cuenta.");

                if (user.Role == UserRole.Administrator
                    && user.IsActive
                    && _users.GetAll().Count(u => u.Role == UserRole.Administrator && u.IsActive) <= 1)
                {
                    throw new InvalidOperationException("Debe existir al menos un administrador activo.");
                }
            }

            user.SetActive(isActive);
            _users.Update(user);
            // Persist monotonic version inside the SQLite transaction so deactivation/reactivation invalidates
            // pre-existing tokens atomically at commit time even if post-commit notifications are delayed (L2-C-F01).
            _securityVersionStore?.IncrementSecurityVersion(user.UserGuid);

            // Defer security notification until the owning outermost transaction commits; discarded automatically on rollback.
            // Notify on both deactivation and reactivation so pre-existing sessions can never revive after reactivation (C5).
            var targetGuid = user.UserGuid;
            var reason = isActive ? SessionRevocationReason.UserReactivated : SessionRevocationReason.UserDeactivated;
            RegisterPostCommit(() => NotifyRevocationSafely(new SessionRevocationNotification(
                targetGuid,
                reason,
                _utcNow())));
        });
    }

    /// <inheritdoc />
    public void ResetPassword(int userId, string newPassword)
    {
        RequireAdministrator();
        AuthManager.ValidatePassword(newPassword);
        var passwordHash = _hasher.Hash(newPassword);

        ExecuteInTransaction(() =>
        {
            RequireAdministrator();
            var user = _users.GetById(userId) ?? throw new InvalidOperationException("El usuario no existe.");
            user.SetPasswordHash(passwordHash);
            user.ResetLoginLockout();
            _users.Update(user);
            _securityVersionStore?.IncrementSecurityVersion(user.UserGuid);

            var targetGuid = user.UserGuid;
            RegisterPostCommit(() => NotifyRevocationSafely(new SessionRevocationNotification(
                targetGuid,
                SessionRevocationReason.PasswordReset,
                _utcNow())));
        });
    }

    /// <inheritdoc />
    public bool HasAdminRecoveryKey()
    {
        var actor = RequireAdministrator();
        var admin = _users.GetById(actor.Id) ?? actor;
        return admin.HasRecoveryKey;
    }

    /// <inheritdoc />
    public string RotateAdminRecoveryKey()
    {
        RequireAdministrator();
        var recoveryKey = AuthManager.GenerateMasterRecoveryKey();
        var keyHash = _hasher.Hash(AuthManager.NormalizeRecoveryKey(recoveryKey));

        ExecuteInTransaction(() =>
        {
            var actor = RequireAdministrator();
            var admin = _users.GetById(actor.Id)
                ?? throw new InvalidOperationException("No se encontró la cuenta del administrador.");

            admin.SetRecoveryKeyHash(keyHash);
            _users.Update(admin);
        });

        return recoveryKey;
    }

    private User RequireAdministrator()
    {
        var active = _authService.EnsureActiveSessionUser();
        if (active is not { Role: UserRole.Administrator })
            throw new InvalidOperationException("Solo un administrador puede gestionar usuarios.");

        return active;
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
}
