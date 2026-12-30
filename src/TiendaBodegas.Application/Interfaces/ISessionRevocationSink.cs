namespace TiendaBodegas.Application.Interfaces;

/// <summary>
/// Security event categories requiring immediate session invalidation or security revision advancement.
/// </summary>
public enum SessionRevocationReason
{
    UserDeactivated = 0,
    UserDeleted = 1,
    PasswordReset = 2,
    AdminRecoveryPasswordReset = 3,
    CredentialsChanged = 4,
    DatabaseRestored = 5,
    UserReactivated = 6
}

/// <summary>
/// Notification emitted strictly after a security-relevant persistence change commits.
/// </summary>
public sealed record SessionRevocationNotification(
    Guid UserGuid,
    SessionRevocationReason Reason,
    DateTime OccurredAtUtc,
    string? SessionId = null);

/// <summary>
/// Decoupled host sink notified when committed user security changes require revoking remote sessions
/// or advancing per-user security revisions to close login-vs-revocation races (L2-D05).
/// </summary>
public interface ISessionRevocationSink
{
    /// <summary>
    /// Returns the current monotonic security revision for <paramref name="userGuid"/>,
    /// read inside the post-PBKDF2 authentication transaction to detect concurrent revocations before session issuance.
    /// </summary>
    long GetUserSecurityRevision(Guid userGuid);

    /// <summary>
    /// Advances the security revision for the affected user and revokes active remote sessions after a committed change.
    /// </summary>
    void NotifyUserSecurityChanged(SessionRevocationNotification notification);

    /// <summary>
    /// Revokes a specific remote session when transactional revalidation detects stale or inactive credentials.
    /// </summary>
    void NotifySessionInvalidated(string? sessionId, Guid userGuid, SessionRevocationReason reason);

    /// <summary>
    /// Advances global security state and revokes all remote sessions (for example after database restore).
    /// </summary>
    void NotifyAllSessionsRevoked(SessionRevocationReason reason);
}
