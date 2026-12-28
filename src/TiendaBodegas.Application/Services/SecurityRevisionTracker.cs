using TiendaBodegas.Application.Interfaces;

namespace TiendaBodegas.Application.Services;

/// <summary>
/// Thread-safe default <see cref="ISessionRevocationSink"/> tracking per-user monotonic security revisions
/// and forwarding revocation notifications to an optional handler (such as the future Phase C session store).
/// </summary>
public sealed class SecurityRevisionTracker : ISessionRevocationSink
{
    private readonly object _sync = new();
    private readonly Dictionary<Guid, long> _userRevisions = new();
    private long _globalRevision;
    private Action<SessionRevocationNotification>? _userRevocationHandler;
    private Action<SessionRevocationReason>? _allSessionsRevocationHandler;

    /// <summary>
    /// Attaches or clears external revocation handlers (reserved for Phase C session store wiring).
    /// </summary>
    public void SetHandlers(
        Action<SessionRevocationNotification>? onUserSecurityChanged,
        Action<SessionRevocationReason>? onAllSessionsRevoked = null)
    {
        lock (_sync)
        {
            _userRevocationHandler = onUserSecurityChanged;
            _allSessionsRevocationHandler = onAllSessionsRevoked;
        }
    }

    /// <inheritdoc />
    public long GetUserSecurityRevision(Guid userGuid)
    {
        if (userGuid == Guid.Empty)
            return 0;

        lock (_sync)
        {
            var userRev = _userRevisions.TryGetValue(userGuid, out var rev) ? rev : 0L;
            return _globalRevision + userRev;
        }
    }

    /// <summary>
    /// Executes <paramref name="commitIfRevisionMatches"/> atomically under the same synchronization lock
    /// used by revocation notifications, preventing an authentication with stale credentials from issuing
    /// a session after a concurrent security change (L2-D05).
    /// </summary>
    public bool TryExecuteIfRevisionMatches(Guid userGuid, long expectedRevision, Action commitIfRevisionMatches)
    {
        ArgumentNullException.ThrowIfNull(commitIfRevisionMatches);

        lock (_sync)
        {
            var current = (userGuid != Guid.Empty && _userRevisions.TryGetValue(userGuid, out var rev) ? rev : 0L) + _globalRevision;
            if (current != expectedRevision)
                return false;

            commitIfRevisionMatches();
            return true;
        }
    }

    /// <inheritdoc />
    public void NotifyUserSecurityChanged(SessionRevocationNotification notification)
    {
        ArgumentNullException.ThrowIfNull(notification);

        Action<SessionRevocationNotification>? handler;
        lock (_sync)
        {
            if (notification.UserGuid != Guid.Empty)
            {
                _userRevisions[notification.UserGuid] =
                    (_userRevisions.TryGetValue(notification.UserGuid, out var current) ? current : 0L) + 1;
            }

            handler = _userRevocationHandler;
        }

        handler?.Invoke(notification);
    }

    /// <inheritdoc />
    public void NotifySessionInvalidated(string? sessionId, Guid userGuid, SessionRevocationReason reason)
    {
        Action<SessionRevocationNotification>? handler;
        lock (_sync)
        {
            handler = _userRevocationHandler;
        }

        handler?.Invoke(new SessionRevocationNotification(userGuid, reason, DateTime.UtcNow, sessionId));
    }

    /// <inheritdoc />
    public void NotifyAllSessionsRevoked(SessionRevocationReason reason)
    {
        Action<SessionRevocationReason>? handler;
        lock (_sync)
        {
            _globalRevision++;
            handler = _allSessionsRevocationHandler;
        }

        handler?.Invoke(reason);
    }
}
