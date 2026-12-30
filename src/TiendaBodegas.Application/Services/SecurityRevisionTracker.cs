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
    private readonly List<Action<SessionRevocationNotification>> _userSubscriptions = new();
    private readonly List<Action<SessionRevocationReason>> _allSubscriptions = new();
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

    /// <summary>
    /// Registers an independent revocation listener and returns a disposable handle to detach it on shutdown.
    /// </summary>
    public IDisposable Subscribe(
        Action<SessionRevocationNotification>? onUserSecurityChanged,
        Action<SessionRevocationReason>? onAllSessionsRevoked = null)
    {
        lock (_sync)
        {
            if (onUserSecurityChanged != null)
                _userSubscriptions.Add(onUserSecurityChanged);
            if (onAllSessionsRevoked != null)
                _allSubscriptions.Add(onAllSessionsRevoked);
        }

        return new SubscriptionHandle(this, onUserSecurityChanged, onAllSessionsRevoked);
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
        Action<SessionRevocationNotification>[] listeners;
        lock (_sync)
        {
            if (notification.UserGuid != Guid.Empty)
            {
                _userRevisions[notification.UserGuid] =
                    (_userRevisions.TryGetValue(notification.UserGuid, out var current) ? current : 0L) + 1;
            }

            handler = _userRevocationHandler;
            listeners = _userSubscriptions.Count > 0 ? _userSubscriptions.ToArray() : Array.Empty<Action<SessionRevocationNotification>>();
        }

        // Invoke every listener independently so a failing external handler never prevents session store eviction.
        Exception? firstFailure = null;
        foreach (var listener in listeners)
        {
            try
            {
                listener(notification);
            }
            catch (Exception ex)
            {
                firstFailure ??= ex;
            }
        }

        if (handler != null)
        {
            try
            {
                handler(notification);
            }
            catch (Exception ex)
            {
                firstFailure ??= ex;
            }
        }

        if (firstFailure != null)
            throw firstFailure;
    }

    /// <inheritdoc />
    public void NotifySessionInvalidated(string? sessionId, Guid userGuid, SessionRevocationReason reason)
    {
        var notification = new SessionRevocationNotification(userGuid, reason, DateTime.UtcNow, sessionId);
        Action<SessionRevocationNotification>? handler;
        Action<SessionRevocationNotification>[] listeners;
        lock (_sync)
        {
            handler = _userRevocationHandler;
            listeners = _userSubscriptions.Count > 0 ? _userSubscriptions.ToArray() : Array.Empty<Action<SessionRevocationNotification>>();
        }

        foreach (var listener in listeners)
        {
            try
            {
                listener(notification);
            }
            catch
            {
            }
        }

        handler?.Invoke(notification);
    }

    /// <inheritdoc />
    public void NotifyAllSessionsRevoked(SessionRevocationReason reason)
    {
        Action<SessionRevocationReason>? handler;
        Action<SessionRevocationReason>[] listeners;
        lock (_sync)
        {
            _globalRevision++;
            handler = _allSessionsRevocationHandler;
            listeners = _allSubscriptions.Count > 0 ? _allSubscriptions.ToArray() : Array.Empty<Action<SessionRevocationReason>>();
        }

        Exception? firstFailure = null;
        foreach (var listener in listeners)
        {
            try
            {
                listener(reason);
            }
            catch (Exception ex)
            {
                firstFailure ??= ex;
            }
        }

        if (handler != null)
        {
            try
            {
                handler(reason);
            }
            catch (Exception ex)
            {
                firstFailure ??= ex;
            }
        }

        if (firstFailure != null)
            throw firstFailure;
    }

    private void Unsubscribe(
        Action<SessionRevocationNotification>? onUserSecurityChanged,
        Action<SessionRevocationReason>? onAllSessionsRevoked)
    {
        lock (_sync)
        {
            if (onUserSecurityChanged != null)
                _userSubscriptions.Remove(onUserSecurityChanged);
            if (onAllSessionsRevoked != null)
                _allSubscriptions.Remove(onAllSessionsRevoked);
        }
    }

    private sealed class SubscriptionHandle(
        SecurityRevisionTracker owner,
        Action<SessionRevocationNotification>? userHandler,
        Action<SessionRevocationReason>? allHandler) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                owner.Unsubscribe(userHandler, allHandler);
        }
    }
}
