namespace TiendaBodegas.Application.Services;

/// <summary>
/// Host-level coordination gate invoked by <c>IDatabaseBackupService.RestoreBackup</c> before replacing the live
/// SQLite database so any active LAN/Kestrel host suspends new requests, drains active in-flight operations,
/// and revokes remote sessions before live overwrite, then restores safe admission in finally (L2-C-F02, L2-D04).
/// </summary>
public interface IDatabaseRestoreCoordinator
{
    /// <summary>
    /// Enters coordinated maintenance mode across all registered active hosts before live database replacement.
    /// Disposing the returned handle releases maintenance mode after replacement or rollback finishes.
    /// </summary>
    IDisposable AcquireRestoreMaintenance();
}

/// <summary>
/// Thread-safe singleton registry coordinating live database restores with any running embedded host (e.g. Kestrel).
/// Remains a zero-overhead no-op in Local mode when no host is registered or running.
/// </summary>
public sealed class DatabaseRestoreCoordinator : IDatabaseRestoreCoordinator
{
    private readonly object _sync = new();
    private readonly List<Func<IDisposable>> _guards = new();

    /// <summary>
    /// Registers a host maintenance guard callback and returns a handle that unregisters it on dispose.
    /// </summary>
    public IDisposable RegisterGuard(Func<IDisposable> acquireMaintenanceGuard)
    {
        ArgumentNullException.ThrowIfNull(acquireMaintenanceGuard);

        lock (_sync)
            _guards.Add(acquireMaintenanceGuard);

        return new RegistrationHandle(this, acquireMaintenanceGuard);
    }

    /// <inheritdoc />
    public IDisposable AcquireRestoreMaintenance()
    {
        Func<IDisposable>[] snapshot;
        lock (_sync)
            snapshot = _guards.Count > 0 ? _guards.ToArray() : Array.Empty<Func<IDisposable>>();

        if (snapshot.Length == 0)
            return NoOpDisposable.Instance;

        var acquired = new List<IDisposable>(snapshot.Length);
        try
        {
            foreach (var guard in snapshot)
                acquired.Add(guard());

            return new CompositeDisposable(acquired);
        }
        catch
        {
            for (var i = acquired.Count - 1; i >= 0; i--)
            {
                try
                {
                    acquired[i].Dispose();
                }
                catch
                {
                }
            }

            throw;
        }
    }

    private void UnregisterGuard(Func<IDisposable> guard)
    {
        lock (_sync)
            _guards.Remove(guard);
    }

    private sealed class RegistrationHandle(DatabaseRestoreCoordinator owner, Func<IDisposable> guard) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                owner.UnregisterGuard(guard);
        }
    }

    private sealed class CompositeDisposable(List<IDisposable> handles) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            for (var i = handles.Count - 1; i >= 0; i--)
            {
                try
                {
                    handles[i].Dispose();
                }
                catch
                {
                }
            }
        }
    }

    private sealed class NoOpDisposable : IDisposable
    {
        public static readonly NoOpDisposable Instance = new();
        public void Dispose() { }
    }
}
