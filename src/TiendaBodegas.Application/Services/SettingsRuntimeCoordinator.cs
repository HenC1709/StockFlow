using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Domain.Entities;

namespace TiendaBodegas.Application.Services;

/// <summary>
/// Singleton runtime coordinator for <see cref="SettingsManager"/> managing backup-restore cancellation state
/// and UI-safe notification dispatch without introducing WPF dependencies into the Application layer.
/// </summary>
public sealed class SettingsRuntimeCoordinator : ISettingsRuntimeCoordinator
{
    private readonly IDatabaseBackupService? _backupService;
    private readonly Action<Action>? _notificationDispatcher;
    private readonly object _restoreSync = new();
    private CancellationTokenSource _restoreCts = new();
    private long _restoreGeneration;
    private bool _disposed;

    /// <inheritdoc />
    public event Action<AppSettings>? SettingsChanged;

    /// <inheritdoc />
    public long CurrentRestoreGeneration => Volatile.Read(ref _restoreGeneration);

    /// <summary>
    /// Initializes a new coordinator, subscribing once to <paramref name="backupService"/> if provided.
    /// </summary>
    public SettingsRuntimeCoordinator(
        IDatabaseBackupService? backupService = null,
        Action<Action>? notificationDispatcher = null)
    {
        _backupService = backupService;
        _notificationDispatcher = notificationDispatcher;

        if (_backupService != null)
            _backupService.DatabaseRestored += OnDatabaseRestored;
    }

    /// <inheritdoc />
    public CancellationToken GetRestoreToken()
    {
        lock (_restoreSync)
            return _restoreCts.Token;
    }

    /// <inheritdoc />
    public void PublishSettingsChanged(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        var handlers = SettingsChanged;
        if (handlers == null)
            return;

        if (_notificationDispatcher != null)
            _notificationDispatcher(() => handlers.Invoke(settings));
        else
            handlers.Invoke(settings);
    }

    private void OnDatabaseRestored()
    {
        Interlocked.Increment(ref _restoreGeneration);
        CancellationTokenSource previous;
        lock (_restoreSync)
        {
            if (_disposed)
                return;

            previous = _restoreCts;
            _restoreCts = new CancellationTokenSource();
        }

        previous.Cancel();
        previous.Dispose();
    }

    /// <inheritdoc />
    public void Dispose()
    {
        CancellationTokenSource? toDispose = null;
        lock (_restoreSync)
        {
            if (_disposed)
                return;

            _disposed = true;
            toDispose = _restoreCts;
        }

        if (_backupService != null)
            _backupService.DatabaseRestored -= OnDatabaseRestored;

        toDispose?.Dispose();
    }
}
