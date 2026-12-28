using TiendaBodegas.Domain.Entities;

namespace TiendaBodegas.Application.Interfaces;

/// <summary>
/// Host-wide singleton coordinator holding database-restore cancellation generation and marshalled
/// <see cref="AppSettings"/> change notifications so scoped <c>SettingsManager</c> instances do not leak
/// subscriptions or invoke UI listeners on background threads.
/// </summary>
public interface ISettingsRuntimeCoordinator : IDisposable
{
    /// <summary>Raised whenever settings are persisted, dispatched via the configured notification marshaller.</summary>
    event Action<AppSettings>? SettingsChanged;

    /// <summary>Gets the current monotonic database-restore generation counter.</summary>
    long CurrentRestoreGeneration { get; }

    /// <summary>Gets a cancellation token cancelled whenever a database backup restore completes.</summary>
    CancellationToken GetRestoreToken();

    /// <summary>Publishes persisted settings to subscribers safely.</summary>
    void PublishSettingsChanged(AppSettings settings);
}
