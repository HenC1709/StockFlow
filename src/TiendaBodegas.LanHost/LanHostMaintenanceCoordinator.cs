namespace TiendaBodegas.LanHost;

/// <summary>
/// Coordinates HTTP request admission and active in-flight draining during graceful shutdown
/// and database backup restoration (C9, L2-D04).
/// </summary>
public sealed class LanHostMaintenanceCoordinator
{
    private readonly object _sync = new();
    private bool _acceptingRequests;
    private bool _inMaintenance;
    private string _rejectionReasonCode = "host_unavailable";
    private string _rejectionMessage = "El servidor LAN no está aceptando solicitudes en este momento.";
    private int _activeRequests;
    private TaskCompletionSource<bool>? _drainWaiter;

    public bool IsAcceptingRequests
    {
        get { lock (_sync) return _acceptingRequests; }
    }

    public bool IsInMaintenance
    {
        get { lock (_sync) return _inMaintenance; }
    }

    public int ActiveRequestCount
    {
        get { lock (_sync) return _activeRequests; }
    }

    /// <summary>Opens request admission when Kestrel finishes starting.</summary>
    public void EnableAdmission()
    {
        lock (_sync)
        {
            _acceptingRequests = true;
            _inMaintenance = false;
            _rejectionReasonCode = "host_unavailable";
            _rejectionMessage = "El servidor LAN no está aceptando solicitudes en este momento.";
        }
    }

    /// <summary>
    /// Atomically admits an incoming HTTP request or returns the active rejection reason (503).
    /// </summary>
    public bool TryEnterRequest(out string rejectionCode, out string rejectionMessage)
    {
        lock (_sync)
        {
            if (!_acceptingRequests)
            {
                rejectionCode = _rejectionReasonCode;
                rejectionMessage = _rejectionMessage;
                return false;
            }

            _activeRequests++;
            rejectionCode = string.Empty;
            rejectionMessage = string.Empty;
            return true;
        }
    }

    /// <summary>Marks completion of an admitted HTTP request and signals any drain waiter once count reaches zero.</summary>
    public void ExitRequest()
    {
        TaskCompletionSource<bool>? toComplete = null;
        lock (_sync)
        {
            if (_activeRequests > 0)
                _activeRequests--;

            if (_activeRequests == 0 && _drainWaiter != null)
            {
                toComplete = _drainWaiter;
                _drainWaiter = null;
            }
        }

        toComplete?.TrySetResult(true);
    }

    /// <summary>
    /// Stops admitting new requests and waits until all currently active requests complete.
    /// The grace period is an operational target; this method returns whether draining finished cleanly
    /// before timeout without forcing premature disposal of shared host dependencies.
    /// </summary>
    public async Task<bool> SuspendAndDrainAsync(
        bool isMaintenance,
        string reasonCode,
        string message,
        TimeSpan gracePeriod,
        CancellationToken cancellationToken = default)
    {
        Task? waitTask;
        lock (_sync)
        {
            _acceptingRequests = false;
            _inMaintenance = isMaintenance;
            _rejectionReasonCode = reasonCode;
            _rejectionMessage = message;

            if (_activeRequests == 0)
            {
                waitTask = null;
            }
            else
            {
                _drainWaiter ??= new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                waitTask = _drainWaiter.Task;
            }
        }

        if (waitTask == null)
            return true;

        try
        {
            await waitTask.WaitAsync(gracePeriod, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
    }

    /// <summary>Waits until every admitted request finishes, ensuring shared infrastructure is never disposed while in use.</summary>
    public async Task WaitForZeroActiveRequestsAsync(CancellationToken cancellationToken = default)
    {
        Task? waitTask;
        lock (_sync)
        {
            if (_activeRequests == 0)
                return;

            _drainWaiter ??= new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            waitTask = _drainWaiter.Task;
        }

        await waitTask.WaitAsync(cancellationToken).ConfigureAwait(false);
    }
}
