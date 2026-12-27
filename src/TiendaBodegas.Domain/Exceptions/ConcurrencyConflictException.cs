namespace TiendaBodegas.Domain.Exceptions;

/// <summary>
/// Raised when an optimistic concurrency guard detects that a persisted record changed concurrently.
/// </summary>
public class ConcurrencyConflictException : InvalidOperationException
{
    public string EntityType { get; }
    public string EntityId { get; }
    public int? ExpectedVersion { get; }
    public int? CurrentVersion { get; }

    public ConcurrencyConflictException(
        string message,
        string entityType,
        string entityId = "",
        int? expectedVersion = null,
        int? currentVersion = null,
        Exception? innerException = null)
        : base(message, innerException)
    {
        EntityType = entityType ?? string.Empty;
        EntityId = entityId ?? string.Empty;
        ExpectedVersion = expectedVersion;
        CurrentVersion = currentVersion;
    }
}
