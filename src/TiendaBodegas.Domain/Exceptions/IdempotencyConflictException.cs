namespace TiendaBodegas.Domain.Exceptions;

public enum IdempotencyConflictReason
{
    PayloadMismatch = 0,
    ActorMismatch = 1,
    LegacyDuplicateWithoutSnapshot = 2
}

/// <summary>
/// Raised when an idempotency key is reused with a different payload, by another actor, or matches a pre-v30 record without snapshot.
/// </summary>
public sealed class IdempotencyConflictException : InvalidOperationException
{
    public string OperationType { get; }
    public string IdempotencyKey { get; }
    public IdempotencyConflictReason Reason { get; }

    public IdempotencyConflictException(
        string message,
        string operationType,
        string idempotencyKey,
        IdempotencyConflictReason reason,
        Exception? innerException = null)
        : base(message, innerException)
    {
        OperationType = operationType ?? string.Empty;
        IdempotencyKey = idempotencyKey ?? string.Empty;
        Reason = reason;
    }
}
