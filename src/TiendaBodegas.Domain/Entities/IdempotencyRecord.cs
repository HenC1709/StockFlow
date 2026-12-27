namespace TiendaBodegas.Domain.Entities;

/// <summary>
/// Persisted idempotency snapshot binding an operation type and key to its authenticated actor,
/// canonical request hash, and confirmed result payload.
/// </summary>
public sealed class IdempotencyRecord
{
    public const int MaxKeyLength = 128;
    public const int ExpectedHashLength = 64;

    public string OperationType { get; }
    public string IdempotencyKey { get; }
    public string ActorGuid { get; }
    public string RequestHash { get; }
    public string ResultEntityType { get; }
    public int? ResultEntityId { get; }
    public string ResultPayloadJson { get; }
    public DateTime CreatedAtUtc { get; }

    public IdempotencyRecord(
        string operationType,
        string idempotencyKey,
        string actorGuid,
        string requestHash,
        string resultEntityType,
        int? resultEntityId,
        string resultPayloadJson,
        DateTime createdAtUtc)
    {
        var normalizedType = (operationType ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(normalizedType))
            throw new ArgumentException("El tipo de operación es obligatorio.", nameof(operationType));

        var normalizedKey = (idempotencyKey ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(normalizedKey) || normalizedKey.Length > MaxKeyLength)
            throw new ArgumentException($"La clave de idempotencia debe tener entre 1 y {MaxKeyLength} caracteres.", nameof(idempotencyKey));

        var normalizedActor = (actorGuid ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(normalizedActor))
            throw new ArgumentException("La identidad del actor es obligatoria.", nameof(actorGuid));

        var normalizedHash = (requestHash ?? string.Empty).Trim();
        if (normalizedHash.Length != ExpectedHashLength)
            throw new ArgumentException("La huella del payload debe ser un SHA-256 hexadecimal de 64 caracteres.", nameof(requestHash));

        OperationType = normalizedType;
        IdempotencyKey = normalizedKey;
        ActorGuid = normalizedActor;
        RequestHash = normalizedHash;
        ResultEntityType = (resultEntityType ?? string.Empty).Trim();
        ResultEntityId = resultEntityId;
        ResultPayloadJson = resultPayloadJson ?? throw new ArgumentNullException(nameof(resultPayloadJson));
        CreatedAtUtc = createdAtUtc.Kind == DateTimeKind.Utc ? createdAtUtc : createdAtUtc.ToUniversalTime();
    }
}
