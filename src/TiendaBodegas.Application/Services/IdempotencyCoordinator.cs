using System.Text.Json;
using TiendaBodegas.Application.Interfaces;
using TiendaBodegas.Domain.Entities;
using TiendaBodegas.Domain.Exceptions;
using TiendaBodegas.Domain.Interfaces;

namespace TiendaBodegas.Application.Services;

/// <summary>
/// Coordinates transactional idempotency lookup, active actor/permission revalidation,
/// canonical payload verification, and atomic confirmed-result persistence on top of <see cref="IUnitOfWork"/>.
/// </summary>
public sealed class IdempotencyCoordinator
{
    private const string UnauthenticatedSystemActor = "00000000-0000-0000-0000-000000000000";

    private static readonly JsonSerializerOptions SnapshotJsonOptions = new()
    {
        WriteIndented = false,
        IgnoreReadOnlyProperties = true
    };

    private readonly IIdempotencyRepository? _repository;
    private readonly IAuthService? _authService;
    private readonly IUnitOfWork? _unitOfWork;
    private readonly Func<DateTime> _utcNow;

    public IdempotencyCoordinator(
        IIdempotencyRepository? repository = null,
        IAuthService? authService = null,
        IUnitOfWork? unitOfWork = null,
        Func<DateTime>? utcNow = null)
    {
        _repository = repository;
        _authService = authService;
        _unitOfWork = unitOfWork;
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
    }

    public static string? NormalizeKey(string? rawOperationId)
    {
        if (string.IsNullOrWhiteSpace(rawOperationId))
            return null;

        var trimmed = rawOperationId.Trim();
        if (trimmed.Length > IdempotencyRecord.MaxKeyLength)
        {
            throw new ArgumentException(
                $"La clave de operación no puede exceder {IdempotencyRecord.MaxKeyLength} caracteres.",
                nameof(rawOperationId));
        }

        return trimmed;
    }

    /// <summary>
    /// Executes <paramref name="executeMutation"/> inside a single unit-of-work transaction with idempotency protection.
    /// Revalidates active identity and permissions before reading or recovering any confirmed snapshot.
    /// </summary>
    public T Execute<T>(
        string operationType,
        string? rawOperationId,
        Func<object> buildCanonicalPayload,
        Action authorizeInTransaction,
        Func<T> executeMutation,
        Func<T, (string EntityType, int? EntityId)> extractEntityInfo,
        Action<string>? checkLegacyDuplicateBeforeMutation = null,
        Action<T>? onRecovered = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(operationType);
        ArgumentNullException.ThrowIfNull(buildCanonicalPayload);
        ArgumentNullException.ThrowIfNull(authorizeInTransaction);
        ArgumentNullException.ThrowIfNull(executeMutation);
        ArgumentNullException.ThrowIfNull(extractEntityInfo);

        var key = NormalizeKey(rawOperationId);

        return ExecuteInTransaction(() =>
        {
            authorizeInTransaction();

            if (key == null || _repository == null)
                return executeMutation();

            var actorGuid = ResolveAuthoritativeActorGuid();
            var requestHash = IdempotencyRequestHasher.ComputeHash(buildCanonicalPayload());

            var existing = _repository.Get(operationType, key);
            if (existing != null)
                return RecoverConfirmedResult(existing, actorGuid, requestHash, onRecovered);

            checkLegacyDuplicateBeforeMutation?.Invoke(key);

            var result = executeMutation();
            var (entityType, entityId) = extractEntityInfo(result);
            var payloadJson = JsonSerializer.Serialize(result, SnapshotJsonOptions);

            var record = new IdempotencyRecord(
                operationType: operationType,
                idempotencyKey: key,
                actorGuid: actorGuid,
                requestHash: requestHash,
                resultEntityType: entityType,
                resultEntityId: entityId,
                resultPayloadJson: payloadJson,
                createdAtUtc: _utcNow());

            _repository.Add(record);
            return result;
        });
    }

    private static T RecoverConfirmedResult<T>(
        IdempotencyRecord existing,
        string currentActorGuid,
        string currentRequestHash,
        Action<T>? onRecovered)
    {
        if (!string.Equals(existing.ActorGuid, currentActorGuid, StringComparison.OrdinalIgnoreCase))
        {
            throw new IdempotencyConflictException(
                "Esta clave de operación pertenece a otro usuario y no puede reutilizarse.",
                existing.OperationType,
                existing.IdempotencyKey,
                IdempotencyConflictReason.ActorMismatch);
        }

        if (!string.Equals(existing.RequestHash, currentRequestHash, StringComparison.Ordinal))
        {
            throw new IdempotencyConflictException(
                "Esta clave de operación ya fue utilizada con una solicitud diferente.",
                existing.OperationType,
                existing.IdempotencyKey,
                IdempotencyConflictReason.PayloadMismatch);
        }

        var recovered = JsonSerializer.Deserialize<T>(existing.ResultPayloadJson, SnapshotJsonOptions);
        if (recovered is null)
        {
            throw new InvalidOperationException(
                $"No fue posible reconstruir el resultado confirmado de la operación '{existing.OperationType}' ({existing.IdempotencyKey}).");
        }

        onRecovered?.Invoke(recovered);
        return recovered;
    }

    private string ResolveAuthoritativeActorGuid()
    {
        var activeUser = _authService?.CurrentUser;
        if (activeUser != null && activeUser.UserGuid != Guid.Empty)
            return activeUser.UserGuid.ToString("D");

        return UnauthenticatedSystemActor;
    }

    private T ExecuteInTransaction<T>(Func<T> work) =>
        _unitOfWork != null ? _unitOfWork.ExecuteInTransaction(work) : work();
}
