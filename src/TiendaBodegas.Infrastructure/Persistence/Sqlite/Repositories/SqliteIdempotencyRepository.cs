using System.Globalization;
using Microsoft.Data.Sqlite;
using TiendaBodegas.Domain.Entities;
using TiendaBodegas.Domain.Exceptions;
using TiendaBodegas.Domain.Interfaces;

namespace TiendaBodegas.Infrastructure.Persistence.Sqlite.Repositories;

/// <summary>
/// SQLite repository for atomic transversal idempotency snapshots inside the ambient transaction.
/// </summary>
public sealed class SqliteIdempotencyRepository : IIdempotencyRepository
{
    private const int SqliteConstraintErrorCode = 19;
    private const int SqliteConstraintUniqueExtendedErrorCode = 2067;
    private const int SqliteConstraintPrimaryKeyExtendedErrorCode = 1555;

    private readonly SqliteDataContext _context;

    public SqliteIdempotencyRepository(SqliteDataContext context)
    {
        _context = context ?? throw new ArgumentNullException(nameof(context));
    }

    public IdempotencyRecord? Get(string operationType, string idempotencyKey)
    {
        if (string.IsNullOrWhiteSpace(operationType) || string.IsNullOrWhiteSpace(idempotencyKey))
            return null;

        using var lease = _context.AcquireConnection();
        using var command = lease.CreateCommand();
        command.CommandText = """
            SELECT OperationType, IdempotencyKey, ActorGuid, RequestHash,
                   ResultEntityType, ResultEntityId, ResultPayloadJson, CreatedAtUtc
            FROM IdempotencyRecords
            WHERE OperationType = @OperationType
              AND IdempotencyKey = @IdempotencyKey
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("@OperationType", operationType.Trim());
        command.Parameters.AddWithValue("@IdempotencyKey", idempotencyKey.Trim());

        using var reader = command.ExecuteReader();
        if (!reader.Read())
            return null;

        return new IdempotencyRecord(
            operationType: reader.GetString(0),
            idempotencyKey: reader.GetString(1),
            actorGuid: reader.GetString(2),
            requestHash: reader.GetString(3),
            resultEntityType: reader.IsDBNull(4) ? string.Empty : reader.GetString(4),
            resultEntityId: reader.IsDBNull(5) ? null : reader.GetInt32(5),
            resultPayloadJson: reader.GetString(6),
            createdAtUtc: DateTime.Parse(reader.GetString(7), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind));
    }

    public void Add(IdempotencyRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        using var lease = _context.AcquireConnection();
        using var command = lease.CreateCommand();
        command.CommandText = """
            INSERT INTO IdempotencyRecords (
                OperationType, IdempotencyKey, ActorGuid, RequestHash,
                ResultEntityType, ResultEntityId, ResultPayloadJson, CreatedAtUtc
            )
            VALUES (
                @OperationType, @IdempotencyKey, @ActorGuid, @RequestHash,
                @ResultEntityType, @ResultEntityId, @ResultPayloadJson, @CreatedAtUtc
            );
            """;
        command.Parameters.AddWithValue("@OperationType", record.OperationType);
        command.Parameters.AddWithValue("@IdempotencyKey", record.IdempotencyKey);
        command.Parameters.AddWithValue("@ActorGuid", record.ActorGuid);
        command.Parameters.AddWithValue("@RequestHash", record.RequestHash);
        command.Parameters.AddWithValue("@ResultEntityType", record.ResultEntityType);
        command.Parameters.AddWithValue("@ResultEntityId", record.ResultEntityId.HasValue ? record.ResultEntityId.Value : DBNull.Value);
        command.Parameters.AddWithValue("@ResultPayloadJson", record.ResultPayloadJson);
        command.Parameters.AddWithValue("@CreatedAtUtc", record.CreatedAtUtc.ToString("O", CultureInfo.InvariantCulture));

        try
        {
            command.ExecuteNonQuery();
        }
        catch (SqliteException ex) when (IsPrimaryKeyOrUniqueViolation(ex))
        {
            throw new IdempotencyConflictException(
                "La clave de operación ya fue registrada por una solicitud concurrente.",
                record.OperationType,
                record.IdempotencyKey,
                IdempotencyConflictReason.PayloadMismatch,
                ex);
        }
    }

    private static bool IsPrimaryKeyOrUniqueViolation(SqliteException ex) =>
        ex.SqliteExtendedErrorCode is SqliteConstraintUniqueExtendedErrorCode or SqliteConstraintPrimaryKeyExtendedErrorCode
        || (ex.SqliteErrorCode == SqliteConstraintErrorCode
            && (ex.Message.Contains("UNIQUE", StringComparison.OrdinalIgnoreCase)
                || ex.Message.Contains("PRIMARY KEY", StringComparison.OrdinalIgnoreCase)));
}
