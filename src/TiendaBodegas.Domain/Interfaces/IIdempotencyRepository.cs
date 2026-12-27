using TiendaBodegas.Domain.Entities;

namespace TiendaBodegas.Domain.Interfaces;

/// <summary>
/// Persistence contract for confirmed operation idempotency records inside the active unit of work.
/// </summary>
public interface IIdempotencyRepository
{
    IdempotencyRecord? Get(string operationType, string idempotencyKey);
    void Add(IdempotencyRecord record);
}
