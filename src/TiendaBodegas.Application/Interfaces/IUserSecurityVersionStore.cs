namespace TiendaBodegas.Application.Interfaces;

/// <summary>
/// Persists a monotonic per-user security version inside the active SQLite transaction
/// (using existing schema metadata without requiring a schema migration) so session invalidation
/// takes effect atomically at SQLite commit time even if post-commit notifications are delayed (L2-C-F01).
/// </summary>
public interface IUserSecurityVersionStore
{
    /// <summary>Returns the current persisted security version for <paramref name="userGuid"/> (0 if never bumped).</summary>
    long GetSecurityVersion(Guid userGuid);

    /// <summary>Atomically increments and returns the persisted security version for <paramref name="userGuid"/>.</summary>
    long IncrementSecurityVersion(Guid userGuid);
}
