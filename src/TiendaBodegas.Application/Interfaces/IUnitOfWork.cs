namespace TiendaBodegas.Application.Interfaces;

/// <summary>
/// Coordinates multi-repository persistence operations inside a single atomic database transaction.
/// </summary>
public interface IUnitOfWork
{
    /// <summary>
    /// Executes <paramref name="work"/> inside a database transaction, joining an active outer transaction if one exists.
    /// </summary>
    void ExecuteInTransaction(Action work);

    /// <summary>
    /// Executes <paramref name="work"/> inside a database transaction and returns its result,
    /// joining an active outer transaction if one exists.
    /// </summary>
    T ExecuteInTransaction<T>(Func<T> work);

    /// <summary>
    /// Registers an action to execute strictly after the owning (outermost) transaction commits.
    /// Discarded automatically on rollback; executes immediately if no transaction is active.
    /// </summary>
    void RegisterPostCommitAction(Action action) => action();

    /// <summary>
    /// Registers a cleanup action to execute strictly if the owning (outermost) transaction rolls back or fails.
    /// Discarded automatically on commit; no-op if no transaction is active.
    /// </summary>
    void RegisterRollbackAction(Action action) { }
}
