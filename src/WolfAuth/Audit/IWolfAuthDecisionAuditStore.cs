namespace WolfAuth;

/// <summary>
/// Persists authorization decisions independently of host operation transactions.
/// </summary>
public interface IWolfAuthDecisionAuditStore
{
    /// <summary>
    /// Durably appends one authorization decision before it is returned to the host.
    /// </summary>
    /// <param name="record">The authorization decision audit record.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>A task that completes after the decision is persisted.</returns>
    ValueTask AppendDecisionAsync(
        WolfAuthAuditRecord record,
        CancellationToken cancellationToken = default);
}
