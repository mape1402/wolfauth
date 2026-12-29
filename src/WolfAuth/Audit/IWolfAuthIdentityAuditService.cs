namespace WolfAuth;

/// <summary>
/// Records and queries WolfAuth identity and permission-change audit events.
/// </summary>
public interface IWolfAuthIdentityAuditService
{
    /// <summary>
    /// Records a sign-in, sign-out, or session event without secrets.
    /// </summary>
    /// <param name="identityEvent">The identity event.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>A task that completes after the audit record is committed.</returns>
    ValueTask RecordAsync(WolfAuthIdentityAuditEvent identityEvent,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Queries recent identity and assignment audit entries within the store's recent window.
    /// </summary>
    /// <param name="take">The maximum number of entries, from 1 to 100.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The recent matching records, newest first.</returns>
    ValueTask<IReadOnlyList<WolfAuthAuditRecord>> GetRecentAsync(int take = 100,
        CancellationToken cancellationToken = default);
}
