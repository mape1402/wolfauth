namespace WolfAuth;

/// <summary>
/// Defines the policy host's durable catalog and review-history boundary.
/// </summary>
public interface IWolfAuthRemoteCatalogStore
{
    /// <summary>
    /// Reads the active authoritative catalog for one tenant and environment.
    /// </summary>
    /// <param name="scope">The requested tenant and environment.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The active catalog, or null when the scope is unknown.</returns>
    ValueTask<WolfAuthRemoteCatalogSnapshot?> GetCurrentAsync(
        WolfAuthRemoteScope scope, CancellationToken cancellationToken = default);

    /// <summary>
    /// Atomically persists an audited proposal if its expected version is current.
    /// </summary>
    /// <param name="request">The scoped proposal and actor.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The persisted proposal receipt, or null on a version conflict.</returns>
    ValueTask<WolfAuthRemoteCatalogChangeRecord?> StageChangeAsync(
        WolfAuthRemoteCatalogChangeRequest request, CancellationToken cancellationToken = default);

    /// <summary>
    /// Reads persisted proposal history for independent review and audit.
    /// </summary>
    /// <param name="scope">The requested tenant and environment.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The history in newest-first order.</returns>
    ValueTask<IReadOnlyList<WolfAuthRemoteCatalogChangeRecord>> GetChangeHistoryAsync(
        WolfAuthRemoteScope scope, CancellationToken cancellationToken = default);
}
