namespace WolfAuth;

/// <summary>
/// Persists resource ownership and audited team transfers.
/// </summary>
public interface IWolfAuthResourceOwnershipStore
{
    /// <summary>
    /// Finds the current owner of a host resource.
    /// </summary>
    /// <param name="resourceKey">The stable resource key.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The ownership when present; otherwise, <c>null</c>.</returns>
    ValueTask<WolfAuthResourceOwnership?> FindOwnershipAsync(
        string resourceKey,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Creates the initial ownership and audit entry in the current unit of work.
    /// </summary>
    /// <param name="ownership">The initial owner.</param>
    /// <param name="actorSubjectId">The acting subject.</param>
    /// <param name="reason">The recorded decision reason.</param>
    /// <param name="policyVersion">The policy version used for the decision.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>A task that completes when both records are staged.</returns>
    ValueTask CreateOwnershipAsync(
        WolfAuthResourceOwnership ownership,
        WolfAuthSubjectId actorSubjectId,
        string reason,
        string policyVersion,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Transfers a resource from an expected current team to a new team with audit.
    /// </summary>
    /// <param name="resourceKey">The stable resource key.</param>
    /// <param name="expectedTeamKey">The caller's expected current owner.</param>
    /// <param name="newTeamKey">The receiving team.</param>
    /// <param name="actorSubjectId">The acting subject.</param>
    /// <param name="reason">The recorded decision reason.</param>
    /// <param name="policyVersion">The policy version used for the decision.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>A task that completes when the transfer and audit are staged.</returns>
    ValueTask TransferOwnershipAsync(
        string resourceKey,
        string expectedTeamKey,
        string newTeamKey,
        WolfAuthSubjectId actorSubjectId,
        string reason,
        string policyVersion,
        CancellationToken cancellationToken = default);
}
