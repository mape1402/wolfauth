namespace WolfAuth;

/// <summary>
/// Supplies tenant-scoped policy decisions and administration to a remote policy host.
/// </summary>
public interface IWolfAuthRemotePolicyStore
{
    /// <summary>Lists direct subject assignments from the host-owned scoped persistence.</summary>
    /// <param name="request">The scoped subject request.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The direct assignments for that exact scope and subject.</returns>
    ValueTask<WolfAuthRemoteAssignmentsResponse> GetSubjectAssignmentsAsync(
        WolfAuthRemoteAssignmentsRequest request,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Evaluates one scoped decision against host-owned policy persistence.
    /// </summary>
    /// <param name="request">The scoped decision request.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The scoped decision and policy version.</returns>
    ValueTask<WolfAuthRemoteDecisionResponse> EvaluateAsync(
        WolfAuthRemoteDecisionRequest request,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Gets a subject's scoped effective access from host-owned persistence.
    /// </summary>
    /// <param name="request">The scoped access request.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The scoped effective-access snapshot.</returns>
    ValueTask<WolfAuthRemoteAccessResponse> GetEffectiveAccessAsync(
        WolfAuthRemoteAccessRequest request,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Writes an audited scoped assignment through host-owned persistence.
    /// </summary>
    /// <param name="request">The scoped assignment request.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The scoped assignment result.</returns>
    ValueTask<WolfAuthRemoteAssignmentResponse> UpsertAssignmentAsync(
        WolfAuthRemoteAssignmentRequest request,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Removes an audited scoped assignment through host-owned persistence.
    /// </summary>
    /// <param name="request">The scoped removal request.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The scoped removal result.</returns>
    ValueTask<WolfAuthRemoteRemovalResponse> RemoveAssignmentAsync(
        WolfAuthRemoteRemovalRequest request,
        CancellationToken cancellationToken = default);
}
