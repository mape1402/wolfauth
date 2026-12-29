namespace WolfAuth;

/// <summary>
/// Proposes a complete replacement catalog for review without activating it.
/// </summary>
public sealed record WolfAuthRemoteCatalogChangeRequest
{
    /// <summary>
    /// Gets the tenant and environment receiving the proposal.
    /// </summary>
    public required WolfAuthRemoteScope Scope { get; init; }

    /// <summary>
    /// Gets the actor proposing the catalog change.
    /// </summary>
    public required WolfAuthSubjectId ActorSubjectId { get; init; }

    /// <summary>
    /// Gets the active policy version on which the proposal was prepared.
    /// </summary>
    public required string ExpectedPolicyVersion { get; init; }

    /// <summary>
    /// Gets the reason for the proposed change.
    /// </summary>
    public required string Reason { get; init; }

    /// <summary>
    /// Gets the proposed permission definitions.
    /// </summary>
    public IReadOnlyList<WolfAuthPermission> Permissions { get; init; } = [];

    /// <summary>
    /// Gets the proposed roles and their permission grants.
    /// </summary>
    public IReadOnlyList<WolfAuthRole> Roles { get; init; } = [];

    /// <summary>
    /// Gets the proposed policy metadata.
    /// </summary>
    public IReadOnlyList<WolfAuthPolicy> Policies { get; init; } = [];
}
