namespace WolfAuth;

/// <summary>
/// Records a durable catalog proposal with the details required for independent approval.
/// </summary>
public sealed record WolfAuthRemoteCatalogChangeRecord
{
    /// <summary>
    /// Gets the stable change identifier supplied by the policy host.
    /// </summary>
    public required string ChangeId { get; init; }

    /// <summary>
    /// Gets the tenant and environment of the proposed change.
    /// </summary>
    public required WolfAuthRemoteScope Scope { get; init; }

    /// <summary>
    /// Gets the actor who submitted the proposal.
    /// </summary>
    public required WolfAuthSubjectId ActorSubjectId { get; init; }

    /// <summary>
    /// Gets the requester's reason for the change.
    /// </summary>
    public required string Reason { get; init; }

    /// <summary>
    /// Gets the active version against which the proposal was recorded.
    /// </summary>
    public required string BasePolicyVersion { get; init; }

    /// <summary>
    /// Gets the version reserved for the proposed catalog.
    /// </summary>
    public required string ProposedPolicyVersion { get; init; }

    /// <summary>
    /// Gets when the policy host persisted the proposal.
    /// </summary>
    public required DateTimeOffset RecordedAt { get; init; }

    /// <summary>
    /// Gets the catalog content available to an independent reviewer.
    /// </summary>
    public required WolfAuthRemoteCatalogSnapshot ProposedCatalog { get; init; }
}
