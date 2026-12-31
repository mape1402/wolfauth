namespace WolfAuth;

/// <summary>Binds an audit result to its authority scope, delegated actor and query.</summary>
public sealed record WolfAuthRemoteAuditResponse
{
    /// <summary>Gets the authority scope.</summary>
    public required WolfAuthRemoteScope Scope { get; init; }
    /// <summary>Gets the delegated actor.</summary>
    public required WolfAuthSubjectId ActorSubjectId { get; init; }
    /// <summary>Gets the requested correlation.</summary>
    public required Guid CorrelationId { get; init; }
    /// <summary>Gets the protected result.</summary>
    public required WolfAuthGovernanceResult<IReadOnlyList<WolfAuthCorrelatedAuditEntry>> Result { get; init; }
}
