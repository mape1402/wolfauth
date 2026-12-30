namespace WolfAuth.AspNetCore;

/// <summary>Binds a remote governance result to the exact actor, operation, scope and policy version.</summary>
public sealed record WolfAuthRemoteGovernanceResponse<T>
{
    /// <summary>Gets the authority's tenant and environment.</summary>
    public required WolfAuthRemoteScope Scope { get; init; }
    /// <summary>Gets the actor whose authority was checked.</summary>
    public required WolfAuthSubjectId ActorSubjectId { get; init; }
    /// <summary>Gets the snapshot, change or simulate operation identifier.</summary>
    public required string Operation { get; init; }
    /// <summary>Gets the versioned authorization and operation result.</summary>
    public required WolfAuthGovernanceResult<T> Result { get; init; }
}
