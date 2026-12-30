namespace WolfAuth.AspNetCore;

/// <summary>Delegates an actor identifier from an authenticated host service in one fixed scope.</summary>
public sealed record WolfAuthRemoteGovernanceRequest
{
    /// <summary>Gets the service's tenant and environment.</summary>
    public required WolfAuthRemoteScope Scope { get; init; }
    /// <summary>Gets the actor identifier; the authority loads its stored active identity.</summary>
    public required WolfAuthSubjectId ActorSubjectId { get; init; }
    /// <summary>Gets the authoritative version expected by this host.</summary>
    public required string ExpectedPolicyVersion { get; init; }
    /// <summary>Gets the requested mutation, exclusively for the change route.</summary>
    public WolfAuthGovernanceChange? Change { get; init; }
    /// <summary>Gets the requested dry run, exclusively for the simulation route.</summary>
    public WolfAuthGovernanceSimulationRequest? Simulation { get; init; }
}
