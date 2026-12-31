namespace WolfAuth;

/// <summary>Delegates one migration operation inside the host's authenticated authority scope.</summary>
public sealed record WolfAuthRemotePolicyMigrationRequest
{
    /// <summary>Gets the configured tenant and environment.</summary>
    public required WolfAuthRemoteScope Scope { get; init; }
    /// <summary>Gets the actor delegated by the trusted host.</summary>
    public required WolfAuthSubjectId ActorSubjectId { get; init; }
    /// <summary>Gets the expected active policy version.</summary>
    public required string ExpectedPolicyVersion { get; init; }
    /// <summary>Gets the package for comparison or import.</summary>
    public WolfAuthPolicyMigrationPackage? Package { get; init; }
    /// <summary>Gets the explicit comparison inventory.</summary>
    public IReadOnlyList<WolfAuthGovernanceSimulationCheck> Checks { get; init; } = [];
    /// <summary>Gets the target-state precondition for import.</summary>
    public string? ExpectedTargetStateStamp { get; init; }
}
