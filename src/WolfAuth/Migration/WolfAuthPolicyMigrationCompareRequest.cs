namespace WolfAuth;

/// <summary>Requests an explicit migration comparison without accepting an actor or privileges.</summary>
public sealed record WolfAuthPolicyMigrationCompareRequest
{
    /// <summary>Gets the candidate policy package.</summary>
    public required WolfAuthPolicyMigrationPackage Package { get; init; }
    /// <summary>Gets the decisions to compare against the current host.</summary>
    public IReadOnlyList<WolfAuthGovernanceSimulationCheck> Checks { get; init; } = [];
}
