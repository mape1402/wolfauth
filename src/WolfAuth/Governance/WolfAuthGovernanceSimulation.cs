namespace WolfAuth;

/// <summary>Reports only the requested comparisons, without mutating or activating either policy.</summary>
public sealed record WolfAuthGovernanceSimulation
{
    /// <summary>Gets the authoritative version compared.</summary>
    public required string BeforePolicyVersion { get; init; }
    /// <summary>Gets the proposed version compared.</summary>
    public required string AfterPolicyVersion { get; init; }
    /// <summary>Gets all explicitly checked decisions and access changes.</summary>
    public IReadOnlyList<WolfAuthGovernanceImpact> Impacts { get; init; } = [];
    /// <summary>Gets whether every requested check produced a complete comparison.</summary>
    public bool IsComplete => Impacts.All(item => item.IsComplete);
}
