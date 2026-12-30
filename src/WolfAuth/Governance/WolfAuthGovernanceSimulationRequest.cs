namespace WolfAuth;

/// <summary>Supplies an explicit proposed catalog and bounded decision inventory without publishing it.</summary>
public sealed record WolfAuthGovernanceSimulationRequest
{
    /// <summary>Gets the authoritative version the caller expects to compare.</summary>
    public required string ExpectedPolicyVersion { get; init; }
    /// <summary>Gets the proposed version used only within the isolated comparison.</summary>
    public required string ProposedPolicyVersion { get; init; }
    /// <summary>Gets the complete proposed administration data.</summary>
    public required WolfAuthGovernanceSnapshot Proposed { get; init; }
    /// <summary>Gets the exact comparisons included in this analysis.</summary>
    public IReadOnlyList<WolfAuthGovernanceSimulationCheck> Checks { get; init; } = [];
}
