namespace WolfAuth;

/// <summary>Reports a checked subject's access change and the explicit affected resources and service inventory.</summary>
public sealed record WolfAuthGovernanceImpact
{
    /// <summary>Gets the comparison identifier.</summary>
    public required string CheckId { get; init; }
    /// <summary>Gets the evaluated subject.</summary>
    public required WolfAuthSubjectId SubjectId { get; init; }
    /// <summary>Gets the checked resource identifier, when present.</summary>
    public string? ResourceKey { get; init; }
    /// <summary>Gets whether the published policy permits the decision.</summary>
    public bool BeforeAllowed { get; init; }
    /// <summary>Gets whether the proposed policy permits the decision.</summary>
    public bool AfterAllowed { get; init; }
    /// <summary>Gets the published decision reason.</summary>
    public required string BeforeReason { get; init; }
    /// <summary>Gets the proposed decision reason.</summary>
    public required string AfterReason { get; init; }
    /// <summary>Gets whether both decisions were evaluated without unsupported policy or provider errors.</summary>
    public bool IsComplete { get; init; }
    /// <summary>Gets services declaring the checked permission or exact service resource.</summary>
    public IReadOnlyList<string> AffectedServiceKeys { get; init; } = [];
}
