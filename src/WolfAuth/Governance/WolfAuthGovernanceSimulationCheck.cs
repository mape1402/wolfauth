namespace WolfAuth;

/// <summary>Identifies one explicit subject/action/resource decision to compare before policy publication.</summary>
public sealed record WolfAuthGovernanceSimulationCheck
{
    /// <summary>Gets the caller's stable comparison identifier.</summary>
    public required string CheckId { get; init; }
    /// <summary>Gets the known subject to evaluate.</summary>
    public required WolfAuthSubjectId SubjectId { get; init; }
    /// <summary>Gets whether the check targets a permission or host policy.</summary>
    public WolfAuthEvaluationKind Kind { get; init; } = WolfAuthEvaluationKind.Permission;
    /// <summary>Gets the requested permission for permission checks.</summary>
    public WolfAuthPermissionKey? PermissionKey { get; init; }
    /// <summary>Gets the requested policy for policy checks.</summary>
    public WolfAuthPolicyKey? PolicyKey { get; init; }
    /// <summary>Gets the permission scope.</summary>
    public WolfAuthScopeKey ScopeKey { get; init; } = WolfAuthScopeKey.Global;
    /// <summary>Gets the explicit host resource, when checking resource access.</summary>
    public WolfAuthResourceReference? Resource { get; init; }
}
