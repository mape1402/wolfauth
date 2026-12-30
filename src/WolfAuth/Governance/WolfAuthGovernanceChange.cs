namespace WolfAuth;

/// <summary>Describes one governance change without accepting a caller-supplied audit actor or policy version.</summary>
public sealed record WolfAuthGovernanceChange
{
    /// <summary>Gets the requested operation.</summary>
    public required WolfAuthGovernanceOperation Operation { get; init; }
    /// <summary>Gets a context definition when changing a context.</summary>
    public WolfAuthBoundedContext? Context { get; init; }
    /// <summary>Gets a service definition when changing a service.</summary>
    public WolfAuthServiceDefinition? Service { get; init; }
    /// <summary>Gets a permission definition when changing the catalog.</summary>
    public WolfAuthPermission? Permission { get; init; }
    /// <summary>Gets a role definition when changing the catalog.</summary>
    public WolfAuthRole? Role { get; init; }
    /// <summary>Gets a team definition when changing a team.</summary>
    public WolfAuthTeam? Team { get; init; }
    /// <summary>Gets the exact membership being added or removed.</summary>
    public WolfAuthTeamMembership? Member { get; init; }
    /// <summary>Gets the explicit resource and destination team for an ownership operation.</summary>
    public WolfAuthResourceOwnership? Ownership { get; init; }
    /// <summary>Gets the expected existing team for an explicit transfer.</summary>
    public string? ExpectedTeamKey { get; init; }
    /// <summary>Gets the owner for a newly created catalog resource; updates cannot implicitly transfer ownership.</summary>
    public string? InitialOwnerTeamKey { get; init; }
}
