namespace WolfAuth;

/// <summary>Exposes an authorized administration view; persisted catalog definitions do not implicitly publish a policy.</summary>
public sealed record WolfAuthGovernanceSnapshot
{
    /// <summary>Gets the bounded-context inventory.</summary>
    public IReadOnlyList<WolfAuthBoundedContext> Contexts { get; init; } = [];
    /// <summary>Gets services and their explicit permission inventory.</summary>
    public IReadOnlyList<WolfAuthServiceDefinition> Services { get; init; } = [];
    /// <summary>Gets registered definitions merged with persisted administration overrides.</summary>
    public IReadOnlyList<WolfAuthPermission> Permissions { get; init; } = [];
    /// <summary>Gets registered roles merged with persisted administration overrides.</summary>
    public IReadOnlyList<WolfAuthRole> Roles { get; init; } = [];
    /// <summary>Gets registered policy metadata.</summary>
    public IReadOnlyList<WolfAuthPolicy> Policies { get; init; } = [];
    /// <summary>Gets known subject identifiers without exporting their arbitrary profile metadata.</summary>
    public IReadOnlyList<WolfAuthSubjectId> SubjectIds { get; init; } = [];
    /// <summary>Gets teams.</summary>
    public IReadOnlyList<WolfAuthTeam> Teams { get; init; } = [];
    /// <summary>Gets team membership.</summary>
    public IReadOnlyList<WolfAuthTeamMembership> Memberships { get; init; } = [];
    /// <summary>Gets explicit resource owners.</summary>
    public IReadOnlyList<WolfAuthResourceOwnership> Ownerships { get; init; } = [];
    /// <summary>Gets direct assignments used for proposed-policy evaluation.</summary>
    public IReadOnlyList<WolfAuthAssignment> Assignments { get; init; } = [];
    /// <summary>Gets recent governance changes and simulations without unrelated identity profile data.</summary>
    public IReadOnlyList<WolfAuthAuditRecord> RecentAudit { get; init; } = [];
    /// <summary>Gets whether the current actor may change administration data.</summary>
    public bool CanManage { get; init; }
    /// <summary>Gets whether the current actor may explicitly transfer owners.</summary>
    public bool CanTransfer { get; init; }
    /// <summary>Gets whether the current actor may simulate a proposed policy.</summary>
    public bool CanSimulate { get; init; }
}
