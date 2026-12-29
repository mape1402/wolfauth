namespace WolfAuth;

/// <summary>
/// Presents a read-only view of locally persisted authorization data.
/// </summary>
public sealed record WolfAuthLocalStateSnapshot
{
    /// <summary>
    /// Gets stored subjects.
    /// </summary>
    public IReadOnlyList<WolfAuthStoredSubject> Subjects { get; init; } = [];

    /// <summary>
    /// Gets local teams.
    /// </summary>
    public IReadOnlyList<WolfAuthTeam> Teams { get; init; } = [];

    /// <summary>
    /// Gets team memberships.
    /// </summary>
    public IReadOnlyList<WolfAuthTeamMembership> TeamMemberships { get; init; } = [];

    /// <summary>
    /// Gets role definitions.
    /// </summary>
    public IReadOnlyList<WolfAuthRole> Roles { get; init; } = [];

    /// <summary>
    /// Gets permission definitions.
    /// </summary>
    public IReadOnlyList<WolfAuthPermission> Permissions { get; init; } = [];

    /// <summary>
    /// Gets assignments.
    /// </summary>
    public IReadOnlyList<WolfAuthAssignment> Assignments { get; init; } = [];

    /// <summary>
    /// Gets resource owners.
    /// </summary>
    public IReadOnlyList<WolfAuthResourceOwnership> ResourceOwnerships { get; init; } = [];

    /// <summary>
    /// Gets the most recent audit records.
    /// </summary>
    public IReadOnlyList<WolfAuthAuditRecord> RecentAudit { get; init; } = [];
}
