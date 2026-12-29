namespace WolfAuth;

/// <summary>
/// Associates a subject with a host-owned team.
/// </summary>
public sealed record WolfAuthTeamMembership
{
    /// <summary>
    /// Gets the team key.
    /// </summary>
    public required string TeamKey { get; init; }

    /// <summary>
    /// Gets the member subject identifier.
    /// </summary>
    public required WolfAuthSubjectId SubjectId { get; init; }
}
