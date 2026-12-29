namespace WolfAuth.EntityFrameworkCore;

/// <summary>
/// Represents one persisted team membership.
/// </summary>
public sealed class WolfAuthTeamMembershipEntity
{
    /// <summary>
    /// Gets or sets the team key.
    /// </summary>
    public string TeamKey { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the member subject identifier.
    /// </summary>
    public string SubjectId { get; set; } = string.Empty;
}
