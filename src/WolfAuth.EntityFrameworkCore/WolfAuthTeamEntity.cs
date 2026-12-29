namespace WolfAuth.EntityFrameworkCore;

/// <summary>
/// Represents a persisted WolfAuth team.
/// </summary>
public sealed class WolfAuthTeamEntity
{
    /// <summary>
    /// Gets or sets the stable team key.
    /// </summary>
    public string TeamKey { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the team name.
    /// </summary>
    public string DisplayName { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets whether the team is active.
    /// </summary>
    public bool IsActive { get; set; } = true;
}
