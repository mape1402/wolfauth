namespace WolfAuth;

/// <summary>
/// Represents a host-owned team in the local authorization directory.
/// </summary>
public sealed record WolfAuthTeam
{
    /// <summary>
    /// Gets the stable team key.
    /// </summary>
    public required string TeamKey { get; init; }

    /// <summary>
    /// Gets the team name shown to administrators.
    /// </summary>
    public required string DisplayName { get; init; }

    /// <summary>
    /// Gets whether the team can receive new ownership or assignments.
    /// </summary>
    public bool IsActive { get; init; } = true;
}
