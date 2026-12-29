namespace WolfAuth.EntityFrameworkCore;

/// <summary>
/// Represents a persisted resource owner.
/// </summary>
public sealed class WolfAuthResourceOwnershipEntity
{
    /// <summary>
    /// Gets or sets the stable host resource key.
    /// </summary>
    public string ResourceKey { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the owning local team key.
    /// </summary>
    public string TeamKey { get; set; } = string.Empty;
}
