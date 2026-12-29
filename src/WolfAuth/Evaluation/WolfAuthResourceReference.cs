namespace WolfAuth;

/// <summary>
/// Identifies a host resource whose local team ownership constrains access.
/// </summary>
public sealed record WolfAuthResourceReference
{
    /// <summary>
    /// Gets the stable host resource key.
    /// </summary>
    public required string ResourceKey { get; init; }
}
