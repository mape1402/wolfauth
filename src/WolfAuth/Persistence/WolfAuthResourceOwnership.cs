namespace WolfAuth;

/// <summary>
/// Identifies the local team responsible for a host resource.
/// </summary>
public sealed record WolfAuthResourceOwnership
{
    /// <summary>
    /// Gets the host-defined stable resource key.
    /// </summary>
    public required string ResourceKey { get; init; }

    /// <summary>
    /// Gets the owning local team key.
    /// </summary>
    public required string TeamKey { get; init; }
}
