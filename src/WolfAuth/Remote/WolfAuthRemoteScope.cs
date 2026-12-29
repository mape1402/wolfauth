namespace WolfAuth;

/// <summary>
/// Identifies the tenant and environment of a remote WolfAuth decision.
/// </summary>
public sealed record WolfAuthRemoteScope
{
    /// <summary>
    /// Gets the tenant key.
    /// </summary>
    public required string TenantKey { get; init; }

    /// <summary>
    /// Gets the environment key.
    /// </summary>
    public required string EnvironmentKey { get; init; }
}
