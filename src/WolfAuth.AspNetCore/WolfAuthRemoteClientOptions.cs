namespace WolfAuth.AspNetCore;

/// <summary>
/// Configures the tenant and environment used by a remote WolfAuth client.
/// </summary>
public sealed record WolfAuthRemoteClientOptions
{
    /// <summary>
    /// Gets the tenant and environment scope of this service.
    /// </summary>
    public required WolfAuthRemoteScope Scope { get; init; }

    /// <summary>
    /// Gets the optional lifetime for versioned remote decision caching.
    /// </summary>
    public TimeSpan? DecisionCacheTimeToLive { get; init; }
}
