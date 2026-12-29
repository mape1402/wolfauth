namespace WolfAuth;

/// <summary>
/// Exposes the version and expiry state of one service's remote decision cache.
/// </summary>
public sealed record WolfAuthRemoteDecisionCacheStatus
{
    /// <summary>
    /// Gets the tenant and environment represented by this cache status.
    /// </summary>
    public required WolfAuthRemoteScope Scope { get; init; }

    /// <summary>
    /// Gets the most recently accepted policy version.
    /// </summary>
    public string? PolicyVersion { get; init; }

    /// <summary>
    /// Gets whether inconsistent remote versions disabled caching for this scope.
    /// </summary>
    public bool VersionConflict { get; init; }

    /// <summary>
    /// Gets the number of usable decisions remaining in the cache.
    /// </summary>
    public int EntryCount { get; init; }

    /// <summary>
    /// Gets the earliest expiration among usable decisions.
    /// </summary>
    public DateTimeOffset? EarliestExpiry { get; init; }

    /// <summary>
    /// Gets when an active policy change last invalidated this scope.
    /// </summary>
    public DateTimeOffset? LastInvalidatedAt { get; init; }
}
