using System.Text.Json;

namespace WolfAuth;

/// <summary>
/// Caches versioned remote decisions for a bounded lifetime and invalidates on policy change.
/// </summary>
public sealed class WolfAuthRemoteDecisionCache
{
    private readonly Dictionary<CacheKey, CacheEntry> _entries = new();
    private readonly Dictionary<WolfAuthRemoteScope, VersionState> _versions = new();
    private readonly Dictionary<WolfAuthRemoteScope, long> _generations = new();
    private readonly object _gate = new();
    private readonly TimeSpan _timeToLive;
    private readonly TimeProvider _clock;

    /// <summary>
    /// Initializes the cache with an explicit lifetime and time source.
    /// </summary>
    /// <param name="timeToLive">The maximum lifetime of a cached decision.</param>
    /// <param name="clock">The time source, or the system clock when omitted.</param>
    public WolfAuthRemoteDecisionCache(TimeSpan timeToLive, TimeProvider? clock = null)
    {
        if (timeToLive <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(timeToLive));
        _timeToLive = timeToLive;
        _clock = clock ?? TimeProvider.System;
    }

    /// <summary>
    /// Attempts to read a non-expired decision for the exact subject, scope and request.
    /// </summary>
    /// <param name="scope">The tenant and environment.</param>
    /// <param name="context">The authorization request.</param>
    /// <param name="result">The cached result when available.</param>
    /// <returns>True only when a current matching decision exists.</returns>
    public bool TryGet(WolfAuthRemoteScope scope, WolfAuthEvaluationContext context,
        out WolfAuthEvaluationResult result)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(context);
        var key = CreateKey(scope, context);
        var now = _clock.GetUtcNow();
        lock (_gate)
        {
            if (_entries.TryGetValue(key, out var entry) &&
                entry.ExpiresAt > now &&
                _versions.TryGetValue(scope, out var version) &&
                !version.Conflict && version.PolicyVersion == entry.Result.PolicyVersion)
            {
                result = entry.Result;
                return true;
            }

            _entries.Remove(key);
        }

        result = null!;
        return false;
    }

    /// <summary>
    /// Captures the scope generation before a remote request so later invalidation rejects its stale response.
    /// </summary>
    /// <param name="scope">The tenant and environment.</param>
    /// <returns>The current scope generation.</returns>
    public long GetGeneration(WolfAuthRemoteScope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        lock (_gate) return _generations.GetValueOrDefault(scope);
    }

    /// <summary>
    /// Stores a remote decision only when its version agrees with the observed scope version.
    /// </summary>
    /// <param name="scope">The tenant and environment.</param>
    /// <param name="context">The authorization request.</param>
    /// <param name="result">The verified remote result.</param>
    /// <param name="expectedGeneration">The generation captured before the remote request.</param>
    public void Set(WolfAuthRemoteScope scope, WolfAuthEvaluationContext context,
        WolfAuthEvaluationResult result, long? expectedGeneration = null)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(result);
        if (string.IsNullOrWhiteSpace(result.PolicyVersion) ||
            result.Reason is WolfAuthEvaluationReason.DeniedRemoteUnavailable or
                WolfAuthEvaluationReason.DeniedRemoteInvalidResponse) return;

        var generation = expectedGeneration ?? GetGeneration(scope);
        var expiresAt = _clock.GetUtcNow().Add(_timeToLive);
        lock (_gate)
        {
            if (_generations.GetValueOrDefault(scope) != generation) return;
            if (!_versions.TryGetValue(scope, out var version))
            {
                version = new VersionState(result.PolicyVersion, false, null);
                _versions.Add(scope, version);
            }

            if (version.PolicyVersion != result.PolicyVersion)
            {
                ClearScope(scope);
                _versions[scope] = version with { Conflict = true };
                return;
            }

            if (version.Conflict) return;
            _entries[CreateKey(scope, context)] = new CacheEntry(result, expiresAt);
        }
    }

    /// <summary>
    /// Invalidates decisions after the host confirms an active policy version change.
    /// </summary>
    /// <param name="scope">The changed tenant and environment.</param>
    /// <param name="policyVersion">The newly active version.</param>
    public void Invalidate(WolfAuthRemoteScope scope, string policyVersion)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentException.ThrowIfNullOrWhiteSpace(policyVersion);
        var now = _clock.GetUtcNow();
        lock (_gate)
        {
            ClearScope(scope);
            _generations[scope] = _generations.GetValueOrDefault(scope) + 1;
            _versions[scope] = new VersionState(policyVersion, false, now);
        }
    }

    /// <summary>
    /// Clears a scope after an assignment change whose policy version is not yet known.
    /// </summary>
    /// <param name="scope">The changed tenant and environment.</param>
    public void Clear(WolfAuthRemoteScope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        lock (_gate)
        {
            ClearScope(scope);
            _generations[scope] = _generations.GetValueOrDefault(scope) + 1;
            _versions.Remove(scope);
        }
    }

    /// <summary>
    /// Gets the version, expiry and conflict status visible to the hosting service.
    /// </summary>
    /// <param name="scope">The tenant and environment.</param>
    /// <returns>A current cache status snapshot.</returns>
    public WolfAuthRemoteDecisionCacheStatus GetStatus(WolfAuthRemoteScope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        var now = _clock.GetUtcNow();
        lock (_gate)
        {
            _versions.TryGetValue(scope, out var version);
            if (version is null)
                return new WolfAuthRemoteDecisionCacheStatus { Scope = scope };

            DateTimeOffset[] usable = version.Conflict
                ? []
                : _entries.Where(item => item.Key.Scope == scope &&
                    item.Value.ExpiresAt > now &&
                    item.Value.Result.PolicyVersion == version.PolicyVersion)
                    .Select(item => item.Value.ExpiresAt).ToArray();
            return new WolfAuthRemoteDecisionCacheStatus
            {
                Scope = scope,
                PolicyVersion = version.PolicyVersion,
                VersionConflict = version.Conflict,
                EntryCount = usable.Length,
                EarliestExpiry = usable.Length == 0 ? null : usable.Min(),
                LastInvalidatedAt = version.LastInvalidatedAt
            };
        }
    }

    private void ClearScope(WolfAuthRemoteScope scope)
    {
        foreach (var key in _entries.Keys.Where(key => key.Scope == scope))
            _entries.Remove(key);
    }

    private static CacheKey CreateKey(WolfAuthRemoteScope scope, WolfAuthEvaluationContext context) =>
        new(scope, JsonSerializer.Serialize(context.Subject), context.Kind, context.PermissionKey,
            context.PolicyKey, context.ScopeKey,
            (context.Resource as WolfAuthResourceReference)?.ResourceKey,
            context.PolicyVersion);

    private sealed record CacheKey(
        WolfAuthRemoteScope Scope, string SubjectSnapshot, WolfAuthEvaluationKind Kind,
        WolfAuthPermissionKey? PermissionKey, WolfAuthPolicyKey? PolicyKey,
        WolfAuthScopeKey ScopeKey, string? ResourceKey, string? RequestedPolicyVersion);

    private sealed record CacheEntry(WolfAuthEvaluationResult Result, DateTimeOffset ExpiresAt);

    private sealed record VersionState(string PolicyVersion, bool Conflict,
        DateTimeOffset? LastInvalidatedAt);
}
