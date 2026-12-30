namespace WolfAuth.Tests.Remote;

/// <summary>
/// Tests bounded remote decision caching and explicit policy-version invalidation.
/// </summary>
public sealed class WolfAuthRemoteDecisionCacheTests
{
    private static readonly WolfAuthRemoteScope Scope = new()
    { TenantKey = "tenant-a", EnvironmentKey = "qa" };

    /// <summary>
    /// A cache cannot be configured with an unbounded or negative lifetime.
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Constructor_RejectsNonPositiveLifetime(int seconds)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new WolfAuthRemoteDecisionCache(TimeSpan.FromSeconds(seconds)));
    }

    /// <summary>
    /// A cached decision is reused only for the same scoped request.
    /// </summary>
    [Fact]
    public void TryGet_ReturnsMatchingDecision()
    {
        var clock = new TestClock();
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromSeconds(30), clock);

        Assert.False(cache.TryGet(Scope, Context(), out _));
        cache.Set(Scope, Context(), Allowed("policy-1"));

        Assert.True(cache.TryGet(Scope, Context(), out var result));
        Assert.Equal("policy-1", result.PolicyVersion);
        Assert.Equal(1, cache.GetStatus(Scope).EntryCount);
        Assert.Equal(clock.GetUtcNow().AddSeconds(30), cache.GetStatus(Scope).EarliestExpiry);
    }

    /// <summary>
    /// A decision expires at the configured TTL even without an invalidation event.
    /// </summary>
    [Fact]
    public void TryGet_ExpiresAfterTimeToLive()
    {
        var clock = new TestClock();
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromSeconds(30), clock);
        cache.Set(Scope, Context(), Allowed("policy-1"));
        clock.Advance(TimeSpan.FromSeconds(30));

        Assert.Equal(0, cache.GetStatus(Scope).EntryCount);
        Assert.False(cache.TryGet(Scope, Context(), out _));
        Assert.Equal(0, cache.GetStatus(Scope).EntryCount);
    }

    /// <summary>
    /// Subject, tenant, environment and decision inputs separate cache keys.
    /// </summary>
    [Theory]
    [InlineData("tenant")]
    [InlineData("environment")]
    [InlineData("subject")]
    [InlineData("provider")]
    [InlineData("external-user")]
    [InlineData("claim")]
    [InlineData("group")]
    [InlineData("permission")]
    [InlineData("policy")]
    [InlineData("scope-key")]
    [InlineData("resource")]
    [InlineData("requested-version")]
    public void TryGet_DoesNotCrossRequestBoundary(string variant)
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        cache.Set(Scope, Context(), Allowed("policy-1"));
        var scope = variant switch
        {
            "tenant" => Scope with { TenantKey = "tenant-b" },
            "environment" => Scope with { EnvironmentKey = "uat" },
            _ => Scope
        };
        var context = variant switch
        {
            "subject" => Context() with { Subject = Subject("other-subject") },
            "provider" => Context() with { Subject = Subject() with { Provider = "other-provider" } },
            "external-user" => Context() with
            { Subject = Subject() with { ExternalUserId = "other-external-user" } },
            "claim" => Context() with { Subject = Subject() with
            { Claims = [new WolfAuthClaim { Type = "role", Value = "admin" }] } },
            "group" => Context() with { Subject = Subject() with
            { Groups = [new WolfAuthExternalGroup
            { Provider = "test", ExternalGroupId = "other-group" }] } },
            "permission" => Context() with { PermissionKey = "other.permission" },
            "policy" => WolfAuthEvaluationContext.ForPolicy(Subject(), "projects.policy"),
            "scope-key" => Context() with { ScopeKey = "project:other" },
            "resource" => Context() with
            { Resource = new WolfAuthResourceReference { ResourceKey = "project:other" } },
            "requested-version" => Context() with { PolicyVersion = "policy-0" },
            _ => Context()
        };

        Assert.False(cache.TryGet(scope, context, out _));
    }

    /// <summary>
    /// A confirmed policy change removes the old decision and accepts the new version.
    /// </summary>
    [Fact]
    public void Invalidate_ChangesVersionAndClearsScope()
    {
        var clock = new TestClock();
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1), clock);
        cache.Set(Scope, Context(), Allowed("policy-1"));
        var other = Scope with { TenantKey = "tenant-b" };
        cache.Set(other, Context(), Allowed("policy-1"));

        cache.Invalidate(Scope, "policy-2");

        Assert.False(cache.TryGet(Scope, Context(), out _));
        Assert.True(cache.TryGet(other, Context(), out _));
        Assert.Equal("policy-2", cache.GetStatus(Scope).PolicyVersion);
        Assert.Equal(clock.GetUtcNow(), cache.GetStatus(Scope).LastInvalidatedAt);
        cache.Set(Scope, Context(), Allowed("policy-2"));
        Assert.True(cache.TryGet(Scope, Context(), out _));
    }

    /// <summary>
    /// Inconsistent remote versions clear entries and make the conflict visible.
    /// </summary>
    [Fact]
    public void Set_RejectsVersionConflictUntilHostInvalidates()
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        cache.Set(Scope, Context(), Allowed("policy-1"));

        cache.Set(Scope, Context(), Allowed("policy-2"));
        cache.Set(Scope, Context(), Allowed("policy-1"));

        Assert.False(cache.TryGet(Scope, Context(), out _));
        Assert.True(cache.GetStatus(Scope).VersionConflict);
        Assert.Equal(0, cache.GetStatus(Scope).EntryCount);
        cache.Invalidate(Scope, "policy-2");
        Assert.False(cache.GetStatus(Scope).VersionConflict);
        cache.Set(Scope, Context(), Allowed("policy-2"));
        Assert.True(cache.TryGet(Scope, Context(), out _));
    }

    /// <summary>
    /// A missing version or remote error cannot be reused as a cached decision.
    /// </summary>
    [Theory]
    [InlineData("missing")]
    [InlineData("unavailable")]
    [InlineData("invalid")]
    public void Set_SkipsUnverifiableDecision(string variant)
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        var result = variant switch
        {
            "missing" => Allowed(""),
            "unavailable" => WolfAuthEvaluationResult.Deny(
                WolfAuthEvaluationReason.DeniedRemoteUnavailable) with { PolicyVersion = "policy-1" },
            _ => WolfAuthEvaluationResult.Deny(
                WolfAuthEvaluationReason.DeniedRemoteInvalidResponse) with { PolicyVersion = "policy-1" }
        };

        cache.Set(Scope, Context(), result);

        Assert.False(cache.TryGet(Scope, Context(), out _));
        Assert.Null(cache.GetStatus(Scope).PolicyVersion);
    }

    /// <summary>
    /// An assignment change clears cached decisions without guessing the next version.
    /// </summary>
    [Fact]
    public void Clear_RemovesCurrentDecisionAndVersion()
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        cache.Set(Scope, Context(), Allowed("policy-1"));

        cache.Clear(Scope);

        Assert.False(cache.TryGet(Scope, Context(), out _));
        Assert.Null(cache.GetStatus(Scope).PolicyVersion);
        cache.Set(Scope, Context(), Allowed("policy-2"));
        Assert.True(cache.TryGet(Scope, Context(), out _));
    }

    /// <summary>
    /// Clearing an empty scope does not evict another tenant's decision.
    /// </summary>
    [Fact]
    public void Clear_EmptyScopePreservesOtherTenant()
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        var other = Scope with { TenantKey = "tenant-b" };
        cache.Set(other, Context(), Allowed("policy-1"));

        cache.Clear(Scope);

        Assert.True(cache.TryGet(other, Context(), out _));
        Assert.Null(cache.GetStatus(Scope).PolicyVersion);
    }

    /// <summary>
    /// Clearing one populated scope leaves another populated tenant untouched.
    /// </summary>
    [Fact]
    public void Clear_PopulatedScopePreservesOtherTenant()
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        var other = Scope with { TenantKey = "tenant-b" };
        cache.Set(Scope, Context(), Allowed("policy-1"));
        cache.Set(other, Context(), Allowed("policy-1"));

        cache.Clear(Scope);

        Assert.False(cache.TryGet(Scope, Context(), out _));
        Assert.True(cache.TryGet(other, Context(), out _));
    }

    /// <summary>
    /// Invalidating an empty scope still records its newly active policy version.
    /// </summary>
    [Fact]
    public void Invalidate_EmptyScopeRecordsVersion()
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));

        cache.Invalidate(Scope, "policy-2");

        Assert.Equal("policy-2", cache.GetStatus(Scope).PolicyVersion);
        Assert.Equal(0, cache.GetStatus(Scope).EntryCount);
    }

    /// <summary>
    /// Status excludes an old decision inserted concurrently with a version change.
    /// </summary>
    [Fact]
    public void GetStatus_ExcludesRacingOldVersionEntry()
    {
        var clock = new TestClock();
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1), clock);
        clock.OnRead = () => cache.Invalidate(Scope, "policy-2");

        cache.Set(Scope, Context(), Allowed("policy-1"));

        Assert.Equal("policy-2", cache.GetStatus(Scope).PolicyVersion);
        Assert.Equal(0, cache.GetStatus(Scope).EntryCount);
        Assert.False(cache.TryGet(Scope, Context(), out _));
    }

    /// <summary>
    /// Status excludes a decision inserted after a concurrent assignment invalidation.
    /// </summary>
    [Fact]
    public void GetStatus_ExcludesRacingClearedVersionEntry()
    {
        var clock = new TestClock();
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1), clock);
        clock.OnRead = () => cache.Clear(Scope);

        cache.Set(Scope, Context(), Allowed("policy-1"));

        Assert.Null(cache.GetStatus(Scope).PolicyVersion);
        Assert.Equal(0, cache.GetStatus(Scope).EntryCount);
        Assert.False(cache.TryGet(Scope, Context(), out _));
    }

    /// <summary>Assignment invalidation affects only its own tenant's cached decisions.</summary>
    [Fact]
    public void Clear_PreservesOtherTenantDecisions()
    {
        var other = Scope with { TenantKey = "tenant-b" };
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        cache.Set(Scope, Context(), Allowed("policy-1"));
        cache.Set(other, Context(), Allowed("policy-1"));

        cache.Clear(Scope);

        Assert.False(cache.TryGet(Scope, Context(), out _));
        Assert.True(cache.TryGet(other, Context(), out var decision));
        Assert.True(decision.IsAllowed);
    }

    private static WolfAuthSubject Subject(string id = "subject-1") => new()
    { SubjectId = id, Provider = "test", ExternalUserId = id };

    private static WolfAuthEvaluationContext Context() =>
        WolfAuthEvaluationContext.ForPermission(Subject(), "projects.edit", resource:
            new WolfAuthResourceReference { ResourceKey = "project:42" });

    private static WolfAuthEvaluationResult Allowed(string version) =>
        WolfAuthEvaluationResult.Allow(WolfAuthEvaluationReason.AllowedByDirectPermission,
            permissionKey: "projects.edit") with { PolicyVersion = version };

    private sealed class TestClock : TimeProvider
    {
        private DateTimeOffset _now = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

        public Action? OnRead { get; set; }

        public override DateTimeOffset GetUtcNow()
        {
            var callback = OnRead;
            OnRead = null;
            callback?.Invoke();
            return _now;
        }

        public void Advance(TimeSpan amount) => _now = _now.Add(amount);
    }
}
