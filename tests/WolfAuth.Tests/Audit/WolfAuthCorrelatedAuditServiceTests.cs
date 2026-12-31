using WolfAuth.Tests.Governance;

namespace WolfAuth.Tests.Audit;

/// <summary>Verifies protected correlation selection and fail-closed policy boundaries using real persistence.</summary>
public sealed class WolfAuthCorrelatedAuditServiceTests
{
    /// <summary>An authorized query returns matching whitelisted evidence, newest first, within the requested bound.</summary>
    [Fact]
    public async Task ReadFiltersCorrelationBeforeApplyingTheLimit()
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        var id = Guid.NewGuid();
        await fixture.Store.AppendAsync(Record(id, "first", DateTimeOffset.UtcNow.AddMinutes(-1)));
        await fixture.Store.AppendAsync(Record(Guid.NewGuid(), "other", DateTimeOffset.UtcNow.AddMinutes(1)));
        await fixture.Store.AppendAsync(Record(id, "latest", DateTimeOffset.UtcNow));
        await fixture.Store.CommitAsync();
        var result = await Service(fixture).ReadAsync("admin", new() { CorrelationId = id, Take = 1 });
        Assert.True(result.Succeeded);
        Assert.Equal("v1", result.PolicyVersion);
        var entry = Assert.Single(result.Value!);
        Assert.Equal("latest", entry.AuditId);
        Assert.Equal(id, entry.CorrelationId);
        Assert.Equal("v1", entry.PolicyVersion);
        Assert.Equal("AllowedByAdministratorOverride", entry.Reason);
        Assert.Equal(new WolfAuthSubjectId("admin"), entry.ActorSubjectId);
        Assert.DoesNotContain("fixture-private", System.Text.Json.JsonSerializer.Serialize(entry));
    }

    /// <summary>Neither an unprivileged, unknown nor inactive subject can read audit evidence.</summary>
    [Theory]
    [InlineData("alice")]
    [InlineData("unknown")]
    [InlineData("inactive")]
    public async Task ReadDeniesActorsWithoutFreshAccess(string actor)
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        await fixture.Store.UpsertSubjectAsync(new() { Subject = fixture.Subject("inactive"), IsActive = false });
        await fixture.Store.CommitAsync();
        var result = await Service(fixture).ReadAsync(actor, new() { CorrelationId = Guid.NewGuid() });
        Assert.False(result.Succeeded);
        Assert.Null(result.Value);
    }

    /// <summary>Invalid query bounds and empty identifiers never disclose events.</summary>
    [Theory]
    [InlineData(0, false)]
    [InlineData(101, false)]
    [InlineData(1, true)]
    public async Task ReadRejectsInvalidQuery(int take, bool empty)
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        var result = await Service(fixture).ReadAsync("admin", new() { CorrelationId = empty ? Guid.Empty : Guid.NewGuid(), Take = take });
        Assert.False(result.Succeeded);
        Assert.Equal("invalid-query", result.Reason);
        Assert.Null(result.Value);
    }

    /// <summary>Malformed, degraded, wrong-permission and wrong-version policy results fail closed.</summary>
    [Theory]
    [InlineData("degraded")]
    [InlineData("permission")]
    [InlineData("version")]
    [InlineData("scope")]
    [InlineData("inconsistent")]
    [InlineData("unknown")]
    [InlineData("exception")]
    [InlineData("policy-key")]
    [InlineData("null")]
    [InlineData("denied-as-allowed")]
    [InlineData("missing-permission")]
    public async Task ReadRejectsInvalidPolicyResponses(string behavior)
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        var result = await Service(fixture, new InvalidEvaluator(behavior)).ReadAsync("admin", new() { CorrelationId = Guid.NewGuid() });
        Assert.False(result.Succeeded);
        Assert.Null(result.Value);
        Assert.Equal(behavior == "exception" ? "provider-error" : "policy-error", result.Reason);
    }

    /// <summary>Cancellation remains cancellation rather than a successful empty audit result.</summary>
    [Fact]
    public async Task ReadPropagatesCancellation()
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await Service(fixture).ReadAsync("admin",
            new() { CorrelationId = Guid.NewGuid() }, cancellation.Token));
    }

    private WolfAuthCorrelatedAuditService Service(WolfAuthGovernanceFixture fixture, IWolfAuthEvaluator? evaluator = null) => new(
        fixture.Store, evaluator ?? new WolfAuthEvaluator(fixture.Registry,
            new WolfAuthEffectiveAccessResolver(fixture.Store, fixture.Registry, fixture.Policy), fixture.Policy), fixture.Store, fixture.Policy);

    private WolfAuthAuditRecord Record(Guid id, string key, DateTimeOffset time) => new()
    {
        AuditId = key, Action = WolfAuthAuditAction.AuthorizationEvaluated, ActorSubjectId = "admin", Succeeded = true,
        Message = "fixture-private", OccurredAt = time,
        Metadata = new Dictionary<string, string> { ["correlationId"] = id.ToString("n"), ["reason"] = "AllowedByAdministratorOverride",
            ["policyVersion"] = "v1", ["arbitrary"] = "fixture-private" }
    };

    private sealed class InvalidEvaluator(string behavior) : IWolfAuthEvaluator
    {
        public ValueTask<WolfAuthEvaluationResult> CanAsync(WolfAuthEvaluationContext context, CancellationToken cancellationToken = default)
        {
            if (behavior == "null") return ValueTask.FromResult<WolfAuthEvaluationResult>(null!);
            if (behavior == "exception") throw new InvalidOperationException("fixture-provider-error");
            return ValueTask.FromResult(new WolfAuthEvaluationResult
            {
                IsAllowed = behavior != "inconsistent", Reason = behavior switch
                { "degraded" => WolfAuthEvaluationReason.AllowedByDegradedCache, "unknown" => (WolfAuthEvaluationReason)999,
                    "denied-as-allowed" => WolfAuthEvaluationReason.DeniedMissingPermission, _ => WolfAuthEvaluationReason.Allowed },
                PermissionKey = behavior == "missing-permission" ? (WolfAuthPermissionKey?)null : behavior == "permission" ? "other.read" : context.PermissionKey,
                PolicyKey = behavior == "policy-key" ? new WolfAuthPolicyKey("other") : (WolfAuthPolicyKey?)null,
                ScopeKey = behavior == "scope" ? new WolfAuthScopeKey("other") : context.ScopeKey,
                PolicyVersion = behavior == "version" ? "old" : behavior == "null-version" ? null : "v1"
            });
        }
        public ValueTask<WolfAuthEffectiveAccess> GetEffectiveAccessAsync(WolfAuthSubject subject, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }

    /// <summary>A trusted local evaluator may rely on the explicitly supplied policy context instead of repeating its version.</summary>
    [Fact]
    public async Task LocalDecisionUsesItsExplicitVersionContext()
    {
        await using var fixture = new WolfAuthGovernanceFixture(); await fixture.SeedAsync();
        var id = Guid.NewGuid();
        await fixture.Store.AppendAsync(Record(id, "decision", DateTimeOffset.UtcNow) with
        { Metadata = new Dictionary<string, string> { ["correlationId"] = id.ToString("n"), ["decisionReason"] = "approved" } });
        await fixture.Store.CommitAsync();
        var result = await Service(fixture, new InvalidEvaluator("null-version")).ReadAsync("admin", new() { CorrelationId = id });
        Assert.True(result.Succeeded); Assert.Equal("v1", result.PolicyVersion);
        Assert.Equal("approved", Assert.Single(result.Value!).Reason);
    }

    /// <summary>Empty actors, missing policy versions and malformed queries are denied without data.</summary>
    [Theory]
    [InlineData("actor")]
    [InlineData("version")]
    [InlineData("query")]
    public async Task MissingContextFailsClosed(string invalid)
    {
        await using var fixture = new WolfAuthGovernanceFixture(); await fixture.SeedAsync();
        if (invalid == "version") fixture.Policy.PolicyVersion = null;
        var result = await Service(fixture).ReadAsync(invalid == "actor" ? default : new("admin"),
            invalid == "query" ? null! : new() { CorrelationId = Guid.NewGuid() });
        Assert.False(result.Succeeded); Assert.Null(result.Value);
    }

    /// <summary>Unknown legacy actions and malformed correlation metadata do not enter the evidence projection.</summary>
    [Fact]
    public async Task InvalidStoredEvidenceIsFiltered()
    {
        await using var fixture = new WolfAuthGovernanceFixture(); await fixture.SeedAsync();
        var id = Guid.NewGuid();
        await fixture.Store.AppendAsync(Record(id, "unknown", DateTimeOffset.UtcNow) with { Action = (WolfAuthAuditAction)999 });
        await fixture.Store.AppendAsync(Record(id, "malformed", DateTimeOffset.UtcNow) with { Metadata = new Dictionary<string, string> { ["correlationId"] = "invalid" } });
        await fixture.Store.CommitAsync();
        Assert.Empty((await Service(fixture).ReadAsync("admin", new() { CorrelationId = id })).Value!);
    }
}
