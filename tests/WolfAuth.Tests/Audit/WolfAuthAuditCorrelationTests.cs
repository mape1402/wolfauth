using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using WolfAuth.AspNetCore;
using WolfAuth.Tests.Governance;

namespace WolfAuth.Tests.Audit;

/// <summary>Verifies correlation across actual identity, assignment, decision and ownership audit boundaries.</summary>
public sealed class WolfAuthAuditCorrelationTests
{
    /// <summary>Rejects an empty operation identifier.</summary>
    [Fact]
    public void EmptyCorrelationIsRejected() => Assert.Throws<ArgumentException>(() => new WolfAuthAuditContext(Guid.Empty));

    /// <summary>One request shares a context while another request receives an independent identifier.</summary>
    [Fact]
    public void ContextIsScoped()
    {
        using var provider = new ServiceCollection().AddWolfAuth().BuildServiceProvider();
        using var first = provider.CreateScope();
        using var second = provider.CreateScope();
        var context = first.ServiceProvider.GetRequiredService<WolfAuthAuditContext>();
        Assert.Same(context, first.ServiceProvider.GetRequiredService<WolfAuthAuditContext>());
        Assert.NotEqual(context.CorrelationId, second.ServiceProvider.GetRequiredService<WolfAuthAuditContext>().CorrelationId);
    }

    /// <summary>Correlation metadata cannot supply an empty, arbitrary or multiple-value operation identifier.</summary>
    [Theory]
    [InlineData("invalid")]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    [InlineData("two-values")]
    public void InvalidHeadersReceiveAnIndependentContext(string value)
    {
        using var provider = new ServiceCollection().AddWolfAuth().BuildServiceProvider();
        var http = new DefaultHttpContext();
        http.Request.Headers["X-WolfAuth-Correlation-Id"] = value == "two-values"
            ? new StringValues([Guid.NewGuid().ToString(), Guid.NewGuid().ToString()]) : value;
        provider.GetRequiredService<IHttpContextAccessor>().HttpContext = http;
        using var scope = provider.CreateScope();
        Assert.NotEqual(Guid.Empty, scope.ServiceProvider.GetRequiredService<WolfAuthAuditContext>().CorrelationId);
    }

    /// <summary>A valid incoming correlation is preserved without changing the authenticated principal.</summary>
    [Fact]
    public void IncomingCorrelationIsPreserved()
    {
        using var provider = new ServiceCollection().AddWolfAuth().BuildServiceProvider();
        var id = Guid.NewGuid();
        var http = new DefaultHttpContext();
        http.Request.Headers["X-WolfAuth-Correlation-Id"] = id.ToString();
        provider.GetRequiredService<IHttpContextAccessor>().HttpContext = http;
        using var scope = provider.CreateScope();
        Assert.Equal(id, scope.ServiceProvider.GetRequiredService<WolfAuthAuditContext>().CorrelationId);
        Assert.False(http.User.Identity?.IsAuthenticated ?? false);
    }

    /// <summary>A host-provided operation context remains authoritative over HTTP metadata.</summary>
    [Fact]
    public void HostContextCanBeProvidedExplicitly()
    {
        var context = new WolfAuthAuditContext();
        using var provider = new ServiceCollection().AddScoped(_ => context).AddWolfAuth().BuildServiceProvider();
        using var scope = provider.CreateScope();
        Assert.Same(context, scope.ServiceProvider.GetRequiredService<WolfAuthAuditContext>());
    }

    /// <summary>Persisted identity and grant events share a host identifier with allowed and denied decisions.</summary>
    [Fact]
    public async Task IdentityAssignmentsAndDecisionsShareCorrelation()
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        var context = new WolfAuthAuditContext();
        var evaluator = new WolfAuthAuditingEvaluator(new WolfAuthEvaluator(fixture.Registry,
            new WolfAuthEffectiveAccessResolver(fixture.Store, fixture.Registry, fixture.Policy), fixture.Policy),
            fixture.Store, auditContext: context);
        var administration = new WolfAuthAdministrationService(fixture.Store,
            new WolfAuthAssignmentValidator(fixture.Registry), evaluator, fixture.Store, fixture.Store, fixture.Store,
            auditContext: context, options: fixture.Policy);
        await new WolfAuthIdentityAuditService(fixture.Store, fixture.Store, fixture.Policy).RecordAsync(new()
        { Action = WolfAuthAuditAction.SignInSucceeded, SubjectId = "alice", CorrelationId = context.CorrelationId });
        Assert.False((await evaluator.CanAsync(WolfAuthEvaluationContext.ForPermission(fixture.Subject("alice"), "orders.read")
            with { PolicyVersion = "v1" })).IsAllowed);
        Assert.True((await administration.UpsertAssignmentAsync(new()
        { Assignment = fixture.Grant("alice", "orders.read"), ActorSubjectId = "admin" })).Succeeded);
        Assert.True((await evaluator.CanAsync(WolfAuthEvaluationContext.ForPermission(fixture.Subject("alice"), "orders.read")
            with { PolicyVersion = "v1" })).IsAllowed);
        await fixture.Store.CommitAsync();
        var records = await fixture.Store.GetRecentAsync();
        Assert.Equal(4, records.Count);
        Assert.All(records, record => Assert.Equal(context.CorrelationId.ToString("n"), record.CorrelationId));
        Assert.All(records, record => Assert.Equal("v1", record.Metadata["policyVersion"]));
        var grant = Assert.Single(records, record => record.Action == WolfAuthAuditAction.AssignmentUpserted);
        Assert.Equal(new WolfAuthSubjectId("admin"), grant.ActorSubjectId);
        Assert.Equal("v1", grant.Metadata["policyVersion"]);
        Assert.All(records.Where(record => record.Action == WolfAuthAuditAction.AuthorizationEvaluated), record =>
        {
            Assert.Equal(new WolfAuthSubjectId("alice"), record.ActorSubjectId);
            Assert.Equal("v1", record.Metadata["policyVersion"]);
            Assert.False(string.IsNullOrWhiteSpace(record.Metadata["reason"]));
        });
    }

    /// <summary>Ownership creation, transfer and denied governance carry the same actor, version and operation correlation.</summary>
    [Fact]
    public async Task OwnershipAndGovernanceShareCorrelation()
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        var context = new WolfAuthAuditContext();
        var store = new WolfAuth.EntityFrameworkCore.WolfAuthEntityFrameworkStore(fixture.Context, context);
        var evaluator = new WolfAuthEvaluator(fixture.Registry,
            new WolfAuthEffectiveAccessResolver(store, fixture.Registry, fixture.Policy), fixture.Policy);
        var service = new WolfAuthGovernanceService(store, evaluator, fixture.Registry, fixture.Policy, auditContext: context);
        Assert.True((await service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.CreateOwnership,
            Ownership = new() { ResourceKey = "orders:1", TeamKey = "alpha" } })).Succeeded);
        Assert.True((await service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.TransferOwnership,
            ExpectedTeamKey = "alpha", Ownership = new() { ResourceKey = "orders:1", TeamKey = "beta" } })).Succeeded);
        Assert.False((await service.ApplyAsync("alice", new() { Operation = WolfAuthGovernanceOperation.TransferOwnership,
            ExpectedTeamKey = "beta", Ownership = new() { ResourceKey = "orders:1", TeamKey = "alpha" } })).Succeeded);
        var records = await store.GetRecentAsync();
        Assert.Equal(5, records.Count);
        Assert.All(records, record =>
        {
            Assert.Equal(context.CorrelationId.ToString("n"), record.CorrelationId);
            Assert.Equal("v1", record.Metadata["policyVersion"]);
            Assert.NotNull(record.ActorSubjectId);
        });
        var transfer = Assert.Single(records, record => record.Action == WolfAuthAuditAction.ResourceOwnershipTransferred);
        Assert.Equal(new WolfAuthSubjectId("admin"), transfer.ActorSubjectId);
        Assert.Equal("alpha", transfer.Metadata["previousTeamKey"]);
        Assert.Equal("beta", transfer.Metadata["newTeamKey"]);
        Assert.Equal("beta", (await store.FindOwnershipAsync("orders:1"))!.TeamKey);
    }

    /// <summary>The remote decision request forwards the host correlation even when the provider denies the request.</summary>
    [Fact]
    public async Task RemoteDecisionForwardsCorrelationAndFailsClosed()
    {
        var context = new WolfAuthAuditContext();
        using var client = new HttpClient(new CorrelationHandler(context.CorrelationId)) { BaseAddress = new("https://authority.test/") };
        var evaluator = new WolfAuthRemoteEvaluator(client, new() { Scope = new() { TenantKey = "tenant", EnvironmentKey = "qa" } },
            new ServiceTokens(), auditContext: context);
        var result = await evaluator.CanAsync(WolfAuthEvaluationContext.ForPermission(
            new() { SubjectId = "alice", Provider = "test", ExternalUserId = "alice" }, "orders.read"));
        Assert.False(result.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
    }

    /// <summary>The same correlation reaches remote governance without converting a remote error into success.</summary>
    [Fact]
    public async Task RemoteGovernanceForwardsCorrelationAndFailsClosed()
    {
        var context = new WolfAuthAuditContext();
        using var client = new HttpClient(new CorrelationHandler(context.CorrelationId)) { BaseAddress = new("https://authority.test/") };
        var service = new WolfAuthRemoteGovernanceService(client,
            new() { Scope = new() { TenantKey = "tenant", EnvironmentKey = "qa" } }, new() { PolicyVersion = "v1" },
            new ServiceTokens(), context);
        Assert.False((await service.GetSnapshotAsync("alice")).Succeeded);
    }

    private sealed class CorrelationHandler(Guid id) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(id.ToString("n"), Assert.Single(request.Headers.GetValues("X-WolfAuth-Correlation-Id")));
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
        }
    }

    private sealed class ServiceTokens : IWolfAuthRemoteServiceTokenProvider
    {
        public ValueTask<string?> GetBearerTokenAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult<string?>("fixture-service");
    }
}
