using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using WolfAuth.AspNetCore;
using WolfAuth.Tests.Governance;

namespace WolfAuth.Tests.Audit;

/// <summary>Exercises actual HTTP authentication, scope/version binding and actor isolation in both query modes.</summary>
public sealed class WolfAuthAuditApiTests
{
    /// <summary>The remote abstraction obtains the same correlated evidence through an authenticated authority.</summary>
    [Fact]
    public async Task RemoteQueryReadsAuthorizedCorrelation()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var id = Guid.NewGuid();
        await host.Store.AppendAsync(new() { AuditId = "event", Action = WolfAuthAuditAction.GovernanceChanged,
            ActorSubjectId = "admin", Metadata = new Dictionary<string, string> { ["correlationId"] = id.ToString("n"), ["policyVersion"] = "v1" } });
        await host.Store.CommitAsync();
        using var api = new WolfAuthAuditApiFixture(host);
        using var client = api.Server.CreateClient();
        IWolfAuthCorrelatedAuditService service = new WolfAuthRemoteCorrelatedAuditService(client, new() { Scope = api.Scope },
            host.Policy, new WolfAuthAuditApiFixture.Tokens(), new());
        var result = await service.ReadAsync("admin", new() { CorrelationId = id });
        Assert.True(result.Succeeded);
        Assert.Equal("event", Assert.Single(result.Value!).AuditId);
        Assert.False((await service.ReadAsync("alice", new() { CorrelationId = id })).Succeeded);
    }

    /// <summary>Both authority and host APIs reject missing service authentication.</summary>
    [Theory]
    [InlineData("/wolfauth/audit/query")]
    [InlineData("/wolfauth/v1/audit/query")]
    public async Task ApiRequiresAuthentication(string path)
    {
        await using var host = new WolfAuthGovernanceFixture();
        using var api = new WolfAuthAuditApiFixture(host);
        using var client = api.Server.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync(path, new { })).StatusCode);
    }

    /// <summary>A host body cannot impersonate a privileged actor.</summary>
    [Fact]
    public async Task HostApiIgnoresSubmittedActor()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        using var api = new WolfAuthAuditApiFixture(host, "alice");
        using var client = api.Server.CreateClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", "fixture-service");
        var response = await client.PostAsJsonAsync("/wolfauth/audit/query", new { correlationId = Guid.NewGuid(), actorSubjectId = "admin" });
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.False(body.RootElement.GetProperty("succeeded").GetBoolean());
        Assert.Equal(JsonValueKind.Null, body.RootElement.GetProperty("value").ValueKind);
    }

    /// <summary>The authority refuses mismatched scope and policy version before reading events.</summary>
    [Theory]
    [InlineData("scope", 403)]
    [InlineData("version", 409)]
    public async Task AuthorityRejectsWrongBinding(string mismatch, int expected)
    {
        await using var host = new WolfAuthGovernanceFixture();
        using var api = new WolfAuthAuditApiFixture(host);
        using var client = api.Server.CreateClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", "fixture-service");
        var json = new WolfAuthGovernanceJson().Create();
        var request = new WolfAuthRemoteAuditRequest { ActorSubjectId = "admin", Query = new() { CorrelationId = Guid.NewGuid() },
            Scope = mismatch == "scope" ? api.Scope with { TenantKey = "other" } : api.Scope,
            ExpectedPolicyVersion = mismatch == "version" ? "old" : "v1" };
        Assert.Equal(expected, (int)(await client.PostAsJsonAsync("/wolfauth/v1/audit/query", request, json)).StatusCode);
    }
}
