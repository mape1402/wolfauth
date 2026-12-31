using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using WolfAuth.AspNetCore;
using WolfAuth.Tests.Audit;
using WolfAuth.Tests.Governance;

namespace WolfAuth.Tests.Migration;

/// <summary>Exercises the complete migration contract over authenticated HTTP with real actor and persistence boundaries.</summary>
public sealed class WolfAuthPolicyMigrationApiTests
{
    /// <summary>One unchanged abstraction exports, compares, imports and rolls back through a real authority pipeline.</summary>
    [Fact]
    public async Task RemoteMigrationRunsTheCompleteRoundTrip()
    {
        await using var source = new WolfAuthGovernanceFixture();
        await using var target = new WolfAuthGovernanceFixture();
        await source.SeedAsync(); await target.SeedAsync();
        await source.Store.UpsertAssignmentAsync(source.Grant("alice", "orders.read"));
        await source.Store.CommitAsync();
        using var sourceApi = new WolfAuthAuditApiFixture(source);
        using var targetApi = new WolfAuthAuditApiFixture(target);
        using var sourceClient = sourceApi.Server.CreateClient();
        using var targetClient = targetApi.Server.CreateClient();
        var context = new WolfAuthAuditContext();
        var from = Remote(sourceClient, sourceApi.Scope, source.Policy, context);
        var to = Remote(targetClient, targetApi.Scope, target.Policy, context);
        var sourceResult = await from.ExportAsync("admin");
        var targetResult = await to.ExportAsync("admin");
        Assert.True(sourceResult.Succeeded); Assert.True(targetResult.Succeeded);
        var comparison = await to.CompareAsync("admin", sourceResult.Value!, [Check()]);
        Assert.True(comparison.Succeeded);
        Assert.True(Assert.Single(comparison.Value!.Impacts).AfterAllowed);
        Assert.Null(await target.Store.FindAssignmentAsync("alice:orders.read"));
        var imported = await to.ImportAsync("admin", sourceResult.Value!, targetResult.Value!.StateStamp);
        Assert.True(imported.Succeeded);
        Assert.NotNull(await target.Store.FindAssignmentAsync("alice:orders.read"));
        var receipt = imported.Value!;
        Assert.True((await to.ImportAsync("admin", receipt.RollbackPackage, receipt.AppliedStateStamp)).Succeeded);
        Assert.Null(await target.Store.FindAssignmentAsync("alice:orders.read"));
        var records = (await target.Store.GetRecentAsync()).Where(record => record.Action is
            WolfAuthAuditAction.PolicyExported or WolfAuthAuditAction.PolicyImported or WolfAuthAuditAction.PolicyMigrationCompared).ToArray();
        Assert.All(records, record =>
        {
            Assert.Equal(context.CorrelationId.ToString("n"), record.CorrelationId);
            Assert.Equal(new WolfAuthSubjectId("admin"), record.ActorSubjectId);
            Assert.Equal("v1", record.Metadata["policyVersion"]);
        });
    }

    /// <summary>Both migration API surfaces require authentication.</summary>
    [Theory]
    [InlineData("host")]
    [InlineData("remote")]
    public async Task MigrationEndpointsRequireAuthentication(string mode)
    {
        await using var host = new WolfAuthGovernanceFixture();
        using var api = new WolfAuthAuditApiFixture(host);
        using var client = api.Server.CreateClient();
        var response = mode == "host" ? await client.GetAsync("/wolfauth/migration/")
            : await client.PostAsJsonAsync("/wolfauth/v1/migration/export", new { });
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    /// <summary>Submitted actor fields cannot impersonate an administrator on host migration APIs.</summary>
    [Fact]
    public async Task HostApiUsesTheAuthenticatedActor()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        using var adminApi = new WolfAuthAuditApiFixture(host);
        using var adminClient = adminApi.Server.CreateClient();
        var package = (await Remote(adminClient, adminApi.Scope, host.Policy, new()).ExportAsync("admin")).Value!;
        using var api = new WolfAuthAuditApiFixture(host, "alice");
        using var client = api.Server.CreateClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", "fixture-service");
        var response = await client.PostAsJsonAsync("/wolfauth/migration/import", new
        { package, expectedTargetStateStamp = package.StateStamp, actorSubjectId = "admin" }, new WolfAuthGovernanceJson().Create());
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.False(body.RootElement.GetProperty("succeeded").GetBoolean());
        Assert.Equal(JsonValueKind.Null, body.RootElement.GetProperty("value").ValueKind);
    }

    /// <summary>The authority validates scope, policy version, actor and operation shape before execution.</summary>
    [Theory]
    [InlineData("scope", 403)]
    [InlineData("version", 409)]
    [InlineData("actor", 400)]
    [InlineData("payload", 400)]
    [InlineData("operation", 400)]
    public async Task AuthorityRejectsInvalidEnvelope(string invalid, int expected)
    {
        await using var host = new WolfAuthGovernanceFixture();
        using var api = new WolfAuthAuditApiFixture(host);
        using var client = api.Server.CreateClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", "fixture-service");
        var request = new WolfAuthRemotePolicyMigrationRequest { Scope = api.Scope, ActorSubjectId = "admin", ExpectedPolicyVersion = "v1" };
        request = invalid switch
        {
            "scope" => request with { Scope = api.Scope with { TenantKey = "other" } },
            "version" => request with { ExpectedPolicyVersion = "old" },
            "actor" => request with { ActorSubjectId = default },
            "payload" => request with { ExpectedTargetStateStamp = "unexpected" },
            _ => request
        };
        var response = await client.PostAsJsonAsync("/wolfauth/v1/migration/" + (invalid == "operation" ? "unknown" : "export"),
            request, new WolfAuthGovernanceJson().Create());
        Assert.Equal(expected, (int)response.StatusCode);
    }

    private IWolfAuthPolicyMigrationService Remote(HttpClient client, WolfAuthRemoteScope scope, WolfAuthOptions options, WolfAuthAuditContext context) =>
        new WolfAuthRemotePolicyMigrationService(client, new() { Scope = scope }, options, new WolfAuthAuditApiFixture.Tokens(), context);
    private WolfAuthGovernanceSimulationCheck Check() => new() { CheckId = "read", SubjectId = "alice", PermissionKey = "orders.read" };
}
