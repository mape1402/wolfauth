using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using WolfAuth.AspNetCore;
using WolfAuth.Tests.Audit;
using WolfAuth.Tests.Governance;

namespace WolfAuth.Tests.Migration;

/// <summary>Checks explicit Local/Remote composition and the current-actor host API boundaries.</summary>
public sealed class WolfAuthAuditMigrationCompositionTests
{
    /// <summary>Remote registration resolves both typed clients through the same interfaces without requiring a local migration store.</summary>
    [Fact]
    public void RemoteCompositionIsExplicit()
    {
        var services = new ServiceCollection();
        services.AddWolfAuth();
        services.AddSingleton(new WolfAuthRemoteClientOptions { Scope = new() { TenantKey = "tenant", EnvironmentKey = "qa" } });
        services.AddSingleton<IWolfAuthRemoteServiceTokenProvider>(new WolfAuthAuditApiFixture.Tokens());
        services.AddWolfAuthRemoteCorrelatedAudit().AddWolfAuthRemotePolicyMigration();
        using var provider = services.BuildServiceProvider(); using var scope = provider.CreateScope();
        Assert.IsType<WolfAuthRemoteCorrelatedAuditService>(scope.ServiceProvider.GetRequiredService<IWolfAuthCorrelatedAuditService>());
        Assert.IsType<WolfAuthRemotePolicyMigrationService>(scope.ServiceProvider.GetRequiredService<IWolfAuthPolicyMigrationService>());
    }

    /// <summary>Explicit null operation payloads are rejected at the authority boundary.</summary>
    [Theory]
    [InlineData("audit")]
    [InlineData("migration")]
    public async Task AuthorityRejectsNullPayloads(string operation)
    {
        await using var host = new WolfAuthGovernanceFixture(); await host.SeedAsync();
        using var api = new WolfAuthAuditApiFixture(host); using var client = api.Server.CreateClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", "fixture-service");
        var json = new WolfAuthGovernanceJson().Create();
        var response = operation == "audit"
            ? await client.PostAsJsonAsync("/wolfauth/v1/audit/query", new WolfAuthRemoteAuditRequest
              { Scope = api.Scope, ActorSubjectId = "admin", ExpectedPolicyVersion = "v1", Query = null! }, json)
            : await client.PostAsJsonAsync("/wolfauth/v1/migration/export", new WolfAuthRemotePolicyMigrationRequest
              { Scope = api.Scope, ActorSubjectId = "admin", ExpectedPolicyVersion = "v1", Checks = null! }, json);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    /// <summary>Local migration cannot silently substitute a non-atomic development store.</summary>
    [Fact]
    public void LocalMigrationRequiresAnExplicitStore()
    {
        var services = new ServiceCollection();
        services.AddWolfAuth().AddWolfAuthPolicyMigration(new() { TenantKey = "tenant", EnvironmentKey = "qa" });
        using var provider = services.BuildServiceProvider(); using var scope = provider.CreateScope();
        Assert.Throws<InvalidOperationException>(() => scope.ServiceProvider.GetRequiredService<IWolfAuthPolicyMigrationService>());
    }

    /// <summary>Authenticated host users can export and compare through the actual HTTP mappings.</summary>
    [Fact]
    public async Task HostExportAndComparisonUseTheModeIndependentService()
    {
        await using var host = new WolfAuthGovernanceFixture(); await host.SeedAsync();
        using var api = new WolfAuthAuditApiFixture(host); using var client = api.Server.CreateClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", "fixture-service");
        var json = new WolfAuthGovernanceJson().Create();
        var exported = await client.GetFromJsonAsync<WolfAuthGovernanceResult<WolfAuthPolicyMigrationPackage>>("/wolfauth/migration/", json);
        Assert.True(exported!.Succeeded);
        var response = await client.PostAsJsonAsync("/wolfauth/migration/compare", new WolfAuthPolicyMigrationCompareRequest
        { Package = exported.Value!, Checks = [new() { CheckId = "read", SubjectId = "alice", PermissionKey = "orders.read" }] }, json);
        Assert.True((await response.Content.ReadFromJsonAsync<WolfAuthGovernanceResult<WolfAuthGovernanceSimulation>>(json))!.Succeeded);
    }

    /// <summary>Missing current actors cannot use authenticated host endpoints by relying on the service principal.</summary>
    [Theory]
    [InlineData("export")]
    [InlineData("compare")]
    [InlineData("import")]
    [InlineData("audit")]
    public async Task MissingHostActorIsUnauthorized(string operation)
    {
        await using var host = new WolfAuthGovernanceFixture(); await host.SeedAsync();
        using var api = new WolfAuthAuditApiFixture(host, null); using var client = api.Server.CreateClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", "fixture-service");
        var json = new WolfAuthGovernanceJson().Create();
        var package = new WolfAuthPolicyMigrationPackage { Scope = api.Scope, PolicyVersion = "v1", StateStamp = "test",
            State = new(), Catalog = new() { Scope = api.Scope, PolicyVersion = "v1" } };
        var response = operation switch
        {
            "export" => await client.GetAsync("/wolfauth/migration/"),
            "compare" => await client.PostAsJsonAsync("/wolfauth/migration/compare", new WolfAuthPolicyMigrationCompareRequest { Package = package }, json),
            "import" => await client.PostAsJsonAsync("/wolfauth/migration/import", new WolfAuthPolicyMigrationImportRequest { Package = package, ExpectedTargetStateStamp = "test" }, json),
            _ => await client.PostAsJsonAsync("/wolfauth/audit/query", new WolfAuthAuditQuery { CorrelationId = Guid.NewGuid() }, json)
        };
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
