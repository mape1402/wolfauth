using Microsoft.EntityFrameworkCore;
using WolfAuth.Tests.Governance;

namespace WolfAuth.Tests.Migration;

/// <summary>Verifies package capability, subject and cache preconditions at the existing persistence boundary.</summary>
public sealed class WolfAuthPolicyMigrationAdditionalTests
{
    private readonly WolfAuthRemoteScope _scope = new() { TenantKey = "tenant", EnvironmentKey = "qa" };

    /// <summary>Untrusted package flags and inconsistent subject inventories never become target authority.</summary>
    [Theory]
    [InlineData("package")]
    [InlineData("state")]
    [InlineData("subjects")]
    [InlineData("duplicate-subject")]
    [InlineData("activation")]
    [InlineData("subject-ids")]
    [InlineData("transfer-flag")]
    [InlineData("simulate-flag")]
    [InlineData("policies")]
    [InlineData("subject-null")]
    [InlineData("audit-null")]
    [InlineData("policies-null")]
    public async Task ImportRejectsInvalidCapabilityAndSubjectData(string invalid)
    {
        await using var host = new WolfAuthGovernanceFixture(); await host.SeedAsync();
        var service = Service(host);
        var original = (await service.ExportAsync("admin")).Value!;
        var package = invalid switch
        {
            "package" => null!, "state" => original with { State = null! }, "subjects" => original with { Subjects = null! },
            "subject-null" => original with { Subjects = [null!] },
            "audit-null" => original with { State = original.State with { RecentAudit = null! } },
            "policies-null" => original with { State = original.State with { Policies = null! } },
            "duplicate-subject" => original with { Subjects = [original.Subjects[0], original.Subjects[0]] },
            "activation" => original with { Subjects = original.Subjects.Select(subject => subject with { IsActive = false }).ToArray() },
            "subject-ids" => original with { State = original.State with { SubjectIds = [] } },
            "transfer-flag" => original with { State = original.State with { CanTransfer = true } },
            "simulate-flag" => original with { State = original.State with { CanSimulate = true } },
            _ => original with { State = original.State with { Policies = [new() { Key = "host.policy" }] } }
        };
        if (package is not null) package = package with { StateStamp = new WolfAuthPolicyStateSerializer().GetStamp(package) };
        Assert.False((await service.ImportAsync("admin", package!, original.StateStamp)).Succeeded);
        Assert.False((await service.CompareAsync("admin", package!, [new() { CheckId = "read", SubjectId = "alice", PermissionKey = "orders.read" }])).Succeeded);
    }

    /// <summary>Inactive catalog entries can be transferred while their explicit ownership remains valid.</summary>
    [Fact]
    public async Task InactiveServiceAndContextRemainInactive()
    {
        await using var host = new WolfAuthGovernanceFixture(); await host.SeedAsync();
        var service = Service(host); var original = (await service.ExportAsync("admin")).Value!;
        var package = original with { State = original.State with
        {
            Contexts = [new() { ContextKey = "commerce", IsActive = false }],
            Services = [new() { ServiceKey = "orders", BoundedContextKey = "commerce", IsActive = false, PermissionKeys = ["orders.read"] }],
            Ownerships = [new() { ResourceKey = "bounded-context:commerce", TeamKey = "alpha" }, new() { ResourceKey = "service:orders", TeamKey = "alpha" }]
        } };
        package = package with { StateStamp = new WolfAuthPolicyStateSerializer().GetStamp(package) };
        Assert.True((await service.ImportAsync("admin", package, original.StateStamp)).Succeeded);
        Assert.False((await host.Store.FindContextAsync("commerce"))!.IsActive);
        Assert.False((await host.Store.FindServiceAsync("orders"))!.IsActive);
    }

    /// <summary>An inactive member cannot be the only remaining member of an owning team.</summary>
    [Fact]
    public async Task InactiveMemberCannotOwnAResource()
    {
        await using var host = new WolfAuthGovernanceFixture(); await host.SeedAsync();
        await host.Store.UpsertSubjectAsync(new() { Subject = host.Subject("bob"), IsActive = false }); await host.Store.CommitAsync();
        var service = Service(host); var original = (await service.ExportAsync("admin")).Value!;
        var package = original with { State = original.State with
        { Memberships = [new() { TeamKey = "alpha", SubjectId = "bob" }], Ownerships = [new() { ResourceKey = "orders:1", TeamKey = "alpha" }] } };
        package = package with { StateStamp = new WolfAuthPolicyStateSerializer().GetStamp(package) };
        Assert.False((await service.ImportAsync("admin", package, original.StateStamp)).Succeeded);
    }

    /// <summary>Comparison requires an actual explicit decision inventory.</summary>
    [Fact]
    public async Task EmptyComparisonIsNotQualified()
    {
        await using var host = new WolfAuthGovernanceFixture(); await host.SeedAsync();
        var service = Service(host); var package = (await service.ExportAsync("admin")).Value!;
        Assert.False((await service.CompareAsync("admin", package, [])).Succeeded);
    }

    /// <summary>The persistence unit rejects a stale revision before staging any replacement.</summary>
    [Fact]
    public async Task StoreRejectsWrongRevision()
    {
        await using var host = new WolfAuthGovernanceFixture(); await host.SeedAsync();
        var package = (await Service(host).ExportAsync("admin")).Value!;
        await Assert.ThrowsAsync<DbUpdateConcurrencyException>(async () => await host.Store.StagePolicyReplacementAsync(package.State, package.StoreRevision + 1));
        host.Store.DiscardPendingChanges();
    }

    /// <summary>A drained import invalidates the existing local effective-access cache before applying state.</summary>
    [Fact]
    public async Task ImportClearsTheLocalCache()
    {
        await using var host = new WolfAuthGovernanceFixture(); await host.SeedAsync();
        var cache = new WolfAuthMemoryEffectiveAccessCache();
        cache.Set(await new WolfAuthEffectiveAccessResolver(host.Store, host.Registry, host.Policy).ResolveAsync(host.Subject("alice")));
        Assert.True(cache.TryGet("alice", out _));
        var service = Service(host, cache); var package = (await service.ExportAsync("admin")).Value!;
        Assert.True((await service.ImportAsync("admin", package, package.StateStamp)).Succeeded);
        Assert.False(cache.TryGet("alice", out _));
    }

    private WolfAuthPolicyMigrationService Service(WolfAuthGovernanceFixture host, IWolfAuthEffectiveAccessCache? cache = null) => new(host.Store,
        new WolfAuthEvaluator(host.Registry, new WolfAuthEffectiveAccessResolver(host.Store, host.Registry, host.Policy), host.Policy),
        host.Registry, host.Policy, _scope, new(), [], cache);
}
