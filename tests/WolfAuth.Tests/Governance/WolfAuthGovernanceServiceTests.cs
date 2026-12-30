using Microsoft.EntityFrameworkCore;
using WolfAuth.EntityFrameworkCore;

namespace WolfAuth.Tests.Governance;

/// <summary>Checks authorization, ownership invariants and durable evidence through the governance contract.</summary>
public sealed class WolfAuthGovernanceServiceTests
{
    /// <summary>Known actors without the required permission cannot read or mutate governance data.</summary>
    [Theory]
    [InlineData("alice")]
    [InlineData("unknown")]
    public async Task DeniedActorCannotReadOrChange(string actor)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        Assert.False((await host.Service.GetSnapshotAsync(new(actor))).Succeeded);
        Assert.False((await host.Service.ApplyAsync(new(actor), Team("gamma"))).Succeeded);
        Assert.Null(await host.Store.FindTeamAsync("gamma"));
        var audit = Assert.Single((await host.Store.ReadLocalStateAsync()).RecentAudit);
        Assert.False(audit.Succeeded);
        Assert.Equal(actor, audit.ActorSubjectId!.Value.Value);
        Assert.Equal("v1", audit.Metadata["policyVersion"]);
        Assert.NotEmpty(audit.Metadata["decisionReason"]);
    }

    /// <summary>Governance reads expose host capabilities and identifiers without subject profile metadata.</summary>
    [Fact]
    public async Task SnapshotExposesCapabilities()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var result = await host.Service.GetSnapshotAsync("admin");
        Assert.True(result.Succeeded);
        Assert.True(result.Value!.CanManage);
        Assert.True(result.Value.CanTransfer);
        Assert.True(result.Value.CanSimulate);
        Assert.Equal(3, result.Value.SubjectIds.Count);
    }

    /// <summary>Contexts and services retain explicit initial owners and survive a new host scope.</summary>
    [Fact]
    public async Task CatalogCreationAndUpdateAreDurableAndAudited()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        Assert.True((await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.UpsertContext,
            Context = new() { ContextKey = "sales" }, InitialOwnerTeamKey = "alpha" })).Succeeded);
        Assert.True((await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.UpsertService,
            Service = new() { ServiceKey = "orders", BoundedContextKey = "sales", PermissionKeys = [new("orders.read")] },
            InitialOwnerTeamKey = "alpha" })).Succeeded);
        Assert.True((await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.UpsertContext,
            Context = new() { ContextKey = "sales", DisplayName = "Sales" } })).Succeeded);
        await using var context = new WolfAuthDbContext(host.Options);
        var reader = new WolfAuthEntityFrameworkStore(context);
        Assert.Equal("Sales", (await reader.FindContextAsync("sales"))!.DisplayName);
        Assert.Equal("alpha", (await reader.FindOwnershipAsync("service:orders"))!.TeamKey);
        Assert.Equal(3, (await reader.ReadLocalStateAsync()).RecentAudit.Count(item => item.Action == WolfAuthAuditAction.GovernanceChanged));
    }

    /// <summary>A context with active services cannot be disabled or silently transferred by an ordinary update.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CatalogUpdatePreservesOwnerAndActiveChildren(bool ownerChange)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.UpsertContext,
            Context = new() { ContextKey = "sales" }, InitialOwnerTeamKey = "alpha" });
        await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.UpsertService,
            Service = new() { ServiceKey = "orders", BoundedContextKey = "sales" }, InitialOwnerTeamKey = "alpha" });
        var result = await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.UpsertContext,
            Context = new() { ContextKey = "sales", IsActive = ownerChange }, InitialOwnerTeamKey = ownerChange ? "beta" : null });
        Assert.False(result.Succeeded);
        Assert.Equal(ownerChange ? "explicit-transfer-required" : "active-services", result.Reason);
        Assert.True((await host.Store.FindContextAsync("sales"))!.IsActive);
        Assert.Equal("alpha", (await host.Store.FindOwnershipAsync("bounded-context:sales"))!.TeamKey);
    }

    /// <summary>A final active owner cannot be removed, nor can an owning team be disabled.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OwnerCannotBeOrphaned(bool disable)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        await host.Store.CreateOwnershipAsync(new() { ResourceKey = "orders:1", TeamKey = "alpha" }, "admin", "seed", "v1");
        await host.Store.CommitAsync();
        var change = disable ? Team("alpha") with { Team = new() { TeamKey = "alpha", DisplayName = "Alpha", IsActive = false } }
            : new WolfAuthGovernanceChange { Operation = WolfAuthGovernanceOperation.RemoveMember,
                Member = new() { TeamKey = "alpha", SubjectId = "alice" } };
        var result = await host.Service.ApplyAsync("admin", change);
        Assert.False(result.Succeeded);
        Assert.Equal("orphaned-owner", result.Reason);
        Assert.Single(await host.Store.GetMembershipsAsync("alpha"));
        Assert.True((await host.Store.FindTeamAsync("alpha"))!.IsActive);
    }

    /// <summary>A transfer requires the expected owner and preserves actor, reason and policy evidence.</summary>
    [Fact]
    public async Task ExplicitTransferIsAuditedAndRejectsStaleOwner()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.CreateOwnership,
            Ownership = new() { ResourceKey = "orders:1", TeamKey = "alpha" } });
        var transfer = new WolfAuthGovernanceChange { Operation = WolfAuthGovernanceOperation.TransferOwnership,
            Ownership = new() { ResourceKey = "orders:1", TeamKey = "beta" }, ExpectedTeamKey = "alpha" };
        Assert.True((await host.Service.ApplyAsync("admin", transfer)).Succeeded);
        Assert.False((await host.Service.ApplyAsync("admin", transfer)).Succeeded);
        Assert.Equal("beta", (await host.Store.FindOwnershipAsync("orders:1"))!.TeamKey);
        var audit = (await host.Store.ReadLocalStateAsync()).RecentAudit;
        Assert.Contains(audit, item => item.Action == WolfAuthAuditAction.ResourceOwnershipTransferred && item.ActorSubjectId == new WolfAuthSubjectId("admin"));
    }

    /// <summary>Member removal succeeds only after an additional active owner has joined the team.</summary>
    [Fact]
    public async Task MembershipChangesPreserveActiveOwnership()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var add = new WolfAuthGovernanceChange { Operation = WolfAuthGovernanceOperation.AddMember,
            Member = new() { TeamKey = "alpha", SubjectId = "bob" } };
        Assert.True((await host.Service.ApplyAsync("admin", add)).Succeeded);
        Assert.True((await host.Service.ApplyAsync("admin", add)).Succeeded);
        await host.Store.CreateOwnershipAsync(new() { ResourceKey = "x", TeamKey = "alpha" }, "admin", "seed", "v1");
        await host.Store.CommitAsync();
        Assert.True((await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.RemoveMember,
            Member = new() { TeamKey = "alpha", SubjectId = "alice" } })).Succeeded);
        Assert.Equal("bob", Assert.Single(await host.Store.GetMembershipsAsync("alpha")).SubjectId.Value);
    }

    /// <summary>A missing policy version rejects operations before any governance change.</summary>
    [Fact]
    public async Task PolicyVersionIsMandatory()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        host.Policy.PolicyVersion = null;
        Assert.Equal("policy-version-required", (await host.Service.ApplyAsync("admin", Team("x"))).Reason);
        Assert.Null(await host.Store.FindTeamAsync("x"));
    }

    /// <summary>Concurrent governance checks cannot both commit a stale team revision.</summary>
    [Fact]
    public async Task TeamRevisionRejectsConcurrentInvariantChecks()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        await using var competing = new WolfAuthDbContext(host.Options);
        var other = new WolfAuthEntityFrameworkStore(competing);
        await host.Store.CaptureTeamChangeAsync("alpha");
        await other.CaptureTeamChangeAsync("alpha");
        await host.Store.CommitAsync();
        await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() => other.CommitAsync().AsTask());
        other.DiscardPendingChanges();
        Assert.Empty(competing.ChangeTracker.Entries());
    }

    private WolfAuthGovernanceChange Team(string key) => new() { Operation = WolfAuthGovernanceOperation.UpsertTeam,
        Team = new() { TeamKey = key, DisplayName = key } };
}
