namespace WolfAuth.Tests.Governance;

/// <summary>Validates administration catalog references and inactive-context constraints.</summary>
public sealed class WolfAuthGovernanceCatalogTests
{
    /// <summary>Permission and role definitions are administered without implicitly activating the published registry.</summary>
    [Fact]
    public async Task PersistedDefinitionsDoNotImplicitlyPublishPolicy()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        Assert.True((await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.UpsertPermission,
            Permission = new() { Key = "orders.approve", Version = 2 } })).Succeeded);
        Assert.True((await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.UpsertRole,
            Role = new() { Key = "approver", Permissions = [new() { PermissionKey = "orders.approve" }] } })).Succeeded);
        Assert.False(host.Registry.TryGetPermission("orders.approve", out _));
        var snapshot = (await host.Service.GetSnapshotAsync("admin")).Value!;
        Assert.Contains(snapshot.Permissions, item => item.Key == new WolfAuthPermissionKey("orders.approve") && item.Version == 2);
        Assert.Contains(snapshot.Roles, item => item.Key == new WolfAuthRoleKey("approver"));
    }

    /// <summary>A service requires an active context, unique known permissions and an active populated owner.</summary>
    [Theory]
    [InlineData("inactive-context", "invalid-context")]
    [InlineData("duplicate", "duplicate-permission")]
    [InlineData("unknown", "unknown-permission")]
    [InlineData("empty-team", "invalid-owner")]
    [InlineData("inactive-team", "invalid-owner")]
    public async Task InvalidServiceCannotLeaveCatalogOrOwner(string invalid, string reason)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        await host.Store.UpsertContextAsync(new() { ContextKey = "sales", IsActive = invalid != "inactive-context" });
        await host.Store.UpsertTeamAsync(new() { TeamKey = "empty", DisplayName = "Empty", IsActive = invalid != "inactive-team" });
        await host.Store.CommitAsync();
        var result = await host.Service.ApplyAsync("admin", new()
        {
            Operation = WolfAuthGovernanceOperation.UpsertService,
            Service = new() { ServiceKey = "orders", BoundedContextKey = "sales",
                PermissionKeys = invalid == "duplicate" ? [new("orders.read"), new("orders.read")] :
                    invalid == "unknown" ? [new("missing")] : [new("orders.read")] },
            InitialOwnerTeamKey = invalid is "empty-team" or "inactive-team" ? "empty" : "alpha"
        });
        Assert.False(result.Succeeded);
        Assert.Equal(reason, result.Reason);
        Assert.Null(await host.Store.FindServiceAsync("orders"));
        Assert.Null(await host.Store.FindOwnershipAsync("service:orders"));
        Assert.Equal(0, (await host.Context.GovernanceContexts.FindAsync("sales"))!.GovernanceRevision);
    }

    /// <summary>An existing owner cannot be replaced through initial ownership creation.</summary>
    [Fact]
    public async Task ExistingOwnershipRequiresTransfer()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var change = new WolfAuthGovernanceChange { Operation = WolfAuthGovernanceOperation.CreateOwnership,
            Ownership = new() { ResourceKey = "resource:1", TeamKey = "alpha" } };
        Assert.True((await host.Service.ApplyAsync("admin", change)).Succeeded);
        Assert.Equal("ownership-exists", (await host.Service.ApplyAsync("admin", change with
            { Ownership = change.Ownership with { TeamKey = "beta" } })).Reason);
        Assert.Equal("alpha", (await host.Store.FindOwnershipAsync("resource:1"))!.TeamKey);
    }

    /// <summary>Inactive members cannot keep a team-owned resource from becoming orphaned.</summary>
    [Fact]
    public async Task InactiveMemberDoesNotCountAsOwner()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        await host.Store.AddMembershipAsync(new() { TeamKey = "alpha", SubjectId = "bob" });
        await host.Store.UpsertSubjectAsync(new() { Subject = host.Subject("bob"), IsActive = false });
        await host.Store.CreateOwnershipAsync(new() { ResourceKey = "x", TeamKey = "alpha" }, "admin", "seed", "v1");
        await host.Store.CommitAsync();
        Assert.False((await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.AddMember,
            Member = new() { TeamKey = "alpha", SubjectId = "bob" } })).Succeeded);
        var result = await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.RemoveMember,
            Member = new() { TeamKey = "alpha", SubjectId = "alice" } });
        Assert.False(result.Succeeded);
        Assert.Equal("orphaned-owner", result.Reason);
    }

    /// <summary>An existing invalid owner prevents catalog updates until an explicit valid transfer repairs it.</summary>
    [Fact]
    public async Task InvalidPersistedOwnerCannotBeHiddenByUpdate()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        await host.Store.UpsertContextAsync(new() { ContextKey = "sales" });
        await host.Store.CreateOwnershipAsync(new() { ResourceKey = "bounded-context:sales", TeamKey = "alpha" }, "admin", "seed", "v1");
        await host.Store.UpsertSubjectAsync(new() { Subject = host.Subject("alice"), IsActive = false });
        await host.Store.CommitAsync();
        Assert.Equal("invalid-owner", (await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.UpsertContext,
            Context = new() { ContextKey = "sales", DisplayName = "Must not persist" } })).Reason);
        Assert.Null((await host.Store.FindContextAsync("sales"))!.DisplayName);
    }

    /// <summary>An inactive child service and unrelated active services do not prevent its context from being disabled.</summary>
    [Fact]
    public async Task OnlyActiveChildServicesPreventContextDeactivation()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        await host.Store.UpsertContextAsync(new() { ContextKey = "sales" });
        await host.Store.UpsertContextAsync(new() { ContextKey = "other" });
        await host.Store.UpsertServiceAsync(new() { ServiceKey = "orders", BoundedContextKey = "sales", IsActive = false });
        await host.Store.UpsertServiceAsync(new() { ServiceKey = "unrelated", BoundedContextKey = "other" });
        await host.Store.CommitAsync();
        Assert.True((await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.UpsertContext,
            Context = new() { ContextKey = "sales", IsActive = false }, InitialOwnerTeamKey = "alpha" })).Succeeded);
        Assert.False((await host.Store.FindContextAsync("sales"))!.IsActive);
    }
}
