using WolfAuth.Tests.Governance;

namespace WolfAuth.Tests.Migration;

/// <summary>Validates complete persisted-policy references, including inactive data and malformed transfer collections.</summary>
public sealed class WolfAuthPolicyMigrationValidationTests
{
    private readonly WolfAuthRemoteScope _scope = new() { TenantKey = "tenant", EnvironmentKey = "qa" };

    /// <summary>All catalog, membership, ownership and grant collections survive a real import and inverse replacement.</summary>
    [Fact]
    public async Task CompletePolicyDataRoundTripsWithoutLosingUnrelatedIdentities()
    {
        await using var source = new WolfAuthGovernanceFixture();
        await using var target = new WolfAuthGovernanceFixture();
        await source.SeedAsync(); await target.SeedAsync();
        foreach (var change in new WolfAuthGovernanceChange[]
        {
            new() { Operation = WolfAuthGovernanceOperation.UpsertPermission, Permission = new() { Key = "orders.read", Version = 2 } },
            new() { Operation = WolfAuthGovernanceOperation.UpsertRole, Role = new() { Key = "operators", Permissions = [new() { PermissionKey = "orders.read" }] } },
            new() { Operation = WolfAuthGovernanceOperation.UpsertTeam, Team = new() { TeamKey = "gamma", DisplayName = "Gamma" } },
            new() { Operation = WolfAuthGovernanceOperation.AddMember, Member = new() { TeamKey = "gamma", SubjectId = "alice" } },
            new() { Operation = WolfAuthGovernanceOperation.RemoveMember, Member = new() { TeamKey = "beta", SubjectId = "bob" } },
            new() { Operation = WolfAuthGovernanceOperation.UpsertTeam, Team = new() { TeamKey = "beta", DisplayName = "Beta", IsActive = false } },
            new() { Operation = WolfAuthGovernanceOperation.UpsertContext, Context = new() { ContextKey = "commerce", DisplayName = "Commerce" }, InitialOwnerTeamKey = "alpha" },
            new() { Operation = WolfAuthGovernanceOperation.UpsertService, Service = new() { ServiceKey = "orders", BoundedContextKey = "commerce", PermissionKeys = ["orders.read"] }, InitialOwnerTeamKey = "alpha" },
            new() { Operation = WolfAuthGovernanceOperation.CreateOwnership, Ownership = new() { ResourceKey = "orders:1", TeamKey = "gamma" } }
        }) Assert.True((await source.Service.ApplyAsync("admin", change)).Succeeded);
        await source.Store.UpsertAssignmentAsync(source.Grant("alice", "orders.read"));
        await source.Store.CommitAsync();
        var from = Service(source); var to = Service(target);
        var package = (await from.ExportAsync("admin")).Value!;
        var before = (await to.ExportAsync("admin")).Value!;
        var imported = await to.ImportAsync("admin", package, before.StateStamp);
        Assert.True(imported.Succeeded);
        var state = await target.Store.ReadLocalStateAsync();
        Assert.Equal(3, state.Teams.Count); Assert.Equal(3, state.ResourceOwnerships.Count);
        Assert.Single(state.Permissions); Assert.Single(state.Roles);
        Assert.Single(await target.Store.GetContextsAsync()); Assert.Single(await target.Store.GetServicesAsync());
        Assert.False((await target.Store.FindTeamAsync("beta"))!.IsActive);
        Assert.Equal(imported.Value!.AppliedStateStamp, (await to.ExportAsync("admin")).Value!.StateStamp);
        Assert.True((await to.ImportAsync("admin", imported.Value.RollbackPackage, imported.Value.AppliedStateStamp)).Succeeded);
        state = await target.Store.ReadLocalStateAsync();
        Assert.Equal(2, state.Teams.Count); Assert.Empty(state.ResourceOwnerships);
        Assert.Empty(state.Permissions); Assert.Empty(state.Roles);
        Assert.Empty(await target.Store.GetContextsAsync()); Assert.Empty(await target.Store.GetServicesAsync());
    }

    /// <summary>Pre-existing inactive subjects and their grants remain inactive without changing their identity records.</summary>
    [Fact]
    public async Task InactiveSubjectStateIsPreserved()
    {
        await using var source = new WolfAuthGovernanceFixture();
        await using var target = new WolfAuthGovernanceFixture();
        await source.SeedAsync(); await target.SeedAsync();
        foreach (var fixture in new[] { source, target })
        {
            await fixture.Store.UpsertSubjectAsync(new() { Subject = fixture.Subject("alice"), IsActive = false });
            await fixture.Store.CommitAsync();
        }
        await source.Store.UpsertAssignmentAsync(source.Grant("alice", "orders.read"));
        await source.Store.CommitAsync();
        var package = (await Service(source).ExportAsync("admin")).Value!;
        var before = (await Service(target).ExportAsync("admin")).Value!;
        Assert.True((await Service(target).ImportAsync("admin", package, before.StateStamp)).Succeeded);
        Assert.False((await target.Store.FindSubjectAsync("alice"))!.IsActive);
    }

    /// <summary>Malformed collections cannot partially replace the target's policy data.</summary>
    [Theory]
    [InlineData("permissions-null")]
    [InlineData("roles-null")]
    [InlineData("teams-null")]
    [InlineData("members-null")]
    [InlineData("owners-null")]
    [InlineData("assignments-null")]
    [InlineData("contexts-null")]
    [InlineData("services-null")]
    [InlineData("permission-null")]
    [InlineData("permission-key")]
    [InlineData("permission-version")]
    [InlineData("permission-risk")]
    [InlineData("role-null")]
    [InlineData("role-key")]
    [InlineData("role-grants-null")]
    [InlineData("role-grant-null")]
    [InlineData("role-grant-unknown")]
    [InlineData("team-null")]
    [InlineData("team-key")]
    [InlineData("team-name")]
    [InlineData("context-null")]
    [InlineData("context-key")]
    [InlineData("service-null")]
    [InlineData("service-key")]
    [InlineData("service-permissions-null")]
    [InlineData("service-context")]
    [InlineData("service-permission")]
    [InlineData("service-inactive-context")]
    [InlineData("duplicate-permission")]
    [InlineData("duplicate-role")]
    [InlineData("duplicate-context")]
    [InlineData("duplicate-service")]
    [InlineData("duplicate-owner")]
    [InlineData("duplicate-assignment")]
    [InlineData("duplicate-member")]
    [InlineData("member-team")]
    [InlineData("member-subject")]
    [InlineData("owner-key")]
    [InlineData("owner-inactive")]
    [InlineData("owner-member")]
    [InlineData("grant-null")]
    [InlineData("grant-key")]
    [InlineData("grant-invalid")]
    [InlineData("context-owner")]
    [InlineData("service-owner")]
    public async Task InvalidReferencesAreRejected(string invalid)
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        var service = Service(fixture);
        var original = (await service.ExportAsync("admin")).Value!;
        var context = new WolfAuthBoundedContext { ContextKey = "commerce" };
        var definition = new WolfAuthServiceDefinition { ServiceKey = "orders", BoundedContextKey = "commerce", PermissionKeys = ["orders.read"] };
        var role = new WolfAuthRole { Key = "operators", Permissions = [new() { PermissionKey = "orders.read" }] };
        var permission = new WolfAuthPermission { Key = "orders.read" };
        var owner = new WolfAuthResourceOwnership { ResourceKey = "orders:1", TeamKey = "alpha" };
        var state = original.State;
        state = invalid switch
        {
            "permissions-null" => state with { Permissions = null! }, "roles-null" => state with { Roles = null! },
            "teams-null" => state with { Teams = null! }, "members-null" => state with { Memberships = null! },
            "owners-null" => state with { Ownerships = null! }, "assignments-null" => state with { Assignments = null! },
            "contexts-null" => state with { Contexts = null! }, "services-null" => state with { Services = null! },
            "permission-null" => state with { Permissions = [null!] },
            "permission-key" => state with { Permissions = [permission with { Key = default }] },
            "permission-version" => state with { Permissions = [permission with { Version = 0 }] },
            "permission-risk" => state with { Permissions = [permission with { RiskLevel = (WolfAuthPermissionRiskLevel)999 }] },
            "role-null" => state with { Roles = [null!] }, "role-key" => state with { Roles = [role with { Key = default }] },
            "role-grants-null" => state with { Roles = [role with { Permissions = null! }] },
            "role-grant-null" => state with { Roles = [role with { Permissions = [null!] }] },
            "role-grant-unknown" => state with { Roles = [role with { Permissions = [new() { PermissionKey = "unknown.read" }] }] },
            "team-null" => state with { Teams = [null!] },
            "team-key" => state with { Teams = [new() { TeamKey = "", DisplayName = "Team" }] },
            "team-name" => state with { Teams = [new() { TeamKey = "team", DisplayName = "" }] },
            "context-null" => state with { Contexts = [null!] }, "context-key" => state with { Contexts = [context with { ContextKey = "" }] },
            "service-null" => state with { Services = [null!] }, "service-key" => state with { Services = [definition with { ServiceKey = "" }] },
            "service-permissions-null" => state with { Services = [definition with { PermissionKeys = null! }] },
            "service-context" => state with { Services = [definition] },
            "service-permission" => state with { Contexts = [context], Services = [definition with { PermissionKeys = ["unknown.read"] }] },
            "service-inactive-context" => state with { Contexts = [context with { IsActive = false }], Services = [definition] },
            "duplicate-permission" => state with { Permissions = [permission, permission] },
            "duplicate-role" => state with { Roles = [role, role] },
            "duplicate-context" => state with { Contexts = [context, context] },
            "duplicate-service" => state with { Contexts = [context], Services = [definition, definition] },
            "duplicate-owner" => state with { Ownerships = [owner, owner] },
            "duplicate-assignment" => state with { Assignments = [state.Assignments[0], state.Assignments[0]] },
            "duplicate-member" => state with { Memberships = [state.Memberships[0], state.Memberships[0]] },
            "member-team" => state with { Memberships = [new() { TeamKey = "missing", SubjectId = "alice" }] },
            "member-subject" => state with { Memberships = [new() { TeamKey = "alpha", SubjectId = "missing" }] },
            "owner-key" => state with { Ownerships = [owner with { ResourceKey = "" }] },
            "owner-inactive" => state with { Teams = [.. state.Teams.Select(team => team with { IsActive = false })], Ownerships = [owner] },
            "owner-member" => state with { Memberships = [], Ownerships = [owner] },
            "grant-null" => state with { Assignments = [null!] },
            "grant-key" => state with { Assignments = [state.Assignments[0] with { AssignmentId = new string('x', 201) }] },
            "grant-invalid" => state with { Assignments = [state.Assignments[0] with { PermissionKey = "unknown.read" }] },
            "context-owner" => state with { Contexts = [context] },
            _ => state with { Contexts = [context], Services = [definition], Ownerships = [new() { ResourceKey = context.ResourceKey, TeamKey = "alpha" }] }
        };
        var package = original with { State = state };
        package = package with { StateStamp = new WolfAuthPolicyStateSerializer().GetStamp(package) };
        var result = await service.ImportAsync("admin", package, original.StateStamp);
        Assert.False(result.Succeeded); Assert.Null(result.Value);
        Assert.Equal(original.StoreRevision, await fixture.Store.GetPolicyRevisionAsync());
    }

    private WolfAuthPolicyMigrationService Service(WolfAuthGovernanceFixture fixture) => new(fixture.Store,
        new WolfAuthEvaluator(fixture.Registry, new WolfAuthEffectiveAccessResolver(fixture.Store, fixture.Registry, fixture.Policy), fixture.Policy),
        fixture.Registry, fixture.Policy, _scope, new(), []);
}
