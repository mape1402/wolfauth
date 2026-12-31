using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using WolfAuth.EntityFrameworkCore;
using WolfAuth.Tests.Governance;

namespace WolfAuth.Tests.Migration;

/// <summary>Exercises actual policy export, isolated comparison, persistence replacement and conflict-protected rollback.</summary>
public sealed class WolfAuthPolicyMigrationTests
{
    private readonly WolfAuthRemoteScope _scope = new() { TenantKey = "tenant", EnvironmentKey = "qa" };

    /// <summary>A compatible import changes actual decisions and its inverse restores the previous target state.</summary>
    [Fact]
    public async Task ImportAndRollbackPreserveRealPolicyBehavior()
    {
        await using var source = new WolfAuthGovernanceFixture();
        await using var target = new WolfAuthGovernanceFixture();
        await source.SeedAsync(); await target.SeedAsync();
        await source.Store.UpsertAssignmentAsync(source.Grant("alice", "orders.read"));
        await source.Store.CommitAsync();
        var package = (await Service(source).ExportAsync("admin")).Value!;
        var service = Service(target);
        var before = (await service.ExportAsync("admin")).Value!;
        var comparison = await service.CompareAsync("admin", package, [Check()]);
        Assert.True(comparison.Succeeded);
        var impact = Assert.Single(comparison.Value!.Impacts);
        Assert.False(impact.BeforeAllowed); Assert.True(impact.AfterAllowed);
        Assert.Null(await target.Store.FindAssignmentAsync("alice:orders.read"));
        var imported = await service.ImportAsync("admin", package, before.StateStamp);
        Assert.True(imported.Succeeded);
        Assert.NotNull(await target.Store.FindAssignmentAsync("alice:orders.read"));
        Assert.True((await Evaluator(target).CanAsync(WolfAuthEvaluationContext.ForPermission(target.Subject("alice"), "orders.read"))).IsAllowed);
        var after = (await service.ExportAsync("admin")).Value!;
        Assert.Equal(imported.Value!.AppliedStateStamp, after.StateStamp);
        Assert.Equal(before.StateStamp, imported.Value.RollbackPackage.StateStamp);
        var rollback = await service.ImportAsync("admin", imported.Value.RollbackPackage, imported.Value.AppliedStateStamp);
        Assert.True(rollback.Succeeded);
        Assert.Null(await target.Store.FindAssignmentAsync("alice:orders.read"));
        Assert.False((await Evaluator(target).CanAsync(WolfAuthEvaluationContext.ForPermission(target.Subject("alice"), "orders.read"))).IsAllowed);
        Assert.Equal(3, (await target.Store.ReadLocalStateAsync()).Subjects.Count);
        Assert.Equal(2, (await target.Store.GetRecentAsync()).Count(record => record.Action == WolfAuthAuditAction.PolicyImported && record.Succeeded));
    }

    /// <summary>Export contains policy identifiers and activation states, never identity profiles or prior audit messages.</summary>
    [Fact]
    public async Task ExportOmitsProfilesAndAuditHistory()
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        await fixture.Store.UpsertSubjectAsync(new() { Subject = fixture.Subject("alice") with { Email = "private-profile@example.test" } });
        await fixture.Store.AppendAsync(new() { Action = WolfAuthAuditAction.SignInFailed, Message = "private-audit-message" });
        await fixture.Store.CommitAsync();
        var result = await Service(fixture).ExportAsync("admin");
        Assert.True(result.Succeeded);
        var json = JsonSerializer.Serialize(result.Value);
        Assert.DoesNotContain("private-profile", json); Assert.DoesNotContain("private-audit-message", json);
        Assert.Empty(result.Value!.State.RecentAudit);
        Assert.All(result.Value.Subjects, subject => Assert.True(subject.IsActive));
        Assert.Equal(new WolfAuthPolicyStateSerializer().GetStamp(result.Value), result.Value.StateStamp);
    }

    /// <summary>Old target snapshots and old rollback receipts cannot overwrite subsequent grants.</summary>
    [Fact]
    public async Task ImportRejectsInterveningWrites()
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        var service = Service(fixture);
        var before = (await service.ExportAsync("admin")).Value!;
        await fixture.Store.UpsertAssignmentAsync(fixture.Grant("bob", "orders.read"));
        await fixture.Store.CommitAsync();
        var result = await service.ImportAsync("admin", before, before.StateStamp);
        Assert.False(result.Succeeded); Assert.Equal("state-conflict", result.Reason); Assert.Null(result.Value);
        Assert.NotNull(await fixture.Store.FindAssignmentAsync("bob:orders.read"));
    }

    /// <summary>Unauthorized actors cannot export, compare or import policy data.</summary>
    [Theory]
    [InlineData("alice")]
    [InlineData("missing")]
    [InlineData("")]
    public async Task MigrationRequiresFreshActorGrants(string actor)
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        var service = Service(fixture);
        var package = (await service.ExportAsync("admin")).Value!;
        var actorId = actor.Length == 0 ? default : new WolfAuthSubjectId(actor);
        Assert.False((await service.ExportAsync(actorId)).Succeeded);
        Assert.False((await service.CompareAsync(actorId, package, [Check()])).Succeeded);
        Assert.False((await service.ImportAsync(actorId, package, package.StateStamp)).Succeeded);
        Assert.Null(await fixture.Store.FindAssignmentAsync("alice:orders.read"));
    }

    /// <summary>Import requires the separate ownership-transfer permission as well as administration.</summary>
    [Fact]
    public async Task ImportRequiresExplicitTransferPermission()
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        await fixture.Store.RemoveAssignmentAsync(fixture.Grant("admin", WolfAuthGovernancePermissionRegistryExtensions.Transfer).AssignmentId);
        await fixture.Store.CommitAsync();
        var service = Service(fixture);
        var package = (await service.ExportAsync("admin")).Value!;
        Assert.False((await service.ImportAsync("admin", package, package.StateStamp)).Succeeded);
    }

    /// <summary>Malformed, foreign-scope and incompatible packages fail before policy state changes.</summary>
    [Theory]
    [InlineData("format")]
    [InlineData("revision")]
    [InlineData("scope")]
    [InlineData("version")]
    [InlineData("checksum")]
    [InlineData("catalog")]
    [InlineData("subject")]
    [InlineData("audit")]
    [InlineData("privilege")]
    [InlineData("owner")]
    [InlineData("assignment")]
    [InlineData("duplicate")]
    public async Task ImportRejectsInvalidPackages(string invalid)
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        var service = Service(fixture);
        var original = (await service.ExportAsync("admin")).Value!;
        var package = invalid switch
        {
            "format" => original with { FormatVersion = 2 },
            "revision" => original with { StoreRevision = -1 },
            "scope" => original with { Scope = _scope with { TenantKey = "other" } },
            "version" => original with { PolicyVersion = "old" },
            "checksum" => original with { StateStamp = "wrong" },
            "catalog" => original with { Catalog = original.Catalog with { Permissions = [] } },
            "subject" => original with { Subjects = [new() { SubjectId = "other", IsActive = true }] },
            "audit" => original with { State = original.State with { RecentAudit = [new() { Action = WolfAuthAuditAction.PolicyImported }] } },
            "privilege" => original with { State = original.State with { CanManage = true } },
            "owner" => original with { State = original.State with { Ownerships = [new() { ResourceKey = "orders:1", TeamKey = "missing" }] } },
            "assignment" => original with { State = original.State with { Assignments = [fixture.Grant("missing", "orders.read")] } },
            _ => original with { State = original.State with { Teams = [.. original.State.Teams, original.State.Teams[0]] } }
        };
        if (invalid != "checksum") package = package with { StateStamp = new WolfAuthPolicyStateSerializer().GetStamp(package) };
        var result = await service.ImportAsync("admin", package, original.StateStamp);
        Assert.False(result.Succeeded); Assert.Null(result.Value);
        Assert.Null(await fixture.Store.FindAssignmentAsync("alice:orders.read"));
        Assert.Equal(original.StoreRevision, await fixture.Store.GetPolicyRevisionAsync());
        Assert.Equal(2, (await fixture.Store.ReadLocalStateAsync()).Teams.Count);
    }

    /// <summary>Canonical state stamps are insensitive to set ordering.</summary>
    [Fact]
    public async Task StateStampUsesCanonicalCollections()
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        var package = (await Service(fixture).ExportAsync("admin")).Value!;
        var reordered = package with { Subjects = package.Subjects.Reverse().ToArray(), State = package.State with
        { Teams = package.State.Teams.Reverse().ToArray(), Assignments = package.State.Assignments.Reverse().ToArray() } };
        Assert.Equal(package.StateStamp, new WolfAuthPolicyStateSerializer().GetStamp(reordered));
    }

    /// <summary>Audit-only commits leave policy revisions unchanged while policy writers invalidate stale store scopes.</summary>
    [Fact]
    public async Task RevisionDistinguishesAuditFromPolicyChanges()
    {
        await using var fixture = new WolfAuthGovernanceFixture();
        await fixture.SeedAsync();
        var revision = await fixture.Store.GetPolicyRevisionAsync();
        await fixture.Store.AppendAsync(new() { Action = WolfAuthAuditAction.SignedOut });
        await fixture.Store.CommitAsync();
        Assert.Equal(revision, await fixture.Store.GetPolicyRevisionAsync());
        await using var other = new WolfAuthDbContext(fixture.Options);
        var writer = new WolfAuthEntityFrameworkStore(other);
        await writer.UpsertAssignmentAsync(fixture.Grant("bob", "orders.read"));
        await writer.CommitAsync();
        await fixture.Store.StagePolicyReplacementAsync((await Service(fixture).ExportAsync("admin")).Value!.State, revision + 1);
        await using var concurrent = new WolfAuthDbContext(fixture.Options);
        var concurrentWriter = new WolfAuthEntityFrameworkStore(concurrent);
        await concurrentWriter.UpsertAssignmentAsync(fixture.Grant("alice", "orders.read"));
        await concurrentWriter.CommitAsync();
        await Assert.ThrowsAsync<DbUpdateConcurrencyException>(async () => await fixture.Store.CommitAsync());
        fixture.Store.DiscardPendingChanges();
        Assert.NotNull(await fixture.Store.FindAssignmentAsync("alice:orders.read"));
    }

    private WolfAuthPolicyMigrationService Service(WolfAuthGovernanceFixture fixture) => new(fixture.Store,
        Evaluator(fixture), fixture.Registry, fixture.Policy, _scope, new(), []);
    private WolfAuthEvaluator Evaluator(WolfAuthGovernanceFixture fixture) => new(fixture.Registry,
        new WolfAuthEffectiveAccessResolver(fixture.Store, fixture.Registry, fixture.Policy), fixture.Policy,
        ownershipStore: fixture.Store, teamStore: fixture.Store);
    private WolfAuthGovernanceSimulationCheck Check() => new() { CheckId = "read", SubjectId = "alice", PermissionKey = "orders.read" };
}
