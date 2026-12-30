using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using WolfAuth.EntityFrameworkCore;

namespace WolfAuth.Tests.EntityFrameworkCore;

/// <summary>Tests durable grant transitions without retaining arbitrary assignment metadata.</summary>
public sealed class WolfAuthAssignmentAuditSnapshotTests
{
    /// <summary>A new grant records an absent prior state and its resulting permission.</summary>
    [Fact]
    public async Task UpsertAsync_CreatesAfterSnapshotWithoutSourceLabel()
    {
        var (context, store, service) = await CreateFixtureAsync();
        await using var scope = context;
        var assignment = PermissionGrant() with { ResourceKey = "order-42", Source = "not-for-audit" };
        await service.UpsertAssignmentAsync(new WolfAuthAssignmentRequest
            { Assignment = assignment, ActorSubjectId = "operator-1" });

        var record = Assert.Single(await store.GetRecentAsync());
        Assert.Equal("null", record.Metadata["beforeGrant"]);
        using var after = JsonDocument.Parse(record.Metadata["afterGrant"]);
        Assert.Equal("grant-1", after.RootElement.GetProperty("assignmentId").GetString());
        Assert.Equal("Subject", after.RootElement.GetProperty("targetKind").GetString());
        Assert.Equal("subject-1", after.RootElement.GetProperty("subjectId").GetString());
        Assert.Equal(JsonValueKind.Null, after.RootElement.GetProperty("externalGroupKey").ValueKind);
        Assert.Equal("Permission", after.RootElement.GetProperty("grantKind").GetString());
        Assert.Equal("orders.view", after.RootElement.GetProperty("permissionKey").GetString());
        Assert.Equal(JsonValueKind.Null, after.RootElement.GetProperty("roleKey").ValueKind);
        Assert.Equal(assignment.ScopeKey.ToString(), after.RootElement.GetProperty("scopeKey").GetString());
        Assert.Equal("order-42", after.RootElement.GetProperty("resourceKey").GetString());
        Assert.Equal((WolfAuthSubjectId)"operator-1", record.ActorSubjectId);
        Assert.True(record.Succeeded);
        Assert.True(Guid.TryParseExact(record.CorrelationId, "n", out _));
        Assert.DoesNotContain("not-for-audit", JsonSerializer.Serialize(record));
    }

    /// <summary>A replacement retains the original subject permission and resulting external-group role.</summary>
    [Fact]
    public async Task UpsertAsync_RetainsPreviousAndResultingGrant()
    {
        var (context, store, service) = await CreateFixtureAsync();
        await using var scope = context;
        await store.UpsertAssignmentAsync(PermissionGrant());
        await store.CommitAsync();
        var replacement = new WolfAuthAssignment
        {
            AssignmentId = "grant-1", TargetKind = WolfAuthAssignmentTargetKind.ExternalGroup,
            ExternalGroupKey = "external-group", GrantKind = WolfAuthAssignmentGrantKind.Role,
            RoleKey = "reader", ScopeKey = "tenant-2", Source = "not-for-audit"
        };
        await service.UpsertAssignmentAsync(new WolfAuthAssignmentRequest { Assignment = replacement });

        var record = Assert.Single(await store.GetRecentAsync());
        using var before = JsonDocument.Parse(record.Metadata["beforeGrant"]);
        using var after = JsonDocument.Parse(record.Metadata["afterGrant"]);
        Assert.Equal("orders.view", before.RootElement.GetProperty("permissionKey").GetString());
        Assert.Equal("subject-1", before.RootElement.GetProperty("subjectId").GetString());
        Assert.Equal("ExternalGroup", after.RootElement.GetProperty("targetKind").GetString());
        Assert.Equal("external-group", after.RootElement.GetProperty("externalGroupKey").GetString());
        Assert.Equal("Role", after.RootElement.GetProperty("grantKind").GetString());
        Assert.Equal("reader", after.RootElement.GetProperty("roleKey").GetString());
        Assert.Equal("tenant-2", after.RootElement.GetProperty("scopeKey").GetString());
        Assert.Equal(JsonValueKind.Null, after.RootElement.GetProperty("subjectId").ValueKind);
        Assert.Equal(JsonValueKind.Null, after.RootElement.GetProperty("permissionKey").ValueKind);
        Assert.Equal(JsonValueKind.Null, after.RootElement.GetProperty("resourceKey").ValueKind);
        Assert.DoesNotContain("not-for-audit", JsonSerializer.Serialize(record));
    }

    /// <summary>Revocation retains the previous grant and explicitly records no resulting grant.</summary>
    [Fact]
    public async Task RemoveAsync_RetainsBeforeSnapshotAndNullAfter()
    {
        var (context, store, service) = await CreateFixtureAsync();
        await using var scope = context;
        await store.UpsertAssignmentAsync(PermissionGrant());
        await store.CommitAsync();
        Assert.True(await service.RemoveAssignmentAsync("grant-1", "operator-1"));

        var record = Assert.Single(await store.GetRecentAsync());
        Assert.Equal(WolfAuthAuditAction.AssignmentRemoved, record.Action);
        using var before = JsonDocument.Parse(record.Metadata["beforeGrant"]);
        Assert.Equal("orders.view", before.RootElement.GetProperty("permissionKey").GetString());
        Assert.Equal("null", record.Metadata["afterGrant"]);
        Assert.Equal((WolfAuthSubjectId)"operator-1", record.ActorSubjectId);
        Assert.Null(await store.FindAssignmentAsync("grant-1"));
    }

    /// <summary>The identity query/export preserves snapshots after opening a fresh database scope.</summary>
    [Fact]
    public async Task GetRecentAsync_PreservesGrantSnapshotsAcrossScopes()
    {
        var options = CreateOptions();
        var (context, _, service) = await CreateFixtureAsync(options);
        await using (context)
        {
            await service.UpsertAssignmentAsync(new WolfAuthAssignmentRequest { Assignment = PermissionGrant() });
        }
        await using var queryContext = new WolfAuthDbContext(options);
        var store = new WolfAuthEntityFrameworkStore(queryContext);
        var record = Assert.Single(await new WolfAuthIdentityAuditService(store, store).GetRecentAsync());
        Assert.Equal("null", record.Metadata["beforeGrant"]);
        using var after = JsonDocument.Parse(record.Metadata["afterGrant"]);
        Assert.Equal("orders.view", after.RootElement.GetProperty("permissionKey").GetString());
    }

    private WolfAuthAssignment PermissionGrant() => new()
    {
        AssignmentId = "grant-1", TargetKind = WolfAuthAssignmentTargetKind.Subject,
        SubjectId = "subject-1", GrantKind = WolfAuthAssignmentGrantKind.Permission, PermissionKey = "orders.view"
    };

    private DbContextOptions<WolfAuthDbContext> CreateOptions() =>
        new DbContextOptionsBuilder<WolfAuthDbContext>().UseInMemoryDatabase(Guid.NewGuid().ToString()).Options;

    private async Task<(WolfAuthDbContext Context, WolfAuthEntityFrameworkStore Store,
        WolfAuthAdministrationService Service)> CreateFixtureAsync(DbContextOptions<WolfAuthDbContext>? options = null)
    {
        var context = new WolfAuthDbContext(options ?? CreateOptions());
        var store = new WolfAuthEntityFrameworkStore(context);
        await store.UpsertSubjectAsync(new WolfAuthStoredSubject
        {
            Subject = new WolfAuthSubject { SubjectId = "subject-1", Provider = "test", ExternalUserId = "subject-1" }
        });
        await store.CommitAsync();
        var registry = new WolfAuthPermissionRegistryBuilder().AddPermission("orders.view")
            .AddRole("reader", role => role.AddPermission("orders.view")).Build();
        var evaluator = new WolfAuthEvaluator(registry, new WolfAuthEffectiveAccessResolver(store, registry));
        return (context, store, new WolfAuthAdministrationService(store,
            new WolfAuthAssignmentValidator(registry), evaluator, store, store, store));
    }
}
