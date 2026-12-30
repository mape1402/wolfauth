using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using WolfAuth.EntityFrameworkCore;

namespace WolfAuth.Tests.EntityFrameworkCore;

/// <summary>Tests host-owned governance catalog persistence and corrupt-inventory rejection.</summary>
public sealed class WolfAuthServiceCatalogStoreTests
{
    /// <summary>A missing catalog entry remains absent rather than becoming an invented definition.</summary>
    [Fact]
    public async Task FindAsync_ReturnsNullForMissingIdentifiers()
    {
        await using var context = new WolfAuthDbContext(Options());
        var store = new WolfAuthEntityFrameworkStore(context);
        Assert.Null(await store.FindContextAsync("missing"));
        Assert.Null(await store.FindServiceAsync("missing"));
    }

    /// <summary>A bounded context survives disposal and a fresh context scope.</summary>
    [Fact]
    public async Task Context_RoundTripsAcrossScopes()
    {
        var options = Options();
        await using (var context = new WolfAuthDbContext(options))
        {
            var store = new WolfAuthEntityFrameworkStore(context);
            await store.UpsertContextAsync(new WolfAuthBoundedContext { ContextKey = "sales", DisplayName = "Sales" });
            await store.CommitAsync();
        }
        await using var query = new WolfAuthDbContext(options);
        var reader = new WolfAuthEntityFrameworkStore(query);
        var item = Assert.Single(await reader.GetContextsAsync());
        Assert.Equal("Sales", item.DisplayName);
        Assert.True(item.IsActive);
        Assert.Equal("bounded-context:sales", item.ResourceKey);
        Assert.Equal(item, await reader.FindContextAsync("sales"));
    }

    /// <summary>Updating a context retains its identity and replaces the catalog metadata.</summary>
    [Fact]
    public async Task Context_UpdatesExistingDefinition()
    {
        await using var context = new WolfAuthDbContext(Options());
        var store = new WolfAuthEntityFrameworkStore(context);
        await store.UpsertContextAsync(new WolfAuthBoundedContext { ContextKey = "sales" });
        await store.CommitAsync();
        await store.UpsertContextAsync(new WolfAuthBoundedContext
            { ContextKey = "sales", DisplayName = "Archived sales", IsActive = false });
        await store.CommitAsync();
        var item = Assert.Single(await store.GetContextsAsync());
        Assert.False(item.IsActive);
        Assert.Equal("Archived sales", item.DisplayName);
    }

    /// <summary>A service preserves its explicit context and permission inventory across database scopes.</summary>
    [Fact]
    public async Task Service_RoundTripsAcrossScopes()
    {
        var options = Options();
        await using (var context = new WolfAuthDbContext(options))
        {
            var store = new WolfAuthEntityFrameworkStore(context);
            await store.UpsertContextAsync(new WolfAuthBoundedContext { ContextKey = "sales" });
            await store.UpsertServiceAsync(new WolfAuthServiceDefinition
            {
                ServiceKey = "orders", BoundedContextKey = "sales", DisplayName = "Orders",
                PermissionKeys = [new("orders.view"), new("orders.edit")]
            });
            await store.CommitAsync();
        }
        await using var query = new WolfAuthDbContext(options);
        var reader = new WolfAuthEntityFrameworkStore(query);
        var item = Assert.Single(await reader.GetServicesAsync());
        Assert.Equal("sales", item.BoundedContextKey);
        Assert.Equal("Orders", item.DisplayName);
        Assert.True(item.IsActive);
        Assert.Equal("service:orders", item.ResourceKey);
        Assert.Equal(new[] { "orders.view", "orders.edit" }, item.PermissionKeys.Select(key => key.ToString()));
        Assert.Equal(item.PermissionKeys, (await reader.FindServiceAsync("orders"))!.PermissionKeys);
    }

    /// <summary>An existing service can change metadata and permission inventory without creating a duplicate.</summary>
    [Fact]
    public async Task Service_UpdatesExistingDefinition()
    {
        await using var context = new WolfAuthDbContext(Options());
        var store = new WolfAuthEntityFrameworkStore(context);
        await store.UpsertContextAsync(new WolfAuthBoundedContext { ContextKey = "sales" });
        await store.UpsertServiceAsync(new WolfAuthServiceDefinition { ServiceKey = "orders", BoundedContextKey = "sales" });
        await store.CommitAsync();
        await store.UpsertServiceAsync(new WolfAuthServiceDefinition
            { ServiceKey = "orders", BoundedContextKey = "sales", DisplayName = "Archived orders", IsActive = false });
        await store.CommitAsync();
        var item = Assert.Single(await store.GetServicesAsync());
        Assert.False(item.IsActive);
        Assert.Equal("Archived orders", item.DisplayName);
        Assert.Empty(item.PermissionKeys);
    }

    /// <summary>Null definitions are rejected without staging a catalog write.</summary>
    [Fact]
    public async Task UpsertAsync_RejectsNullDefinitions()
    {
        await using var context = new WolfAuthDbContext(Options());
        var store = new WolfAuthEntityFrameworkStore(context);
        await Assert.ThrowsAsync<ArgumentNullException>(() => store.UpsertContextAsync(null!).AsTask());
        await Assert.ThrowsAsync<ArgumentNullException>(() => store.UpsertServiceAsync(null!).AsTask());
        Assert.Empty(context.ChangeTracker.Entries());
    }

    /// <summary>A corrupt stored permission inventory fails explicitly rather than becoming an empty policy.</summary>
    [Theory]
    [InlineData("null", typeof(InvalidOperationException))]
    [InlineData("invalid-json", typeof(JsonException))]
    [InlineData("[\"\" ]", typeof(ArgumentException))]
    public async Task Service_RejectsCorruptPermissionInventory(string json, Type expected)
    {
        await using var context = new WolfAuthDbContext(Options());
        context.GovernanceContexts.Add(new WolfAuthBoundedContextEntity { ContextKey = "sales" });
        context.GovernanceServices.Add(new WolfAuthServiceDefinitionEntity
            { ServiceKey = "orders", BoundedContextKey = "sales", PermissionsJson = json });
        await context.SaveChangesAsync();
        var store = new WolfAuthEntityFrameworkStore(context);
        var error = await Record.ExceptionAsync(async () => { await store.FindServiceAsync("orders"); });
        Assert.NotNull(error);
        Assert.True(expected.IsInstanceOfType(error), error.ToString());
    }

    /// <summary>The shared governance port resolves to the same persisted audit and transaction unit.</summary>
    [Fact]
    public void Registration_ReusesTheExistingPersistenceUnit()
    {
        var services = new ServiceCollection();
        services.AddWolfAuthEntityFrameworkCore(builder => builder.UseInMemoryDatabase(Guid.NewGuid().ToString()));
        using var provider = services.BuildServiceProvider(new ServiceProviderOptions
            { ValidateOnBuild = true, ValidateScopes = true });
        using var scope = provider.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IWolfAuthGovernanceStore>();
        Assert.Same(store, scope.ServiceProvider.GetRequiredService<IWolfAuthServiceCatalogStore>());
        Assert.Same(store, scope.ServiceProvider.GetRequiredService<IWolfAuthAuditStore>());
        Assert.Same(store, scope.ServiceProvider.GetRequiredService<IWolfAuthUnitOfWork>());
    }

    /// <summary>The host model preserves the mandatory service-to-context relationship during deletion.</summary>
    [Fact]
    public void Model_RequiresAContextForEachService()
    {
        using var context = new WolfAuthDbContext(Options());
        var relation = Assert.Single(context.Model.FindEntityType(typeof(WolfAuthServiceDefinitionEntity))!.GetForeignKeys());
        Assert.True(relation.IsRequired);
        Assert.Equal(DeleteBehavior.Restrict, relation.DeleteBehavior);
        Assert.Equal(typeof(WolfAuthBoundedContextEntity), relation.PrincipalEntityType.ClrType);
    }

    private DbContextOptions<WolfAuthDbContext> Options() =>
        new DbContextOptionsBuilder<WolfAuthDbContext>().UseInMemoryDatabase(Guid.NewGuid().ToString()).Options;
}
