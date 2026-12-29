using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using WolfAuth.AspNetCore;
using WolfAuth.EntityFrameworkCore;

namespace WolfAuth.Tests.EntityFrameworkCore;

/// <summary>
/// Tests host registration of the WolfAuth Entity Framework Core store.
/// </summary>
public sealed class WolfAuthEntityFrameworkRegistrationTests
{
    /// <summary>
    /// Verifies that the host gets one shared store per scope in either registration order.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AddWolfAuthEntityFrameworkCore_UsesOneStorePerScope(bool configureDatabaseFirst)
    {
        var services = new ServiceCollection();
        var databaseName = Guid.NewGuid().ToString("N");
        if (configureDatabaseFirst)
        {
            services.AddWolfAuthEntityFrameworkCore(options => options.UseInMemoryDatabase(databaseName));
            services.AddWolfAuth();
        }
        else
        {
            services.AddWolfAuth();
            services.AddWolfAuthEntityFrameworkCore(options => options.UseInMemoryDatabase(databaseName));
        }

        using var provider = services.BuildServiceProvider(validateScopes: true);
        using var firstScope = provider.CreateScope();
        using var secondScope = provider.CreateScope();
        var scopedServices = firstScope.ServiceProvider;
        var store = Assert.IsType<WolfAuthEntityFrameworkStore>(
            Assert.Single(scopedServices.GetServices<IWolfAuthAuthorizationStore>()));

        Assert.Same(store, Assert.Single(scopedServices.GetServices<IWolfAuthSubjectStore>()));
        Assert.Same(store, Assert.Single(scopedServices.GetServices<IWolfAuthAssignmentStore>()));
        Assert.Same(store, Assert.Single(scopedServices.GetServices<IWolfAuthTeamStore>()));
        Assert.Same(store, Assert.Single(scopedServices.GetServices<IWolfAuthCatalogStore>()));
        Assert.Same(store, Assert.Single(scopedServices.GetServices<IWolfAuthResourceOwnershipStore>()));
        Assert.Same(store, Assert.Single(scopedServices.GetServices<IWolfAuthLocalStateReader>()));
        Assert.Same(store, Assert.Single(scopedServices.GetServices<IWolfAuthAuditStore>()));
        Assert.Same(store, Assert.Single(scopedServices.GetServices<IWolfAuthUnitOfWork>()));
        Assert.NotSame(store, secondScope.ServiceProvider.GetRequiredService<IWolfAuthAuthorizationStore>());
    }

    /// <summary>
    /// Verifies that writes committed through the registered unit of work are visible in another scope.
    /// </summary>
    [Fact]
    public async Task AddWolfAuthEntityFrameworkCore_PersistsSubjectsAcrossScopes()
    {
        var services = new ServiceCollection();
        var databaseName = Guid.NewGuid().ToString("N");
        services.AddWolfAuth();
        services.AddWolfAuthEntityFrameworkCore(options => options.UseInMemoryDatabase(databaseName));
        using var provider = services.BuildServiceProvider(validateScopes: true);
        var subject = new WolfAuthSubject
        {
            SubjectId = "subject-1",
            Provider = "test",
            ExternalUserId = "external-1"
        };

        await using (var writeScope = provider.CreateAsyncScope())
        {
            var subjects = writeScope.ServiceProvider.GetRequiredService<IWolfAuthSubjectStore>();
            await subjects.UpsertSubjectAsync(new WolfAuthStoredSubject { Subject = subject });
            await writeScope.ServiceProvider.GetRequiredService<IWolfAuthUnitOfWork>().CommitAsync();
        }

        await using var readScope = provider.CreateAsyncScope();
        var authorizationStore = readScope.ServiceProvider.GetRequiredService<IWolfAuthAuthorizationStore>();
        Assert.True(await authorizationStore.IsKnownSubjectAsync(subject));
    }

    /// <summary>
    /// Verifies that selecting persistence without a provider fails on authorization store resolution.
    /// </summary>
    [Fact]
    public void AddWolfAuthEntityFrameworkCore_RejectsMissingProvider()
    {
        var services = new ServiceCollection();
        services.AddWolfAuth();
        services.AddWolfAuthEntityFrameworkCore(_ => { });
        using var provider = services.BuildServiceProvider(validateScopes: true);
        using var scope = provider.CreateScope();

        var exception = Assert.Throws<InvalidOperationException>(
            scope.ServiceProvider.GetRequiredService<IWolfAuthAuthorizationStore>);

        Assert.Contains("configure exactly one database provider", exception.Message);
    }

    /// <summary>
    /// Verifies that registration rejects a null service collection.
    /// </summary>
    [Fact]
    public void AddWolfAuthEntityFrameworkCore_RejectsNullServices()
    {
        IServiceCollection services = null!;
        Assert.Throws<ArgumentNullException>("services", () => services.AddWolfAuthEntityFrameworkCore(_ => { }));
    }

    /// <summary>
    /// Verifies that registration requires a host configuration callback.
    /// </summary>
    [Fact]
    public void AddWolfAuthEntityFrameworkCore_RejectsNullConfiguration()
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentNullException>("configure", () => services.AddWolfAuthEntityFrameworkCore(null!));
    }
}
