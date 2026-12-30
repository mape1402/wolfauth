using Microsoft.Extensions.DependencyInjection;
using WolfAuth.AspNetCore;
using WolfAuth.EntityFrameworkCore;

namespace WolfAuth.Tests.Governance;

/// <summary>Checks opt-in composition, read-only visibility and provider disposal failures.</summary>
public sealed class WolfAuthGovernanceCompositionTests
{
    /// <summary>Local and remote registrations expose the same host-facing governance service contract.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CompositionSelectsExplicitMode(bool remote)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var services = new ServiceCollection();
        services.AddWolfAuth(builder => { builder.Registry.AddWolfAuthGovernancePermissions(); builder.Options.PolicyVersion = "v1"; });
        services.AddSingleton<IWolfAuthGovernanceStore>(host.Store);
        services.AddWolfAuthGovernance();
        services.AddWolfAuthGovernance();
        if (remote)
        {
            services.AddSingleton(new WolfAuthRemoteClientOptions { Scope = new() { TenantKey = "tenant", EnvironmentKey = "qa" } });
            services.AddSingleton<IWolfAuthRemoteServiceTokenProvider>(new Tokens());
            services.AddWolfAuthRemoteGovernance();
        }
        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();
        var service = scope.ServiceProvider.GetRequiredService<IWolfAuthGovernanceService>();
        if (remote) Assert.IsType<WolfAuthRemoteGovernanceService>(service);
        else Assert.IsType<WolfAuthGovernanceService>(service);
    }

    /// <summary>A read-only actor sees disabled write capabilities while the protected snapshot remains readable.</summary>
    [Fact]
    public async Task ReadPermissionDoesNotImplyWriteCapabilities()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        await host.Store.UpsertAssignmentAsync(host.Grant("alice", WolfAuthGovernancePermissionRegistryExtensions.Read));
        await host.Store.CommitAsync();
        var result = await host.Service.GetSnapshotAsync("alice");
        Assert.True(result.Succeeded);
        Assert.False(result.Value!.CanManage);
        Assert.False(result.Value.CanTransfer);
        Assert.False(result.Value.CanSimulate);
    }

    /// <summary>Provider disposal and failed failure-auditing return closed results without leaking exceptions.</summary>
    [Fact]
    public async Task DisposedProviderCannotAuthorizeAnyOperation()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        await host.Context.DisposeAsync();
        Assert.False((await host.Service.GetSnapshotAsync("admin")).Succeeded);
        Assert.False((await host.Service.ApplyAsync("admin", null!)).Succeeded);
        Assert.False((await host.Service.SimulateAsync("admin", null!)).Succeeded);
    }

    /// <summary>A missing actor is audited without inventing an identity; a missing mutation never succeeds.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MissingOperationInputsFailClosed(bool missingActor)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        Assert.False((await host.Service.ApplyAsync(missingActor ? default : new("admin"), null!)).Succeeded);
        var audit = Assert.Single((await host.Store.ReadLocalStateAsync()).RecentAudit);
        Assert.Equal(missingActor, audit.ActorSubjectId is null);
    }

    /// <summary>Simulation persistence cannot expose mutable team or ownership operations.</summary>
    [Fact]
    public async Task SimulationStoreRejectsEveryMutation()
    {
        var type = typeof(WolfAuthGovernanceService).Assembly.GetType("WolfAuth.WolfAuthGovernanceSimulationStore", throwOnError: true)!;
        var snapshot = new WolfAuthLocalStateSnapshot { Teams = [new() { TeamKey = "alpha", DisplayName = "Alpha" }],
            TeamMemberships = [new() { TeamKey = "alpha", SubjectId = "alice" }],
            ResourceOwnerships = [new() { ResourceKey = "resource:1", TeamKey = "alpha" }] };
        var instance = Activator.CreateInstance(type, [snapshot])!;
        var teams = (IWolfAuthTeamStore)instance;
        var owners = (IWolfAuthResourceOwnershipStore)instance;
        Assert.Equal("Alpha", (await teams.FindTeamAsync("alpha"))!.DisplayName);
        Assert.Single(await teams.GetMembershipsAsync("alpha"));
        Assert.NotNull(await owners.FindOwnershipAsync("resource:1"));
        Assert.Throws<NotSupportedException>(() => teams.UpsertTeamAsync(snapshot.Teams[0]));
        Assert.Throws<NotSupportedException>(() => teams.AddMembershipAsync(snapshot.TeamMemberships[0]));
        Assert.Throws<NotSupportedException>(() => teams.RemoveMembershipAsync("alpha", "alice"));
        Assert.Throws<NotSupportedException>(() => owners.CreateOwnershipAsync(snapshot.ResourceOwnerships[0], "admin", "test", "v1"));
        Assert.Throws<NotSupportedException>(() => owners.TransferOwnershipAsync("resource:1", "alpha", "beta", "admin", "test", "v1"));
        Assert.Equal("alpha", (await owners.FindOwnershipAsync("resource:1"))!.TeamKey);
    }

    private sealed class Tokens : IWolfAuthRemoteServiceTokenProvider
    {
        public ValueTask<string?> GetBearerTokenAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult<string?>(null);
    }
}
