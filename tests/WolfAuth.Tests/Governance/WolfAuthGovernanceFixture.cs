using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using WolfAuth.EntityFrameworkCore;

namespace WolfAuth.Tests.Governance;

/// <summary>Hosts actual local authorization and persistence for governance behavior tests.</summary>
internal sealed class WolfAuthGovernanceFixture : IAsyncDisposable
{
    public DbContextOptions<WolfAuthDbContext> Options { get; }
    public WolfAuthDbContext Context { get; }
    public WolfAuthEntityFrameworkStore Store { get; }
    public WolfAuthPermissionRegistry Registry { get; }
    public WolfAuthOptions Policy { get; } = new() { PolicyVersion = "v1" };
    public WolfAuthGovernanceService Service { get; }

    public WolfAuthGovernanceFixture(IInterceptor? interceptor = null)
    {
        var builder = new DbContextOptionsBuilder<WolfAuthDbContext>().UseInMemoryDatabase(Guid.NewGuid().ToString("n"));
        if (interceptor is not null) builder.AddInterceptors(interceptor);
        Options = builder.Options;
        Context = new(Options);
        Store = new(Context);
        Registry = new WolfAuthPermissionRegistryBuilder().AddWolfAuthGovernancePermissions()
            .AddPermission("orders.read").AddPermission("orders.edit").Build();
        var evaluator = new WolfAuthEvaluator(Registry, new WolfAuthEffectiveAccessResolver(Store, Registry, Policy),
            Policy, ownershipStore: Store, teamStore: Store);
        Service = new(Store, evaluator, Registry, Policy);
    }

    public async Task SeedAsync()
    {
        foreach (var id in new[] { "admin", "alice", "bob" })
            await Store.UpsertSubjectAsync(new WolfAuthStoredSubject { Subject = Subject(id) });
        foreach (var key in Registry.Permissions.Where(item => item.Key.Value.StartsWith("wolfauth.governance.", StringComparison.Ordinal)))
            await Store.UpsertAssignmentAsync(Grant("admin", key.Key));
        foreach (var team in new[] { "alpha", "beta" })
            await Store.UpsertTeamAsync(new WolfAuthTeam { TeamKey = team, DisplayName = team });
        await Store.AddMembershipAsync(new WolfAuthTeamMembership { TeamKey = "alpha", SubjectId = "alice" });
        await Store.AddMembershipAsync(new WolfAuthTeamMembership { TeamKey = "beta", SubjectId = "bob" });
        await Store.CommitAsync();
        Context.ChangeTracker.Clear();
    }

    public WolfAuthSubject Subject(string id) => new() { SubjectId = new(id), Provider = "test", ExternalUserId = new(id) };
    public WolfAuthAssignment Grant(string id, WolfAuthPermissionKey permission) => new()
    {
        AssignmentId = id + ":" + permission.Value, TargetKind = WolfAuthAssignmentTargetKind.Subject,
        SubjectId = new WolfAuthSubjectId(id), GrantKind = WolfAuthAssignmentGrantKind.Permission, PermissionKey = permission
    };
    public ValueTask DisposeAsync() => Context.DisposeAsync();
}
