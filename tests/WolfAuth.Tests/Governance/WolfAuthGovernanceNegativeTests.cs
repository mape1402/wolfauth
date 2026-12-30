namespace WolfAuth.Tests.Governance;

/// <summary>Checks rejected governance inputs and policy failures without retaining partial mutations.</summary>
public sealed class WolfAuthGovernanceNegativeTests
{
    /// <summary>Invalid catalog, membership and ownership requests cannot leave partially staged changes.</summary>
    [Theory]
    [InlineData("unknown-operation", "invalid-change")]
    [InlineData("payload-count", "invalid-change")]
    [InlineData("payload-kind", "invalid-change")]
    [InlineData("transfer-field", "invalid-change")]
    [InlineData("initial-field", "invalid-change")]
    [InlineData("permission-version", "invalid-permission")]
    [InlineData("permission-risk", "invalid-permission")]
    [InlineData("role-permission", "unknown-permission")]
    [InlineData("team-name", "invalid-team")]
    [InlineData("context-name", "invalid-context")]
    [InlineData("context-owner", "invalid-owner")]
    [InlineData("service-parent", "invalid-context")]
    [InlineData("service-name", "invalid-service")]
    [InlineData("member-unknown", "invalid-member")]
    [InlineData("member-team-missing", "invalid-member")]
    [InlineData("member-absent", "member-not-found")]
    [InlineData("owner-team", "invalid-owner")]
    [InlineData("transfer-expected", "ownership-conflict")]
    [InlineData("role-null", "invalid-role")]
    [InlineData("role-key", "invalid-role")]
    [InlineData("member-team-key", "invalid-member")]
    [InlineData("member-subject-key", "invalid-member")]
    [InlineData("remove-team-key", "invalid-member")]
    [InlineData("remove-subject-key", "invalid-member")]
    [InlineData("owner-resource", "invalid-owner")]
    [InlineData("owner-resource-long", "invalid-owner")]
    [InlineData("transfer-resource", "invalid-owner")]
    [InlineData("transfer-expected-key", "invalid-owner")]
    [InlineData("transfer-team", "invalid-owner")]
    public async Task InvalidChangesDoNotPersist(string scenario, string reason)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var change = scenario switch
        {
            "unknown-operation" => new() { Operation = (WolfAuthGovernanceOperation)99, Team = new() { TeamKey = "x", DisplayName = "X" } },
            "payload-count" => new() { Operation = WolfAuthGovernanceOperation.UpsertTeam,
                Team = new() { TeamKey = "x", DisplayName = "X" }, Context = new() { ContextKey = "x" } },
            "payload-kind" => new() { Operation = WolfAuthGovernanceOperation.UpsertContext, Team = new() { TeamKey = "x", DisplayName = "X" } },
            "transfer-field" => new() { Operation = WolfAuthGovernanceOperation.UpsertTeam,
                Team = new() { TeamKey = "x", DisplayName = "X" }, ExpectedTeamKey = "alpha" },
            "initial-field" => new() { Operation = WolfAuthGovernanceOperation.UpsertTeam,
                Team = new() { TeamKey = "x", DisplayName = "X" }, InitialOwnerTeamKey = "alpha" },
            "permission-version" => new() { Operation = WolfAuthGovernanceOperation.UpsertPermission,
                Permission = new() { Key = "x", Version = 0 } },
            "permission-risk" => new() { Operation = WolfAuthGovernanceOperation.UpsertPermission,
                Permission = new() { Key = "x", RiskLevel = (WolfAuthPermissionRiskLevel)99 } },
            "role-permission" => new() { Operation = WolfAuthGovernanceOperation.UpsertRole,
                Role = new() { Key = "x", Permissions = [new() { PermissionKey = "unknown" }] } },
            "team-name" => new() { Operation = WolfAuthGovernanceOperation.UpsertTeam, Team = new() { TeamKey = "alpha", DisplayName = "" } },
            "context-name" => new() { Operation = WolfAuthGovernanceOperation.UpsertContext,
                Context = new() { ContextKey = "x", DisplayName = new string('x', 301) }, InitialOwnerTeamKey = "alpha" },
            "context-owner" => new() { Operation = WolfAuthGovernanceOperation.UpsertContext, Context = new() { ContextKey = "x" } },
            "service-parent" => new() { Operation = WolfAuthGovernanceOperation.UpsertService,
                Service = new() { ServiceKey = "x", BoundedContextKey = "missing" }, InitialOwnerTeamKey = "alpha" },
            "service-name" => new() { Operation = WolfAuthGovernanceOperation.UpsertService,
                Service = new() { ServiceKey = "x", BoundedContextKey = "sales", DisplayName = new string('x', 301) }, InitialOwnerTeamKey = "alpha" },
            "member-unknown" => new() { Operation = WolfAuthGovernanceOperation.AddMember, Member = new() { TeamKey = "alpha", SubjectId = "missing" } },
            "member-team-missing" => new() { Operation = WolfAuthGovernanceOperation.AddMember, Member = new() { TeamKey = "missing", SubjectId = "alice" } },
            "member-absent" => new() { Operation = WolfAuthGovernanceOperation.RemoveMember, Member = new() { TeamKey = "alpha", SubjectId = "bob" } },
            "owner-team" => new() { Operation = WolfAuthGovernanceOperation.CreateOwnership, Ownership = new() { ResourceKey = "x", TeamKey = "missing" } },
            "role-null" => new() { Operation = WolfAuthGovernanceOperation.UpsertRole, Role = new() { Key = "x", Permissions = null! } },
            "role-key" => new() { Operation = WolfAuthGovernanceOperation.UpsertRole, Role = new() { Key = default } },
            "member-team-key" => new() { Operation = WolfAuthGovernanceOperation.AddMember, Member = new() { TeamKey = "", SubjectId = "alice" } },
            "member-subject-key" => new() { Operation = WolfAuthGovernanceOperation.AddMember, Member = new() { TeamKey = "alpha", SubjectId = default } },
            "remove-team-key" => new() { Operation = WolfAuthGovernanceOperation.RemoveMember, Member = new() { TeamKey = "", SubjectId = "alice" } },
            "remove-subject-key" => new() { Operation = WolfAuthGovernanceOperation.RemoveMember, Member = new() { TeamKey = "alpha", SubjectId = default } },
            "owner-resource" => new() { Operation = WolfAuthGovernanceOperation.CreateOwnership, Ownership = new() { ResourceKey = "", TeamKey = "alpha" } },
            "owner-resource-long" => new() { Operation = WolfAuthGovernanceOperation.CreateOwnership, Ownership = new() { ResourceKey = new string('x', 301), TeamKey = "alpha" } },
            "transfer-resource" => new() { Operation = WolfAuthGovernanceOperation.TransferOwnership, Ownership = new() { ResourceKey = "", TeamKey = "beta" }, ExpectedTeamKey = "alpha" },
            "transfer-expected-key" => new() { Operation = WolfAuthGovernanceOperation.TransferOwnership, Ownership = new() { ResourceKey = "x", TeamKey = "beta" } },
            "transfer-team" => new() { Operation = WolfAuthGovernanceOperation.TransferOwnership, Ownership = new() { ResourceKey = "x", TeamKey = "missing" }, ExpectedTeamKey = "alpha" },
            _ => new WolfAuthGovernanceChange { Operation = WolfAuthGovernanceOperation.TransferOwnership,
                Ownership = new() { ResourceKey = "x", TeamKey = "beta" }, ExpectedTeamKey = "alpha" }
        };
        var before = (await host.Store.ReadLocalStateAsync()).Teams.Count;
        var result = await host.Service.ApplyAsync("admin", change);
        Assert.False(result.Succeeded);
        Assert.Equal(reason, result.Reason);
        var state = await host.Store.ReadLocalStateAsync();
        Assert.Equal(before, state.Teams.Count);
        Assert.Empty(await host.Store.GetContextsAsync());
        Assert.Empty(await host.Store.GetServicesAsync());
        Assert.Empty(state.ResourceOwnerships);
        Assert.False(Assert.Single(state.RecentAudit).Succeeded);
    }

    /// <summary>An evaluator exception, inconsistent decision or degraded cached allow never authorizes a write.</summary>
    [Theory]
    [InlineData("throw")]
    [InlineData("null")]
    [InlineData("permission")]
    [InlineData("missing-permission")]
    [InlineData("version")]
    [InlineData("scope")]
    [InlineData("reason")]
    [InlineData("allowed")]
    [InlineData("inconsistent-allow")]
    [InlineData("cached")]
    public async Task PolicyFailuresDoNotAuthorizeChanges(string failure)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var service = new WolfAuthGovernanceService(host.Store, new Evaluator(failure), host.Registry, host.Policy);
        Assert.False((await service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.UpsertTeam,
            Team = new() { TeamKey = "x", DisplayName = "X" } })).Succeeded);
        Assert.False((await service.GetSnapshotAsync("admin")).Succeeded);
        Assert.False((await service.SimulateAsync("admin", null!)).Succeeded);
        Assert.Null(await host.Store.FindTeamAsync("x"));
    }

    /// <summary>Caller cancellation propagates and abandons pending governance tracking.</summary>
    [Fact]
    public async Task CancellationDoesNotBecomeACommittedFailure()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => host.Service.GetSnapshotAsync("admin", cancellation.Token).AsTask());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => host.Service.ApplyAsync("admin", null!, cancellation.Token).AsTask());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => host.Service.SimulateAsync("admin", null!, cancellation.Token).AsTask());
        Assert.Empty(host.Context.ChangeTracker.Entries());
    }

    private sealed class Evaluator(string behavior) : IWolfAuthEvaluator
    {
        public ValueTask<WolfAuthEvaluationResult> CanAsync(WolfAuthEvaluationContext context, CancellationToken cancellationToken = default)
        {
            if (behavior == "throw") throw new InvalidOperationException("Controlled failure.");
            var result = WolfAuthEvaluationResult.Allow(WolfAuthEvaluationReason.AllowedByDirectPermission,
                permissionKey: context.PermissionKey) with { PolicyVersion = "v1" };
            return ValueTask.FromResult(behavior switch
            {
                "null" => null!,
                "permission" => result with { PermissionKey = "other" },
                "missing-permission" => result with { PermissionKey = null },
                "version" => result with { PolicyVersion = "other" },
                "scope" => result with { ScopeKey = "other" },
                "reason" => result with { Reason = (WolfAuthEvaluationReason)99 },
                "allowed" => result with { IsAllowed = false },
                "inconsistent-allow" => result with { Reason = WolfAuthEvaluationReason.DeniedMissingPermission },
                _ => result with { Reason = WolfAuthEvaluationReason.AllowedByDegradedCache }
            });
        }
        public ValueTask<WolfAuthEffectiveAccess> GetEffectiveAccessAsync(WolfAuthSubject subject, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }
}
