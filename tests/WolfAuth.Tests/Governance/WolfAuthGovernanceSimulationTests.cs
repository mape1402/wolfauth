namespace WolfAuth.Tests.Governance;

/// <summary>Checks isolated policy impact, explicit inventory and incomplete policy reporting.</summary>
public sealed class WolfAuthGovernanceSimulationTests
{
    /// <summary>A dry run reports gains and losses against the actual published registry without changing assignments.</summary>
    [Fact]
    public async Task DryRunReportsGainsAndLossesWithoutPublishing()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        await host.Store.UpsertAssignmentAsync(host.Grant("alice", "orders.read"));
        await host.Store.CommitAsync();
        var snapshot = (await host.Service.GetSnapshotAsync("admin")).Value!;
        var proposed = snapshot with
        {
            Assignments = [host.Grant("bob", "orders.read")],
            Services = [new() { ServiceKey = "orders", BoundedContextKey = "sales", PermissionKeys = [new("orders.read")] }]
        };
        var result = await host.Service.SimulateAsync("admin", new() { ExpectedPolicyVersion = "v1",
            ProposedPolicyVersion = "v2", Proposed = proposed,
            Checks = [Check("loses", "alice"), Check("gains", "bob")] });
        Assert.True(result.Succeeded);
        Assert.True(result.Value!.IsComplete);
        var lost = result.Value.Impacts.Single(item => item.CheckId == "loses");
        Assert.True(lost.BeforeAllowed);
        Assert.False(lost.AfterAllowed);
        var gained = result.Value.Impacts.Single(item => item.CheckId == "gains");
        Assert.False(gained.BeforeAllowed);
        Assert.True(gained.AfterAllowed);
        Assert.Equal("orders", Assert.Single(gained.AffectedServiceKeys));
        Assert.Single(await host.Store.GetAssignmentsAsync(host.Subject("alice")));
        Assert.Empty(await host.Store.GetAssignmentsAsync(host.Subject("bob")));
        Assert.Equal("v1", host.Policy.PolicyVersion);
        Assert.Contains((await host.Store.ReadLocalStateAsync()).RecentAudit,
            item => item.Action == WolfAuthAuditAction.PolicySimulated && item.Succeeded && item.Metadata["policyVersion"] == "v1");
    }

    /// <summary>An absent read-only host handler produces an incomplete report rather than an invented definitive denial.</summary>
    [Fact]
    public async Task UnsupportedPolicyRemainsIncomplete()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var snapshot = (await host.Service.GetSnapshotAsync("admin")).Value!;
        var service = new WolfAuthGovernanceService(host.Store, new WolfAuthEvaluator(host.Registry,
            new WolfAuthEffectiveAccessResolver(host.Store, host.Registry, host.Policy), host.Policy), host.Registry, host.Policy, [new Policy(false)]);
        var result = await service.SimulateAsync("admin", new() { ExpectedPolicyVersion = "v1",
            ProposedPolicyVersion = "v2", Proposed = snapshot,
            Checks = [new() { CheckId = "host-policy", SubjectId = "alice", Kind = WolfAuthEvaluationKind.Policy, PolicyKey = "host.rule" }] });
        Assert.False(result.Succeeded);
        var impact = Assert.Single(result.Value!.Impacts);
        Assert.False(impact.IsComplete);
        Assert.False(impact.BeforeAllowed);
        Assert.False(impact.AfterAllowed);
        Assert.Equal("unsupported-policy", impact.BeforeReason);
    }

    /// <summary>Stale versions, missing subjects, empty checks and duplicate identities cannot produce a valid impact report.</summary>
    [Theory]
    [InlineData("version")]
    [InlineData("empty")]
    [InlineData("unknown")]
    [InlineData("duplicate")]
    [InlineData("kind")]
    [InlineData("target")]
    [InlineData("null")]
    [InlineData("null-check")]
    [InlineData("policy-null")]
    [InlineData("mixed-policy")]
    public async Task InvalidSimulationFailsClosed(string invalid)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var request = new WolfAuthGovernanceSimulationRequest { ExpectedPolicyVersion = "v1", ProposedPolicyVersion = "v2",
            Proposed = (await host.Service.GetSnapshotAsync("admin")).Value!, Checks = [Check("check", "alice")] };
        request = invalid switch
        {
            "version" => request with { ExpectedPolicyVersion = "old" },
            "empty" => request with { Checks = [] },
            "unknown" => request with { Checks = [Check("check", "unknown")] },
            "duplicate" => request with { Checks = [Check("same", "alice"), Check("same", "bob")] },
            "kind" => request with { Checks = [Check("check", "alice") with { Kind = (WolfAuthEvaluationKind)9 }] },
            "target" => request with { Checks = [Check("check", "alice") with { PermissionKey = null }] },
            "null-check" => request with { Checks = [null!] },
            "policy-null" => request with { Checks = [new() { CheckId = "check", SubjectId = "alice", Kind = WolfAuthEvaluationKind.Policy }] },
            "mixed-policy" => request with { Checks = [new() { CheckId = "check", SubjectId = "alice", Kind = WolfAuthEvaluationKind.Policy,
                PolicyKey = "orders.policy", PermissionKey = "orders.read" }] },
            _ => null!
        };
        var result = await host.Service.SimulateAsync("admin", request);
        Assert.False(result.Succeeded);
        Assert.Null(result.Value);
    }

    /// <summary>Simulation uses the same authorization gate as publication governance.</summary>
    [Fact]
    public async Task UnprivilegedActorCannotSimulate()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var result = await host.Service.SimulateAsync("alice", new() { ExpectedPolicyVersion = "v1",
            ProposedPolicyVersion = "v2", Proposed = new(), Checks = [Check("check", "alice")] });
        Assert.False(result.Succeeded);
        Assert.Null(result.Value);
    }

    private WolfAuthGovernanceSimulationCheck Check(string id, string subject) =>
        new() { CheckId = id, SubjectId = new(subject), PermissionKey = "orders.read" };

    /// <summary>Inconsistent proposed grants, catalog references and owners cannot produce a qualified comparison.</summary>
    [Theory]
    [InlineData("role-permission")]
    [InlineData("assignment")]
    [InlineData("teams")]
    [InlineData("owners")]
    [InlineData("member-team")]
    [InlineData("member-subject")]
    [InlineData("owner-team")]
    [InlineData("owner-members")]
    [InlineData("owner-inactive-subject")]
    [InlineData("null-proposed")]
    [InlineData("blank-proposed-version")]
    public async Task InvalidProposedPolicyFailsClosed(string invalid)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var snapshot = (await host.Service.GetSnapshotAsync("admin")).Value!;
        if (invalid == "owner-inactive-subject")
        {
            await host.Store.UpsertSubjectAsync(new() { Subject = host.Subject("bob"), IsActive = false });
            await host.Store.CommitAsync();
        }
        var proposed = invalid switch
        {
            "role-permission" => snapshot with { Roles = [new() { Key = "x", Permissions = [new() { PermissionKey = "missing" }] }] },
            "assignment" => snapshot with { Assignments = [host.Grant("alice", "missing")] },
            "teams" => snapshot with { Teams = [snapshot.Teams[0], snapshot.Teams[0]] },
            "owners" => snapshot with { Ownerships = [new() { ResourceKey = "x", TeamKey = "alpha" }, new() { ResourceKey = "x", TeamKey = "beta" }] },
            "member-team" => snapshot with { Memberships = [new() { TeamKey = "missing", SubjectId = "alice" }] },
            "member-subject" => snapshot with { Memberships = [new() { TeamKey = "alpha", SubjectId = "missing" }] },
            "owner-team" => snapshot with { Ownerships = [new() { ResourceKey = "x", TeamKey = "missing" }] },
            "owner-members" => snapshot with { Memberships = [], Ownerships = [new() { ResourceKey = "x", TeamKey = "alpha" }] },
            "owner-inactive-subject" => snapshot with { Ownerships = [new() { ResourceKey = "x", TeamKey = "beta" }] },
            "null-proposed" => null!,
            _ => snapshot
        };
        var result = await host.Service.SimulateAsync("admin", new() { ExpectedPolicyVersion = "v1",
            ProposedPolicyVersion = invalid == "blank-proposed-version" ? "" : "v2", Proposed = proposed, Checks = [Check("check", "alice")] });
        Assert.False(result.Succeeded);
        Assert.Null(result.Value);
        Assert.Empty((await host.Store.ReadLocalStateAsync()).ResourceOwnerships);
    }

    /// <summary>Only explicitly read-only policy handlers run in isolated before and after evaluations.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReadOnlyPolicyHandlerParticipatesWithoutPublishing(bool error)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var builder = new WolfAuthPermissionRegistryBuilder();
        foreach (var permission in host.Registry.Permissions) builder.AddPermission(permission);
        builder.AddPolicy("orders.policy");
        var registry = builder.Build();
        var evaluator = new WolfAuthEvaluator(registry, new WolfAuthEffectiveAccessResolver(host.Store, registry, host.Policy), host.Policy);
        var handler = new Policy(error);
        var service = new WolfAuthGovernanceService(host.Store, evaluator, registry, host.Policy, [handler]);
        var snapshot = (await service.GetSnapshotAsync("admin")).Value! with
            { Services = [new() { ServiceKey = "orders", BoundedContextKey = "sales", PermissionKeys = [new("orders.read")] }] };
        var result = await service.SimulateAsync("admin", new() { ExpectedPolicyVersion = "v1", ProposedPolicyVersion = "v2",
            Proposed = snapshot, Checks = [new() { CheckId = "policy", SubjectId = "alice", Kind = WolfAuthEvaluationKind.Policy, PolicyKey = "orders.policy" }] });
        Assert.Equal(!error, result.Succeeded);
        Assert.Equal(error ? 1 : 2, handler.Calls);
        Assert.Equal("v1", host.Policy.PolicyVersion);
        Assert.Empty((await host.Store.ReadLocalStateAsync()).ResourceOwnerships);
    }

    private sealed class Policy(bool error) : IWolfAuthReadOnlyPolicyEvaluator
    {
        public int Calls { get; private set; }
        public WolfAuthPolicyKey PolicyKey => "orders.policy";
        public ValueTask<WolfAuthEvaluationResult> EvaluateAsync(WolfAuthEvaluationContext context, CancellationToken cancellationToken = default)
        {
            Calls++;
            if (error) throw new InvalidOperationException("Controlled policy failure.");
            return ValueTask.FromResult(WolfAuthEvaluationResult.Allow(WolfAuthEvaluationReason.Allowed, policyKey: PolicyKey));
        }
    }

    /// <summary>Ownership dry runs identify both affected resources and services without transferring the live owner.</summary>
    [Fact]
    public async Task ResourceOwnershipTransferIsOnlySimulated()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        await host.Store.CreateOwnershipAsync(new() { ResourceKey = "service:orders", TeamKey = "alpha" }, "admin", "seed", "v1");
        await host.Store.UpsertServiceAsync(new() { ServiceKey = "orders", BoundedContextKey = "sales", PermissionKeys = [new("orders.read")] });
        await host.Store.UpsertAssignmentAsync(host.Grant("alice", "orders.read"));
        await host.Store.UpsertAssignmentAsync(host.Grant("bob", "orders.read"));
        await host.Store.CommitAsync();
        var snapshot = (await host.Service.GetSnapshotAsync("admin")).Value!;
        var proposed = snapshot with { Ownerships = [new() { ResourceKey = "service:orders", TeamKey = "beta" }],
            Roles = [new() { Key = "reader", Permissions = [new() { PermissionKey = "orders.read" }] }] };
        var result = await host.Service.SimulateAsync("admin", new() { ExpectedPolicyVersion = "v1", ProposedPolicyVersion = "v2",
            Proposed = proposed, Checks = [Check("alice", "alice") with { Resource = new() { ResourceKey = "service:orders" } },
                Check("bob", "bob") with { Resource = new() { ResourceKey = "service:orders" } }] });
        Assert.True(result.Succeeded);
        Assert.True(result.Value!.Impacts[0].BeforeAllowed);
        Assert.False(result.Value.Impacts[0].AfterAllowed);
        Assert.False(result.Value.Impacts[1].BeforeAllowed);
        Assert.True(result.Value.Impacts[1].AfterAllowed);
        Assert.Equal("orders", Assert.Single(result.Value.Impacts[0].AffectedServiceKeys));
        Assert.Equal("alpha", (await host.Store.FindOwnershipAsync("service:orders"))!.TeamKey);
    }
}
