using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using WolfAuth.EntityFrameworkCore;
using WolfAuth.Tests.Governance;

namespace WolfAuth.Tests.Migration;

/// <summary>Verifies migration policy errors, concurrent changes, cancellation and atomic-save failures.</summary>
public sealed class WolfAuthPolicyMigrationFailureTests
{
    private readonly WolfAuthRemoteScope _scope = new() { TenantKey = "tenant", EnvironmentKey = "qa" };

    /// <summary>Supplies independent error boundaries for every migration operation.</summary>
    public static IEnumerable<object[]> InvalidBoundaries()
    {
        foreach (var operation in new[] { "export", "compare", "import" })
            foreach (var invalid in new[] { "null", "reason", "degraded", "consistent", "permission", "policy-key",
                "scope", "version", "exception", "inactive", "blank-version", "blank-tenant", "blank-environment", "denied-as-allowed", "missing-permission" })
                yield return [operation, invalid];
    }

    /// <summary>A malformed policy result never exposes or replaces a policy package.</summary>
    [Theory]
    [MemberData(nameof(InvalidBoundaries))]
    public async Task PolicyBoundariesFailClosed(string operation, string invalid)
    {
        await using var fixture = new WolfAuthGovernanceFixture(); await fixture.SeedAsync();
        var package = (await Service(fixture).ExportAsync("admin")).Value!;
        if (invalid == "inactive")
        {
            await fixture.Store.UpsertSubjectAsync(new() { Subject = fixture.Subject("admin"), IsActive = false });
            await fixture.Store.CommitAsync();
        }
        var options = new WolfAuthOptions { PolicyVersion = invalid == "blank-version" ? null : "v1" };
        var scope = invalid == "blank-tenant" ? _scope with { TenantKey = "" } : invalid == "blank-environment" ? _scope with { EnvironmentKey = "" } : _scope;
        var service = Service(fixture, new InvalidEvaluator(invalid), options, scope);
        Assert.False(await Run(service, operation, package));
        Assert.Null(await fixture.Store.FindAssignmentAsync("alice:orders.read"));
    }

    /// <summary>Authorization and the captured snapshot must refer to the same committed policy revision.</summary>
    [Theory]
    [InlineData("export")]
    [InlineData("compare")]
    [InlineData("import")]
    public async Task ChangesDuringAuthorizationRejectTheOperation(string operation)
    {
        await using var fixture = new WolfAuthGovernanceFixture(); await fixture.SeedAsync();
        var package = (await Service(fixture).ExportAsync("admin")).Value!;
        var changed = false;
        var evaluator = new InvalidEvaluator("valid", async () =>
        {
            if (changed) return; changed = true;
            await using var context = new WolfAuthDbContext(fixture.Options);
            var writer = new WolfAuthEntityFrameworkStore(context);
            await writer.UpsertAssignmentAsync(fixture.Grant("bob", "orders.read")); await writer.CommitAsync();
        });
        Assert.False(await Run(Service(fixture, evaluator), operation, package));
        Assert.NotNull(await fixture.Store.FindAssignmentAsync("bob:orders.read"));
    }

    /// <summary>A failed save never returns a successful export, comparison or import receipt.</summary>
    [Theory]
    [InlineData("export")]
    [InlineData("compare")]
    [InlineData("import")]
    public async Task CommitFailuresAreClosedAndAudited(string operation)
    {
        var fault = new Fault();
        await using var fixture = new WolfAuthGovernanceFixture(fault); await fixture.SeedAsync();
        var service = Service(fixture);
        var package = (await service.ExportAsync("admin")).Value!;
        fault.Armed = true;
        Assert.False(await Run(service, operation, package));
        Assert.Equal(package.StoreRevision, await fixture.Store.GetPolicyRevisionAsync());
        Assert.False((await fixture.Store.GetRecentAsync())[0].Succeeded);
    }

    /// <summary>A closed persistence unit fails without exposing provider exception text.</summary>
    [Theory]
    [InlineData("export")]
    [InlineData("compare")]
    [InlineData("import")]
    public async Task UnavailablePersistenceDoesNotReturnData(string operation)
    {
        await using var fixture = new WolfAuthGovernanceFixture(); await fixture.SeedAsync();
        var service = Service(fixture);
        var package = (await service.ExportAsync("admin")).Value!;
        await fixture.Context.DisposeAsync();
        Assert.False(await Run(service, operation, package));
    }

    /// <summary>Cancellation before execution propagates unchanged.</summary>
    [Theory]
    [InlineData("export")]
    [InlineData("compare")]
    [InlineData("import")]
    public async Task CallerCancellationPropagates(string operation)
    {
        await using var fixture = new WolfAuthGovernanceFixture(); await fixture.SeedAsync();
        var service = Service(fixture); var package = (await service.ExportAsync("admin")).Value!;
        using var cancellation = new CancellationTokenSource(); cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Run(service, operation, package, cancellation.Token));
    }

    /// <summary>Cancellation and failure while recording a denial do not convert the denial into success.</summary>
    [Theory]
    [InlineData("export", true)]
    [InlineData("compare", true)]
    [InlineData("import", true)]
    [InlineData("export", false)]
    [InlineData("compare", false)]
    [InlineData("import", false)]
    public async Task DeniedAuditFailureRemainsClosed(string operation, bool cancel)
    {
        using var cancellation = new CancellationTokenSource();
        var fault = new Fault { Cancel = cancel ? cancellation : null };
        await using var fixture = new WolfAuthGovernanceFixture(fault); await fixture.SeedAsync();
        var package = (await Service(fixture).ExportAsync("admin")).Value!;
        var service = Service(fixture, new InvalidEvaluator("null"));
        fault.Armed = true;
        if (cancel) await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Run(service, operation, package, cancellation.Token));
        else Assert.False(await Run(service, operation, package));
    }

    private async Task<bool> Run(IWolfAuthPolicyMigrationService service, string operation, WolfAuthPolicyMigrationPackage package,
        CancellationToken token = default) => operation switch
    {
        "export" => (await service.ExportAsync("admin", token)).Succeeded,
        "compare" => (await service.CompareAsync("admin", package, [new() { CheckId = "read", SubjectId = "alice", PermissionKey = "orders.read" }], token)).Succeeded,
        _ => (await service.ImportAsync("admin", package, package.StateStamp, token)).Succeeded
    };
    private WolfAuthPolicyMigrationService Service(WolfAuthGovernanceFixture fixture, IWolfAuthEvaluator? evaluator = null,
        WolfAuthOptions? options = null, WolfAuthRemoteScope? scope = null) => new(fixture.Store,
        evaluator ?? new WolfAuthEvaluator(fixture.Registry, new WolfAuthEffectiveAccessResolver(fixture.Store, fixture.Registry, fixture.Policy), fixture.Policy),
        fixture.Registry, options ?? fixture.Policy, scope ?? _scope, new(), []);

    private sealed class InvalidEvaluator(string invalid, Func<Task>? before = null) : IWolfAuthEvaluator
    {
        public async ValueTask<WolfAuthEvaluationResult> CanAsync(WolfAuthEvaluationContext context, CancellationToken cancellationToken = default)
        {
            if (before is not null) await before();
            if (invalid == "null") return null!;
            if (invalid == "exception") throw new InvalidOperationException("fixture-provider-error");
            return new()
            {
                IsAllowed = invalid != "consistent", Reason = invalid == "reason" ? (WolfAuthEvaluationReason)999 :
                    invalid == "degraded" ? WolfAuthEvaluationReason.AllowedByDegradedCache :
                    invalid == "denied-as-allowed" ? WolfAuthEvaluationReason.DeniedMissingPermission : WolfAuthEvaluationReason.Allowed,
                PermissionKey = invalid == "missing-permission" ? (WolfAuthPermissionKey?)null : invalid == "permission" ? "other.read" : context.PermissionKey,
                PolicyKey = invalid == "policy-key" ? new WolfAuthPolicyKey("other") : (WolfAuthPolicyKey?)null,
                ScopeKey = invalid == "scope" ? new WolfAuthScopeKey("other") : context.ScopeKey,
                PolicyVersion = invalid == "version" ? "old" : invalid == "null-version" ? null : context.PolicyVersion
            };
        }
        public ValueTask<WolfAuthEffectiveAccess> GetEffectiveAccessAsync(WolfAuthSubject subject, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    /// <summary>Local evaluator compatibility preserves the explicitly supplied active version.</summary>
    [Fact]
    public async Task LocalEvaluatorCanUseTheExplicitVersionContext()
    {
        await using var fixture = new WolfAuthGovernanceFixture(); await fixture.SeedAsync();
        var result = await Service(fixture, new InvalidEvaluator("null-version")).ExportAsync("admin");
        Assert.True(result.Succeeded); Assert.Equal("v1", result.PolicyVersion);
    }

    private sealed class Fault : SaveChangesInterceptor
    {
        public bool Armed { get; set; }
        public CancellationTokenSource? Cancel { get; init; }
        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(DbContextEventData eventData, InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            if (!Armed) return ValueTask.FromResult(result);
            Armed = false;
            if (Cancel is not null) { Cancel.Cancel(); throw new OperationCanceledException(Cancel.Token); }
            throw new InvalidOperationException("Controlled failure before save.");
        }
    }
}
