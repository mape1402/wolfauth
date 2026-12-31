using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using WolfAuth.AspNetCore;
using WolfAuth.Tests.Governance;

namespace WolfAuth.Tests.Migration;

/// <summary>Checks remote migration binding, malformed evidence and pre-transport validation without real network traffic.</summary>
public sealed class WolfAuthRemoteMigrationFailureTests
{
    private readonly WolfAuthRemoteScope _scope = new() { TenantKey = "tenant", EnvironmentKey = "qa" };
    private readonly WolfAuthAuditContext _context = new();

    /// <summary>A remote exporter cannot substitute another actor, operation, scope, correlation or package.</summary>
    [Theory]
    [InlineData("scope")]
    [InlineData("actor")]
    [InlineData("operation")]
    [InlineData("correlation")]
    [InlineData("version")]
    [InlineData("reason")]
    [InlineData("degraded")]
    [InlineData("null-result")]
    [InlineData("null-value")]
    [InlineData("package-format")]
    [InlineData("package-scope")]
    [InlineData("package-version")]
    [InlineData("package-catalog")]
    [InlineData("package-catalog-scope")]
    [InlineData("package-catalog-version")]
    [InlineData("package-state")]
    [InlineData("package-subjects")]
    [InlineData("package-checksum")]
    [InlineData("failed-with-data")]
    [InlineData("null-body")]
    [InlineData("bad-json")]
    [InlineData("http")]
    [InlineData("exception")]
    public async Task InvalidExportResponsesAreRejected(string invalid)
    {
        await using var fixture = new WolfAuthGovernanceFixture(); await fixture.SeedAsync();
        var package = await Package(fixture);
        var node = JsonSerializer.SerializeToNode(new WolfAuthRemotePolicyMigrationResponse<WolfAuthPolicyMigrationPackage>
        { Scope = _scope, ActorSubjectId = "admin", CorrelationId = _context.CorrelationId, Operation = "export",
            Result = new() { Succeeded = true, Reason = "exported", PolicyVersion = "v1", Value = package } }, new WolfAuthGovernanceJson().Create())!;
        switch (invalid)
        {
            case "scope": node["scope"]!["tenantKey"] = "other"; break;
            case "actor": node["actorSubjectId"] = "other"; break;
            case "operation": node["operation"] = "import"; break;
            case "correlation": node["correlationId"] = Guid.NewGuid(); break;
            case "version": node["result"]!["policyVersion"] = "old"; break;
            case "reason": node["result"]!["reason"] = ""; break;
            case "degraded": node["result"]!["reason"] = "AllowedByDegradedCache"; break;
            case "null-result": node["result"] = null; break;
            case "null-value": node["result"]!["value"] = null; break;
            case "package-format": node["result"]!["value"]!["formatVersion"] = 2; break;
            case "package-scope": node["result"]!["value"]!["scope"]!["tenantKey"] = "other"; break;
            case "package-version": node["result"]!["value"]!["policyVersion"] = "old"; break;
            case "package-catalog": node["result"]!["value"]!["catalog"] = null; break;
            case "package-catalog-scope": node["result"]!["value"]!["catalog"]!["scope"]!["tenantKey"] = "other"; break;
            case "package-catalog-version": node["result"]!["value"]!["catalog"]!["policyVersion"] = "old"; break;
            case "package-state": node["result"]!["value"]!["state"] = null; break;
            case "package-subjects": node["result"]!["value"]!["subjects"] = null; break;
            case "package-checksum": node["result"]!["value"]!["stateStamp"] = "wrong"; break;
            case "failed-with-data": node["result"]!["succeeded"] = false; break;
        }
        using var client = Client((_, _) => invalid == "exception" ? throw new HttpRequestException("fixture-error") :
            Task.FromResult(new HttpResponseMessage(invalid == "http" ? HttpStatusCode.Forbidden : HttpStatusCode.OK)
            { Content = new StringContent(invalid == "bad-json" ? "{bad" : invalid == "null-body" ? "null" : node.ToJsonString()) }));
        var result = await Service(client).ExportAsync("admin");
        Assert.False(result.Succeeded); Assert.Null(result.Value); Assert.DoesNotContain("fixture-error", result.Reason);
    }

    /// <summary>Missing required request inputs and credentials fail before transport.</summary>
    [Theory]
    [InlineData("actor")]
    [InlineData("version")]
    [InlineData("tenant")]
    [InlineData("environment")]
    [InlineData("credential")]
    [InlineData("package")]
    [InlineData("checks")]
    [InlineData("precondition")]
    public async Task InvalidRequestNeverContactsAuthority(string invalid)
    {
        await using var fixture = new WolfAuthGovernanceFixture(); await fixture.SeedAsync();
        var package = await Package(fixture);
        using var client = Client((_, _) => throw new InvalidOperationException("Transport must not run."));
        var scope = invalid == "tenant" ? _scope with { TenantKey = "" } : invalid == "environment" ? _scope with { EnvironmentKey = "" } : _scope;
        var service = Service(client, scope, invalid == "version" ? "" : "v1", invalid == "credential" ? null : "fixture-service");
        var result = invalid switch
        {
            "package" => (await service.CompareAsync("admin", null!, [Check()])).Succeeded,
            "checks" => (await service.CompareAsync("admin", package, [])).Succeeded,
            "precondition" => (await service.ImportAsync("admin", package, "")).Succeeded,
            _ => (await service.ExportAsync(invalid == "actor" ? default : new WolfAuthSubjectId("admin"))).Succeeded
        };
        Assert.False(result);
    }

    /// <summary>Incomplete, mismatched or error-bearing comparison evidence never qualifies a migration.</summary>
    [Theory]
    [InlineData("before-version")]
    [InlineData("after-version")]
    [InlineData("impacts-null")]
    [InlineData("count")]
    [InlineData("incomplete")]
    [InlineData("check")]
    [InlineData("subject")]
    [InlineData("resource")]
    [InlineData("before-inconsistent")]
    [InlineData("after-inconsistent")]
    [InlineData("before-unknown")]
    [InlineData("degraded")]
    [InlineData("unavailable")]
    [InlineData("invalid-response")]
    [InlineData("invalid-request")]
    public async Task InvalidComparisonsCannotSucceed(string invalid)
    {
        await using var fixture = new WolfAuthGovernanceFixture(); await fixture.SeedAsync();
        var package = await Package(fixture);
        var node = JsonSerializer.SerializeToNode(new WolfAuthRemotePolicyMigrationResponse<WolfAuthGovernanceSimulation>
        { Scope = _scope, ActorSubjectId = "admin", CorrelationId = _context.CorrelationId, Operation = "compare",
            Result = new() { Succeeded = true, Reason = "simulated", PolicyVersion = "v1", Value = new()
            { BeforePolicyVersion = "v1", AfterPolicyVersion = "v1", Impacts = [new() { CheckId = "read", SubjectId = "alice",
                BeforeAllowed = false, AfterAllowed = false, BeforeReason = "DeniedMissingPermission", AfterReason = "DeniedMissingPermission", IsComplete = true }] } } },
            new WolfAuthGovernanceJson().Create())!;
        var value = node["result"]!["value"]!;
        switch (invalid)
        {
            case "before-version": value["beforePolicyVersion"] = "old"; break;
            case "after-version": value["afterPolicyVersion"] = "old"; break;
            case "impacts-null": value["impacts"] = null; break;
            case "count": value["impacts"] = new JsonArray(); break;
            case "incomplete": value["impacts"]![0]!["isComplete"] = false; break;
            case "check": value["impacts"]![0]!["checkId"] = "other"; break;
            case "subject": value["impacts"]![0]!["subjectId"] = "other"; break;
            case "resource": value["impacts"]![0]!["resourceKey"] = "other"; break;
            case "before-inconsistent": value["impacts"]![0]!["beforeAllowed"] = true; break;
            case "after-inconsistent": value["impacts"]![0]!["afterAllowed"] = true; break;
            case "before-unknown": value["impacts"]![0]!["beforeReason"] = "unknown"; break;
            case "degraded": value["impacts"]![0]!["beforeAllowed"] = true; value["impacts"]![0]!["beforeReason"] = "AllowedByDegradedCache"; break;
            case "unavailable": value["impacts"]![0]!["beforeReason"] = "DeniedRemoteUnavailable"; break;
            case "invalid-response": value["impacts"]![0]!["beforeReason"] = "DeniedRemoteInvalidResponse"; break;
            case "invalid-request": value["impacts"]![0]!["beforeReason"] = "DeniedInvalidRequest"; break;
        }
        using var client = Client((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(node.ToJsonString()) }));
        var result = await Service(client).CompareAsync("admin", package, [Check()]);
        Assert.False(result.Succeeded); Assert.Null(result.Value);
    }

    /// <summary>A fabricated applied stamp or unrelated inverse state does not qualify an import receipt.</summary>
    [Theory]
    [InlineData("applied")]
    [InlineData("precondition")]
    [InlineData("catalog")]
    public async Task ImportReceiptsBindTheExpectedTargetAndAppliedState(string invalid)
    {
        await using var fixture = new WolfAuthGovernanceFixture(); await fixture.SeedAsync();
        var package = await Package(fixture);
        var before = invalid == "catalog" ? package with { Catalog = package.Catalog with { Permissions = [] } } : package;
        before = before with { StateStamp = new WolfAuthPolicyStateSerializer().GetStamp(before) };
        var result = new WolfAuthRemotePolicyMigrationResponse<WolfAuthPolicyMigrationReceipt>
        { Scope = _scope, ActorSubjectId = "admin", CorrelationId = _context.CorrelationId, Operation = "import",
            Result = new() { Succeeded = true, Reason = "imported", PolicyVersion = "v1", Value = new()
            { RollbackPackage = before, AppliedStateStamp = new string('f', 64) } } };
        using var client = Client((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        { Content = new StringContent(JsonSerializer.Serialize(result, new WolfAuthGovernanceJson().Create())) }));
        var receipt = await Service(client).ImportAsync("admin", package, invalid == "precondition" ? "other" : before.StateStamp);
        Assert.False(receipt.Succeeded); Assert.Null(receipt.Value);
    }

    /// <summary>Caller cancellation is not reported as a provider success or retried mutation.</summary>
    [Fact]
    public async Task CancellationPropagates()
    {
        using var client = Client((_, token) => Task.FromCanceled<HttpResponseMessage>(token));
        using var cancellation = new CancellationTokenSource(); cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await Service(client).ExportAsync("admin", cancellation.Token));
    }

    private async ValueTask<WolfAuthPolicyMigrationPackage> Package(WolfAuthGovernanceFixture fixture) =>
        (await new WolfAuthPolicyMigrationService(fixture.Store, new WolfAuthEvaluator(fixture.Registry,
            new WolfAuthEffectiveAccessResolver(fixture.Store, fixture.Registry, fixture.Policy), fixture.Policy),
            fixture.Registry, fixture.Policy, _scope, new(), []).ExportAsync("admin")).Value!;
    private WolfAuthRemotePolicyMigrationService Service(HttpClient client, WolfAuthRemoteScope? scope = null,
        string version = "v1", string? credential = "fixture-service") => new(client, new() { Scope = scope ?? _scope },
        new() { PolicyVersion = version }, new Tokens(credential), _context);
    private HttpClient Client(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) =>
        new(new Handler(send)) { BaseAddress = new("https://authority.test/") };
    private WolfAuthGovernanceSimulationCheck Check() => new() { CheckId = "read", SubjectId = "alice", PermissionKey = "orders.read" };
    private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => send(request, cancellationToken);
    }
    private sealed class Tokens(string? value) : IWolfAuthRemoteServiceTokenProvider
    {
        public ValueTask<string?> GetBearerTokenAsync(CancellationToken cancellationToken = default)
        { cancellationToken.ThrowIfCancellationRequested(); return ValueTask.FromResult(value); }
    }
}
