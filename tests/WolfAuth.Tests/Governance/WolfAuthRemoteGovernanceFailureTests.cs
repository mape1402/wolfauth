using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using WolfAuth.AspNetCore;

namespace WolfAuth.Tests.Governance;

/// <summary>Tests fail-closed remote behavior without external services or real credentials.</summary>
public sealed class WolfAuthRemoteGovernanceFailureTests
{
    private readonly WolfAuthRemoteScope _scope = new() { TenantKey = "tenant-a", EnvironmentKey = "qa" };
    private readonly JsonSerializerOptions _json = new WolfAuthGovernanceJson().Create();

    /// <summary>An inconsistent envelope cannot become an accepted mutation or expose a failed result's payload.</summary>
    [Theory]
    [InlineData("scope")]
    [InlineData("actor")]
    [InlineData("operation")]
    [InlineData("version")]
    [InlineData("result")]
    [InlineData("reason")]
    [InlineData("false-applied")]
    [InlineData("null")]
    [InlineData("malformed")]
    [InlineData("http")]
    [InlineData("provider")]
    public async Task RejectsInvalidMutationResponse(string invalid)
    {
        var response = new WolfAuthRemoteGovernanceResponse<bool> { Scope = _scope, ActorSubjectId = "admin", Operation = "change",
            Result = new() { Succeeded = true, Reason = "Allowed", PolicyVersion = "v1", Value = true } };
        var node = JsonNode.Parse(JsonSerializer.Serialize(response, _json))!;
        switch (invalid)
        {
            case "scope": node["scope"]!["tenantKey"] = "other"; break;
            case "actor": node["actorSubjectId"] = "other"; break;
            case "operation": node["operation"] = "snapshot"; break;
            case "version": node["result"]!["policyVersion"] = "old"; break;
            case "result": node["result"] = null; break;
            case "reason": node["result"]!["reason"] = ""; break;
            case "false-applied": node["result"]!["value"] = false; break;
        }
        using var client = new HttpClient(new Handler(invalid == "null" ? "null" : invalid == "malformed" ? "invalid" : node.ToJsonString(), invalid))
            { BaseAddress = new Uri("https://authority.test/") };
        var service = Service(client);
        var result = await service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.UpsertTeam,
            Team = new() { TeamKey = "x", DisplayName = "X" } });
        Assert.False(result.Succeeded);
        Assert.False(result.Value);
    }

    /// <summary>Missing local identity, scope, version or service credential stops before the HTTP request.</summary>
    [Theory]
    [InlineData("actor")]
    [InlineData("scope")]
    [InlineData("version")]
    [InlineData("credential")]
    [InlineData("change")]
    [InlineData("simulation")]
    public async Task MissingAuthorityInputsDoNotSend(string missing)
    {
        var handler = new Handler("null", "");
        using var client = new HttpClient(handler) { BaseAddress = new Uri("https://authority.test/") };
        var remote = new WolfAuthRemoteGovernanceService(client,
            new() { Scope = missing == "scope" ? _scope with { TenantKey = "" } : _scope },
            new() { PolicyVersion = missing == "version" ? null : "v1" }, new Tokens(missing == "credential" ? null : "test-service"));
        if (missing == "change") Assert.False((await remote.ApplyAsync("admin", null!)).Succeeded);
        else if (missing == "simulation") Assert.False((await remote.SimulateAsync("admin", null!)).Succeeded);
        else Assert.False((await remote.GetSnapshotAsync(missing == "actor" ? default : new("admin"))).Succeeded);
        Assert.Equal(0, handler.Calls);
    }

    /// <summary>Caller cancellation remains cancellation while authority timeouts become closed failures.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CancellationHasExplicitSemantics(bool caller)
    {
        using var client = new HttpClient(new Handler("null", "wait")) { BaseAddress = new Uri("https://authority.test/") };
        var service = new WolfAuthRemoteGovernanceService(client, new() { Scope = _scope, DecisionTimeout = TimeSpan.FromMilliseconds(30) },
            new() { PolicyVersion = "v1" }, new Tokens("test-service"));
        using var cancellation = new CancellationTokenSource();
        if (caller) cancellation.Cancel();
        if (caller) await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.GetSnapshotAsync("admin", cancellation.Token).AsTask());
        else Assert.False((await service.GetSnapshotAsync("admin")).Succeeded);
    }

    private WolfAuthRemoteGovernanceService Service(HttpClient client) => new(client, new() { Scope = _scope },
        new() { PolicyVersion = "v1" }, new Tokens("test-service"));

    /// <summary>Missing, incomplete or mismatched simulation decisions cannot be presented as qualified impacts.</summary>
    [Theory]
    [InlineData("version")]
    [InlineData("proposed-version")]
    [InlineData("null")]
    [InlineData("empty")]
    [InlineData("duplicate")]
    [InlineData("incomplete")]
    [InlineData("subject")]
    [InlineData("check")]
    [InlineData("resource")]
    [InlineData("empty-checks")]
    public async Task RejectsUnboundSimulationImpacts(string invalid)
    {
        var check = new WolfAuthGovernanceSimulationCheck { CheckId = "read", SubjectId = "alice", PermissionKey = "orders.read" };
        var impact = new WolfAuthGovernanceImpact { CheckId = "read", SubjectId = "alice", BeforeReason = "Allowed",
            AfterReason = "Allowed", IsComplete = true };
        var analysis = new WolfAuthGovernanceSimulation { BeforePolicyVersion = "v1", AfterPolicyVersion = "v2", Impacts = [impact] };
        analysis = invalid switch
        {
            "version" => analysis with { BeforePolicyVersion = "other" },
            "proposed-version" => analysis with { AfterPolicyVersion = "other" },
            "null" => analysis,
            "empty" => analysis with { Impacts = [] },
            "duplicate" => analysis with { Impacts = [impact, impact] },
            "incomplete" => analysis with { Impacts = [impact with { IsComplete = false }] },
            "subject" => analysis with { Impacts = [impact with { SubjectId = "bob" }] },
            "check" => analysis with { Impacts = [impact with { CheckId = "other" }] },
            "resource" => analysis with { Impacts = [impact with { ResourceKey = "other" }] },
            _ => analysis
        };
        var response = new WolfAuthRemoteGovernanceResponse<WolfAuthGovernanceSimulation> { Scope = _scope,
            ActorSubjectId = "admin", Operation = "simulate", Result = new() { Succeeded = true, Reason = "simulated", PolicyVersion = "v1", Value = analysis } };
        var serialized = JsonNode.Parse(JsonSerializer.Serialize(response, _json))!;
        if (invalid == "null") serialized["result"]!["value"]!["impacts"] = null;
        using var client = new HttpClient(new Handler(serialized.ToJsonString(), "")) { BaseAddress = new Uri("https://authority.test/") };
        var result = await Service(client).SimulateAsync("admin", new() { ExpectedPolicyVersion = "v1", ProposedPolicyVersion = "v2",
            Proposed = new(), Checks = invalid == "duplicate" ? [check, check with { CheckId = "second" }] : invalid == "empty-checks" ? [] : [check] });
        Assert.False(result.Succeeded);
        Assert.Null(result.Value);
    }
    private sealed class Tokens(string? token) : IWolfAuthRemoteServiceTokenProvider
    {
        public ValueTask<string?> GetBearerTokenAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult(token);
    }
    private sealed class Handler(string body, string behavior) : HttpMessageHandler
    {
        public int Calls { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            if (behavior == "provider") throw new HttpRequestException("Controlled provider failure.");
            if (behavior == "wait") await Task.Delay(Timeout.Infinite, cancellationToken);
            return new(behavior == "http" ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK)
                { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        }
    }
}
