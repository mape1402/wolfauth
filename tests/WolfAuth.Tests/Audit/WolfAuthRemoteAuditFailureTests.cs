using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using WolfAuth.AspNetCore;
using WolfAuth.Tests.Governance;

namespace WolfAuth.Tests.Audit;

/// <summary>Verifies that malformed or unavailable remote audit providers cannot return protected evidence as success.</summary>
public sealed class WolfAuthRemoteAuditFailureTests
{
    private readonly WolfAuthRemoteScope _scope = new() { TenantKey = "tenant", EnvironmentKey = "qa" };
    private readonly Guid _id = Guid.NewGuid();

    /// <summary>Every scope, actor, version, correlation and result binding is enforced independently.</summary>
    [Theory]
    [InlineData("scope")]
    [InlineData("actor")]
    [InlineData("correlation")]
    [InlineData("version")]
    [InlineData("reason")]
    [InlineData("degraded")]
    [InlineData("denied-reason")]
    [InlineData("unknown-reason")]
    [InlineData("value")]
    [InlineData("count")]
    [InlineData("entry-null")]
    [InlineData("entry-correlation")]
    [InlineData("entry-action")]
    [InlineData("entry-id")]
    [InlineData("entry-reason")]
    [InlineData("failed-with-data")]
    [InlineData("null-body")]
    [InlineData("null-result")]
    [InlineData("bad-json")]
    [InlineData("http")]
    [InlineData("exception")]
    public async Task InvalidProviderResponsesNeverExposeData(string invalid)
    {
        var node = JsonSerializer.SerializeToNode(new WolfAuthRemoteAuditResponse
        {
            Scope = _scope, ActorSubjectId = "admin", CorrelationId = _id,
            Result = new() { Succeeded = true, Reason = "AllowedByDirectPermission", PolicyVersion = "v1",
                Value = [new() { AuditId = "event", Action = WolfAuthAuditAction.GovernanceChanged,
                    CorrelationId = _id, Reason = "allowed", OccurredAt = DateTimeOffset.UtcNow }] }
        }, new WolfAuthGovernanceJson().Create())!;
        switch (invalid)
        {
            case "scope": node["scope"]!["tenantKey"] = "other"; break;
            case "actor": node["actorSubjectId"] = "other"; break;
            case "correlation": node["correlationId"] = Guid.NewGuid(); break;
            case "version": node["result"]!["policyVersion"] = "old"; break;
            case "reason": node["result"]!["reason"] = ""; break;
            case "degraded": node["result"]!["reason"] = "AllowedByDegradedCache"; break;
            case "denied-reason": node["result"]!["reason"] = "DeniedMissingPermission"; break;
            case "unknown-reason": node["result"]!["reason"] = "999"; break;
            case "value": node["result"]!["value"] = null; break;
            case "count": node["result"]!["value"]!.AsArray().Add(node["result"]!["value"]![0]!.DeepClone()); break;
            case "entry-null": node["result"]!["value"]![0] = null; break;
            case "entry-correlation": node["result"]!["value"]![0]!["correlationId"] = Guid.NewGuid(); break;
            case "entry-action": node["result"]!["value"]![0]!["action"] = 999; break;
            case "entry-id": node["result"]!["value"]![0]!["auditId"] = ""; break;
            case "entry-reason": node["result"]!["value"]![0]!["reason"] = ""; break;
            case "failed-with-data": node["result"]!["succeeded"] = false; break;
            case "null-result": node["result"] = null; break;
        }
        using var handler = new Handler((_, _) => invalid == "exception" ? throw new HttpRequestException("fixture-error") :
            Task.FromResult(new HttpResponseMessage(invalid == "http" ? HttpStatusCode.Forbidden : HttpStatusCode.OK)
            { Content = new StringContent(invalid == "bad-json" ? "{bad" : invalid == "null-body" ? "null" : node.ToJsonString()) }));
        using var client = new HttpClient(handler) { BaseAddress = new("https://authority.test/") };
        var service = Create(client);
        var result = await service.ReadAsync("admin", new() { CorrelationId = _id, Take = 1 });
        Assert.False(result.Succeeded); Assert.Null(result.Value);
        Assert.DoesNotContain("fixture-error", result.Reason);
    }

    /// <summary>Invalid callers and missing credentials never contact an authority.</summary>
    [Theory]
    [InlineData("query")]
    [InlineData("correlation")]
    [InlineData("take-low")]
    [InlineData("take-high")]
    [InlineData("actor")]
    [InlineData("version")]
    [InlineData("tenant")]
    [InlineData("environment")]
    [InlineData("credential")]
    public async Task InvalidRequestsDoNotUseTransport(string invalid)
    {
        using var client = new HttpClient(new Handler((_, _) => throw new InvalidOperationException("No network expected.")))
        { BaseAddress = new("https://authority.test/") };
        var scope = invalid == "tenant" ? _scope with { TenantKey = "" } : invalid == "environment" ? _scope with { EnvironmentKey = "" } : _scope;
        var service = Create(client, scope, invalid == "version" ? "" : "v1", invalid == "credential" ? null : "fixture-service");
        var query = invalid == "query" ? null : new WolfAuthAuditQuery
        { CorrelationId = invalid == "correlation" ? Guid.Empty : _id, Take = invalid == "take-low" ? 0 : invalid == "take-high" ? 101 : 1 };
        var result = await service.ReadAsync(invalid == "actor" ? default : new("admin"), query!);
        Assert.False(result.Succeeded); Assert.Null(result.Value);
        Assert.NotEqual("provider-error", result.Reason);
    }

    /// <summary>Caller cancellation is propagated rather than converted into an empty successful query.</summary>
    [Fact]
    public async Task CallerCancellationIsPreserved()
    {
        using var client = new HttpClient(new Handler((_, token) => Task.FromCanceled<HttpResponseMessage>(token)))
        { BaseAddress = new("https://authority.test/") };
        using var cancellation = new CancellationTokenSource(); cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await Create(client).ReadAsync("admin",
            new() { CorrelationId = _id }, cancellation.Token));
    }

    private WolfAuthRemoteCorrelatedAuditService Create(HttpClient client, WolfAuthRemoteScope? scope = null,
        string version = "v1", string? credential = "fixture-service") => new(client, new() { Scope = scope ?? _scope },
        new() { PolicyVersion = version }, new Tokens(credential), new());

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
