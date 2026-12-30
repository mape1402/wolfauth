using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using WolfAuth.AspNetCore;

namespace WolfAuth.Tests.Integration;

/// <summary>Checks direct assignment reads against untrusted remote response data.</summary>
public sealed class WolfAuthRemoteAssignmentsClientTests
{
    private const string Response = """
        {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"subjectId":"subject-1","assignments":[{"assignmentId":"direct","targetKind":0,"subjectId":"subject-1","grantKind":0,"permissionKey":"projects.edit"}]}
        """;

    /// <summary>Client validation rejects inconsistent remote data without returning fabricated grants.</summary>
    [Theory]
    [InlineData("scope")]
    [InlineData("subject")]
    [InlineData("assignments")]
    [InlineData("entry")]
    [InlineData("target")]
    [InlineData("grant-subject")]
    [InlineData("missing-grant-subject")]
    [InlineData("null")]
    public async Task QueryRejectsInvalidResponse(string invalid)
    {
        var node = JsonNode.Parse(Response)!;
        switch (invalid)
        {
            case "scope": node["scope"]!["tenantKey"] = "other"; break;
            case "subject": node["subjectId"] = "other"; break;
            case "assignments": node["assignments"] = null; break;
            case "entry": node["assignments"]![0] = null; break;
            case "target": node["assignments"]![0]!["targetKind"] = 1; break;
            case "grant-subject": node["assignments"]![0]!["subjectId"] = "other"; break;
            case "missing-grant-subject": node["assignments"]![0]!["subjectId"] = null; break;
        }
        using var client = new HttpClient(new Handler(invalid == "null" ? "null" : node.ToJsonString()))
            { BaseAddress = new Uri("https://policy.test/") };
        var evaluator = Create(client);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            evaluator.GetSubjectAssignmentsAsync("subject-1").AsTask());
    }

    /// <summary>A valid empty result represents no direct grants.</summary>
    [Fact]
    public async Task QueryAcceptsEmptyDirectAssignments()
    {
        var node = JsonNode.Parse(Response)!;
        node["assignments"] = new JsonArray();
        using var client = new HttpClient(new Handler(node.ToJsonString())) { BaseAddress = new Uri("https://policy.test/") };
        Assert.Empty(await Create(client).GetSubjectAssignmentsAsync("subject-1"));
    }

    /// <summary>Invalid local inputs fail before a remote administration request can be made.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task QueryRequiresConfiguredScopeAndSubject(bool invalidScope)
    {
        var handler = new Handler(Response);
        using var client = new HttpClient(handler) { BaseAddress = new Uri("https://policy.test/") };
        var options = new WolfAuthRemoteClientOptions
        { Scope = new WolfAuthRemoteScope { TenantKey = invalidScope ? "" : "tenant-a", EnvironmentKey = "qa" } };
        var evaluator = new WolfAuthRemoteEvaluator(client, options, new Tokens());
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            evaluator.GetSubjectAssignmentsAsync(invalidScope ? (WolfAuthSubjectId)"subject-1" : default).AsTask());
        Assert.Equal(0, handler.Calls);
    }

    private static WolfAuthRemoteEvaluator Create(HttpClient client) => new(client,
        new WolfAuthRemoteClientOptions { Scope = new WolfAuthRemoteScope { TenantKey = "tenant-a", EnvironmentKey = "qa" } },
        new Tokens());

    private sealed class Handler(string response) : HttpMessageHandler
    {
        public int Calls { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                { Content = new StringContent(response, Encoding.UTF8, "application/json") });
        }
    }

    private sealed class Tokens : IWolfAuthRemoteServiceTokenProvider
    {
        public ValueTask<string?> GetBearerTokenAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<string?>("synthetic-service-token");
    }
}
