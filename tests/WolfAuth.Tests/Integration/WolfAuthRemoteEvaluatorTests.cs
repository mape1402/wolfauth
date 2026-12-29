using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using WolfAuth.AspNetCore;

namespace WolfAuth.Tests.Integration;

/// <summary>
/// Tests the remote WolfAuth evaluator through its HTTP contract.
/// </summary>
public sealed class WolfAuthRemoteEvaluatorTests
{
    private static readonly WolfAuthRemoteScope Scope = new()
    { TenantKey = "tenant-a", EnvironmentKey = "qa" };

    private const string AllowedDecision = """
        {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"subjectId":"subject-1", "policyVersion":"policy-7", "result":{"isAllowed":true,"reason":1,"scopeKey":"global","permissionKey":"projects.edit"}}
        """;

    /// <summary>
    /// Verifies the client sends a scoped, authenticated version-one decision request.
    /// </summary>
    [Fact]
    public async Task CanAsync_SendsAuthenticatedScopedDecision()
    {
        var handler = new StubHandler(async request =>
        {
            Assert.Equal("/v1/decisions", request.RequestUri?.AbsolutePath);
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            Assert.Equal("test-service-token", request.Headers.Authorization?.Parameter);
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync());
            Assert.Equal("tenant-a", body.RootElement.GetProperty("scope").GetProperty("tenantKey").GetString());
            Assert.Equal("qa", body.RootElement.GetProperty("scope").GetProperty("environmentKey").GetString());
            Assert.Equal("projects.edit", body.RootElement.GetProperty("permissionKey").GetString());
            Assert.Equal("project:42", body.RootElement.GetProperty("resourceKey").GetString());
            Assert.Equal("policy-6", body.RootElement.GetProperty("requestedPolicyVersion").GetString());
            return JsonResponse(AllowedDecision);
        });
        var evaluator = CreateEvaluator(handler);

        var result = await evaluator.CanAsync(Context());

        Assert.True(result.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.AllowedByDirectPermission, result.Reason);
        Assert.Equal("policy-7", result.PolicyVersion);
        Assert.Equal(1, handler.CallCount);
    }

    /// <summary>
    /// Verifies an unavailable service credential denies before any HTTP request.
    /// </summary>
    [Fact]
    public async Task CanAsync_DeniesWhenServiceCredentialIsMissing()
    {
        var handler = new StubHandler(_ => throw new InvalidOperationException("No request expected."));
        var evaluator = CreateEvaluator(handler, token: null);

        var result = await evaluator.CanAsync(Context());

        Assert.False(result.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
        Assert.Equal(0, handler.CallCount);
    }

    /// <summary>
    /// Verifies a response for a different tenant cannot authorize the caller.
    /// </summary>
    [Fact]
    public async Task CanAsync_DeniesCrossTenantDecision()
    {
        var handler = new StubHandler(_ => Task.FromResult(JsonResponse(
            AllowedDecision.Replace("tenant-a", "tenant-b", StringComparison.Ordinal))));
        var evaluator = CreateEvaluator(handler);

        var result = await evaluator.CanAsync(Context());

        Assert.False(result.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteInvalidResponse, result.Reason);
    }

    /// <summary>
    /// Verifies policy denials retain the server's deterministic reason and version.
    /// </summary>
    [Fact]
    public async Task CanAsync_ReportsScopedPolicyDenial()
    {
        const string body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"subjectId":"subject-1", "policyVersion":"policy-7", "result":{"isAllowed":false,"reason":105,"scopeKey":"global","policyKey":"projects.policy"}}
            """;
        var evaluator = CreateEvaluator(new StubHandler(_ => Task.FromResult(JsonResponse(body))));

        var result = await evaluator.CanAsync(WolfAuthEvaluationContext.ForPolicy(
            Subject(), "projects.policy"));

        Assert.False(result.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedPolicyFailed, result.Reason);
        Assert.Equal("policy-7", result.PolicyVersion);
    }

    /// <summary>
    /// Verifies an inconsistent allow flag and denial reason cannot grant access.
    /// </summary>
    [Fact]
    public async Task CanAsync_DeniesInconsistentRemoteOutcome()
    {
        var body = AllowedDecision.Replace("\"reason\":1", "\"reason\":101", StringComparison.Ordinal);
        var evaluator = CreateEvaluator(new StubHandler(_ => Task.FromResult(JsonResponse(body))));

        var result = await evaluator.CanAsync(Context());

        Assert.False(result.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteInvalidResponse, result.Reason);
    }

    /// <summary>
    /// Verifies remote transport failure cannot grant access.
    /// </summary>
    [Fact]
    public async Task CanAsync_DeniesRemoteServiceFailure()
    {
        var handler = new StubHandler(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)));
        var evaluator = CreateEvaluator(handler);

        var result = await evaluator.CanAsync(Context());

        Assert.False(result.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
    }

    /// <summary>
    /// Verifies remote policy version and actor are retained in local decision audit.
    /// </summary>
    [Fact]
    public async Task CanAsync_AuditsRemoteDecisionVersion()
    {
        var handler = new StubHandler(_ => Task.FromResult(JsonResponse(AllowedDecision)));
        var audit = new WolfAuthInMemoryPersistenceStore();
        var evaluator = new WolfAuthAuditingEvaluator(CreateEvaluator(handler), audit);

        await evaluator.CanAsync(Context());

        var record = Assert.Single(await audit.GetRecentAsync());
        Assert.Equal((WolfAuthSubjectId)"subject-1", record.ActorSubjectId);
        Assert.Equal("policy-7", record.Metadata["policyVersion"]);
        Assert.Equal("AllowedByDirectPermission", record.Metadata["reason"]);
    }

    /// <summary>
    /// Verifies effective access is returned only from the matching version-one scope.
    /// </summary>
    [Fact]
    public async Task GetEffectiveAccessAsync_RequiresMatchingScopeAndSubject()
    {
        const string body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"access":{"subject":{"subjectId":"subject-1","provider":"test","externalUserId":"subject-1"},"isKnownSubject":true}}
            """;
        var handler = new StubHandler(request =>
        {
            Assert.Equal("/v1/effective-access", request.RequestUri?.AbsolutePath);
            return Task.FromResult(JsonResponse(body));
        });
        var evaluator = CreateEvaluator(handler);

        var access = await evaluator.GetEffectiveAccessAsync(Subject());

        Assert.True(access.IsKnownSubject);
        Assert.Equal((WolfAuthSubjectId)"subject-1", access.Subject.SubjectId);
    }

    /// <summary>
    /// Verifies a cross-tenant effective-access snapshot is not returned.
    /// </summary>
    [Fact]
    public async Task GetEffectiveAccessAsync_RejectsCrossTenantSnapshot()
    {
        const string body = """
            {"scope":{"tenantKey":"tenant-b","environmentKey":"qa"},"access":{"subject":{"subjectId":"subject-1","provider":"test","externalUserId":"subject-1"},"isKnownSubject":true}}
            """;
        var evaluator = CreateEvaluator(new StubHandler(_ => Task.FromResult(JsonResponse(body))));

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await evaluator.GetEffectiveAccessAsync(Subject()));
    }

    /// <summary>
    /// Verifies remote assignment changes carry actor and scope through the versioned admin API.
    /// </summary>
    [Fact]
    public async Task UpsertAssignmentAsync_SendsAuthenticatedScopedChange()
    {
        const string body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"actorSubjectId":"admin", "result":{"assignment":{"assignmentId":"grant-1","targetKind":0,"subjectId":"subject-1","grantKind":1,"permissionKey":"projects.edit","scopeKey":"global"}}}
            """;
        var handler = new StubHandler(async request =>
        {
            Assert.Equal("/v1/admin/assignments", request.RequestUri?.AbsolutePath);
            Assert.Equal("test-service-token", request.Headers.Authorization?.Parameter);
            using var sent = JsonDocument.Parse(await request.Content!.ReadAsStringAsync());
            Assert.Equal("admin", sent.RootElement.GetProperty("actorSubjectId").GetString());
            Assert.Equal("qa", sent.RootElement.GetProperty("scope").GetProperty("environmentKey").GetString());
            return JsonResponse(body);
        });
        var evaluator = CreateEvaluator(handler);
        var request = new WolfAuthAssignmentRequest
        {
            ActorSubjectId = "admin",
            Assignment = new WolfAuthAssignment
            {
                AssignmentId = "grant-1",
                TargetKind = WolfAuthAssignmentTargetKind.Subject,
                SubjectId = "subject-1",
                GrantKind = WolfAuthAssignmentGrantKind.Permission,
                PermissionKey = "projects.edit"
            }
        };

        var result = await evaluator.UpsertAssignmentAsync(request);

        Assert.True(result.Succeeded);
        Assert.Equal("grant-1", result.Assignment?.AssignmentId);
    }

    /// <summary>
    /// Verifies a remote assignment response from another tenant is rejected.
    /// </summary>
    [Fact]
    public async Task UpsertAssignmentAsync_RejectsCrossTenantResponse()
    {
        const string body = """
            {"scope":{"tenantKey":"tenant-b","environmentKey":"qa"},"actorSubjectId":"admin", "result":{"assignment":{"assignmentId":"grant-1","targetKind":0,"subjectId":"subject-1","grantKind":1,"permissionKey":"projects.edit","scopeKey":"global"}}}
            """;
        var evaluator = CreateEvaluator(new StubHandler(_ => Task.FromResult(JsonResponse(body))));

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await evaluator.UpsertAssignmentAsync(new WolfAuthAssignmentRequest
            {
                ActorSubjectId = "admin",
                Assignment = new WolfAuthAssignment
                {
                    AssignmentId = "grant-1",
                    TargetKind = WolfAuthAssignmentTargetKind.Subject,
                    SubjectId = "subject-1",
                    GrantKind = WolfAuthAssignmentGrantKind.Permission,
                    PermissionKey = "projects.edit"
                }
            }));
    }

    /// <summary>
    /// Verifies remote removal rejects an absent actor before sending a request.
    /// </summary>
    [Fact]
    public async Task RemoveAssignmentAsync_RequiresActor()
    {
        var handler = new StubHandler(_ => throw new InvalidOperationException("No request expected."));
        var evaluator = CreateEvaluator(handler);

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await evaluator.RemoveAssignmentAsync("grant-1"));

        Assert.Equal(0, handler.CallCount);
    }

    /// <summary>
    /// Verifies remote assignment removal returns only a matching scoped receipt.
    /// </summary>
    [Fact]
    public async Task RemoveAssignmentAsync_RequiresMatchingScopedReceipt()
    {
        const string body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"actorSubjectId":"admin","assignmentId":"grant-1","removed":true}
            """;
        var handler = new StubHandler(request =>
        {
            Assert.Equal("/v1/admin/assignments/remove", request.RequestUri?.AbsolutePath);
            return Task.FromResult(JsonResponse(body));
        });
        var evaluator = CreateEvaluator(handler);

        var removed = await evaluator.RemoveAssignmentAsync("grant-1", "admin");

        Assert.True(removed);
        Assert.Equal(1, handler.CallCount);
    }

    /// <summary>
    /// Verifies remote mode replaces the shared evaluator and administration abstractions.
    /// </summary>
    [Fact]
    public async Task AddWolfAuthRemote_SelectsRemoteAbstractions()
    {
        var services = new ServiceCollection();
        services.AddWolfAuth(wolf => wolf.Registry.AddPermission("projects.edit"));
        services.AddSingleton<IWolfAuthRemoteServiceTokenProvider>(new StubTokenProvider(null));
        services.AddWolfAuthRemote(new WolfAuthRemoteClientOptions { Scope = Scope });
        await using var provider = services.BuildServiceProvider();
        await using var scope = provider.CreateAsyncScope();

        var evaluator = scope.ServiceProvider.GetRequiredService<IWolfAuthEvaluator>();
        var administration = scope.ServiceProvider.GetRequiredService<IWolfAuthAdministrationService>();
        var result = await evaluator.CanAsync(Context());

        Assert.IsType<WolfAuthAuditingEvaluator>(evaluator);
        Assert.IsType<WolfAuthRemoteEvaluator>(administration);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
    }

    private static WolfAuthRemoteEvaluator CreateEvaluator(StubHandler handler, string? token = "test-service-token") =>
        new(new HttpClient(handler) { BaseAddress = new Uri("https://policy.example.test/") },
            new WolfAuthRemoteClientOptions { Scope = Scope }, new StubTokenProvider(token));

    private static WolfAuthSubject Subject() => new()
    { SubjectId = "subject-1", Provider = "test", ExternalUserId = "subject-1" };

    private static WolfAuthEvaluationContext Context() =>
        WolfAuthEvaluationContext.ForPermission(Subject(), "projects.edit",
            resource: new WolfAuthResourceReference { ResourceKey = "project:42" })
            with { PolicyVersion = "policy-6" };

    private static HttpResponseMessage JsonResponse(string body) => new(HttpStatusCode.OK)
    { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    /// <summary>
    /// Supplies a fixed service token without reading process credentials.
    /// </summary>
    private sealed class StubTokenProvider(string? token) : IWolfAuthRemoteServiceTokenProvider
    {
        /// <inheritdoc />
        public ValueTask<string?> GetBearerTokenAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(token);
    }

    /// <summary>
    /// Handles one in-process HTTP request for contract tests.
    /// </summary>
    private sealed class StubHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> reply)
        : HttpMessageHandler
    {
        /// <summary>
        /// Gets the number of requests received.
        /// </summary>
        public int CallCount { get; private set; }

        /// <inheritdoc />
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            return reply(request);
        }
    }
}
