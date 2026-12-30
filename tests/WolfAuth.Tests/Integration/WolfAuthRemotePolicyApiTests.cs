using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using WolfAuth.AspNetCore;

namespace WolfAuth.Tests.Integration;

/// <summary>
/// Verifies the version-one remote policy service API at its HTTP boundary.
/// </summary>
public sealed class WolfAuthRemotePolicyApiTests
{
    private static readonly WolfAuthRemoteScope Scope = new()
    { TenantKey = "tenant-a", EnvironmentKey = "qa" };

    private const string DecisionRequest = """
        {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"subject":{"subjectId":"subject-1","provider":"test","externalUserId":"subject-1"},"kind":0,"permissionKey":"projects.edit","scopeKey":"global"}
        """;

    /// <summary>
    /// An unauthenticated caller cannot reach the policy store.
    /// </summary>
    [Fact]
    public async Task Decision_RequiresAuthenticatedService()
    {
        var store = new StubStore();
        using var server = CreateServer(store);

        var response = await server.CreateClient().PostAsync("/wolfauth/v1/decisions", Json(DecisionRequest));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(0, store.DecisionCalls);
    }

    /// <summary>
    /// A service request for another tenant is rejected before store evaluation.
    /// </summary>
    [Fact]
    public async Task Decision_RejectsCrossTenantRequest()
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server);
        var body = DecisionRequest.Replace("tenant-a", "tenant-b", StringComparison.Ordinal);

        var response = await client.PostAsync("/wolfauth/v1/decisions", Json(body));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(0, store.DecisionCalls);
    }

    /// <summary>
    /// A scoped decision exposes the store's actor, reason and policy version to the caller.
    /// </summary>
    [Fact]
    public async Task Decision_ReturnsVersionedScopedResult()
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server);

        var response = await client.PostAsync("/wolfauth/v1/decisions", Json(DecisionRequest));
        using var decision = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("subject-1", decision.RootElement.GetProperty("subjectId").GetString());
        Assert.Equal("policy-7", decision.RootElement.GetProperty("policyVersion").GetString());
        Assert.Equal((int)WolfAuthEvaluationReason.DeniedMissingPermission,
            decision.RootElement.GetProperty("result").GetProperty("reason").GetInt32());
        Assert.Equal((WolfAuthSubjectId)"subject-1", store.LastDecision?.Subject.SubjectId);
    }

    /// <summary>
    /// The remote client consumes a real server response through the shared evaluator contract.
    /// </summary>
    [Fact]
    public async Task RemoteEvaluator_ConsumesVersionedServerDecision()
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = server.CreateClient();
        client.BaseAddress = new Uri("http://localhost/wolfauth/");
        var evaluator = new WolfAuthRemoteEvaluator(client,
            new WolfAuthRemoteClientOptions { Scope = Scope },
            new StubTokenProvider("test-service-token"));

        var result = await evaluator.CanAsync(WolfAuthEvaluationContext.ForPermission(
            new WolfAuthSubject { SubjectId = "subject-1", Provider = "test",
                ExternalUserId = "subject-1" }, "projects.edit"));

        Assert.False(result.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedMissingPermission, result.Reason);
        Assert.Equal("policy-7", result.PolicyVersion);
        Assert.Equal(1, store.DecisionCalls);
    }

    /// <summary>
    /// A malformed store response cannot become an authorization grant.
    /// </summary>
    [Fact]
    public async Task Decision_RejectsInvalidStoreResult()
    {
        var store = new StubStore { ReturnCrossTenantDecision = true };
        using var server = CreateServer(store);
        using var client = ServiceClient(server);

        var response = await client.PostAsync("/wolfauth/v1/decisions", Json(DecisionRequest));

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
    }

    /// <summary>
    /// Invalid decision requests never reach the policy store.
    /// </summary>
    [Theory]
    [InlineData("null-subject")]
    [InlineData("invalid-kind")]
    [InlineData("missing-permission")]
    [InlineData("missing-policy")]
    public async Task Decision_RejectsInvalidRequest(string variant)
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server);
        var body = variant switch
        {
            "null-subject" => DecisionRequest.Replace(
                "\"subject\":{\"subjectId\":\"subject-1\",\"provider\":\"test\",\"externalUserId\":\"subject-1\"}",
                "\"subject\":null", StringComparison.Ordinal),
            "invalid-kind" => DecisionRequest.Replace("\"kind\":0", "\"kind\":99", StringComparison.Ordinal),
            "missing-permission" => DecisionRequest.Replace(
                ",\"permissionKey\":\"projects.edit\"", "", StringComparison.Ordinal),
            _ => DecisionRequest.Replace("\"kind\":0", "\"kind\":1", StringComparison.Ordinal)
                .Replace(",\"permissionKey\":\"projects.edit\"", "", StringComparison.Ordinal)
        };

        var response = await client.PostAsync("/wolfauth/v1/decisions", Json(body));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(0, store.DecisionCalls);
    }

    /// <summary>
    /// A corrupt policy-store receipt cannot be returned to a remote evaluator.
    /// </summary>
    [Theory]
    [InlineData("null")]
    [InlineData("subject")]
    [InlineData("version")]
    [InlineData("result")]
    [InlineData("reason")]
    [InlineData("outcome")]
    [InlineData("scope-key")]
    [InlineData("permission-key")]
    [InlineData("policy-key")]
    [InlineData("result-version")]
    public async Task Decision_RejectsCorruptStoreReceipt(string variant)
    {
        var store = new StubStore { DecisionMutation = (request, response) => variant switch
        {
            "null" => null!,
            "subject" => response with { SubjectId = "other-subject" },
            "version" => response with { PolicyVersion = "" },
            "result" => response with { Result = null! },
            "reason" => response with { Result = response.Result with
                { Reason = (WolfAuthEvaluationReason)999 } },
            "outcome" => response with { Result = response.Result with { IsAllowed = true } },
            "scope-key" => response with { Result = response.Result with
                { ScopeKey = "project:other" } },
            "permission-key" => response with { Result = response.Result with
                { PermissionKey = "other.permission" } },
            "policy-key" => response with { Result = response.Result with
                { PolicyKey = "other.policy" } },
            _ => response with { Result = response.Result with { PolicyVersion = "policy-other" } }
        } };
        using var server = CreateServer(store);
        using var client = ServiceClient(server);

        var response = await client.PostAsync("/wolfauth/v1/decisions", Json(DecisionRequest));

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
    }

    /// <summary>
    /// A valid policy-kind request reaches the store and carries its policy key.
    /// </summary>
    [Fact]
    public async Task Decision_AcceptsPolicyKind()
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server);
        var body = DecisionRequest.Replace("\"kind\":0", "\"kind\":1", StringComparison.Ordinal)
            .Replace("\"permissionKey\":\"projects.edit\"", "\"policyKey\":\"projects.policy\"",
                StringComparison.Ordinal);

        var response = await client.PostAsync("/wolfauth/v1/decisions", Json(body));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal((WolfAuthPolicyKey)"projects.policy", store.LastDecision?.PolicyKey);
    }

    /// <summary>
    /// A matching policy version inside the result is accepted by the service contract.
    /// </summary>
    [Fact]
    public async Task Decision_AcceptsMatchingResultVersion()
    {
        var store = new StubStore { DecisionMutation = (_, response) => response with
        { Result = response.Result with { PolicyVersion = response.PolicyVersion } } };
        using var server = CreateServer(store);
        using var client = ServiceClient(server);

        var result = await client.PostAsync("/wolfauth/v1/decisions", Json(DecisionRequest));

        Assert.Equal(HttpStatusCode.OK, result.StatusCode);
    }

    /// <summary>
    /// Effective access cannot be read for another environment.
    /// </summary>
    [Fact]
    public async Task EffectiveAccess_RejectsCrossEnvironmentRequest()
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server);
        const string body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"uat"},"subject":{"subjectId":"subject-1","provider":"test","externalUserId":"subject-1"}}
            """;

        var response = await client.PostAsync("/wolfauth/v1/effective-access", Json(body));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(0, store.AccessCalls);
    }

    /// <summary>
    /// The server exposes a scoped effective-access snapshot to an authenticated service.
    /// </summary>
    [Fact]
    public async Task EffectiveAccess_ReturnsMatchingSnapshot()
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server);
        const string body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"subject":{"subjectId":"subject-1","provider":"test","externalUserId":"subject-1"}}
            """;

        var response = await client.PostAsync("/wolfauth/v1/effective-access", Json(body));
        using var access = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("subject-1", access.RootElement.GetProperty("access")
            .GetProperty("subject").GetProperty("subjectId").GetString());
        Assert.Equal(1, store.AccessCalls);
    }

    /// <summary>
    /// Invalid access input and mismatched store output cannot reveal access.
    /// </summary>
    [Theory]
    [InlineData("null-subject", HttpStatusCode.BadRequest, 0)]
    [InlineData("null-result", HttpStatusCode.BadGateway, 1)]
    [InlineData("scope", HttpStatusCode.BadGateway, 1)]
    [InlineData("subject", HttpStatusCode.BadGateway, 1)]
    [InlineData("access", HttpStatusCode.BadGateway, 1)]
    public async Task EffectiveAccess_RejectsInvalidBoundary(string variant,
        HttpStatusCode expected, int calls)
    {
        var store = new StubStore { AccessMutation = (request, response) => variant switch
        {
            "null-result" => null!,
            "scope" => response with { Scope = Scope with { EnvironmentKey = "uat" } },
            "subject" => response with { Access = response.Access with
                { Subject = request.Subject with { SubjectId = "other-subject" } } },
            "access" => response with { Access = null! },
            _ => response
        } };
        using var server = CreateServer(store);
        using var client = ServiceClient(server);
        var body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"subject":{"subjectId":"subject-1","provider":"test","externalUserId":"subject-1"}}
            """;
        if (variant == "null-subject")
            body = body.Replace("\"subject\":{\"subjectId\":\"subject-1\",\"provider\":\"test\",\"externalUserId\":\"subject-1\"}",
                "\"subject\":null", StringComparison.Ordinal);

        var result = await client.PostAsync("/wolfauth/v1/effective-access", Json(body));

        Assert.Equal(expected, result.StatusCode);
        Assert.Equal(calls, store.AccessCalls);
    }

    /// <summary>
    /// A service without the host administration policy cannot change assignments.
    /// </summary>
    [Fact]
    public async Task Assignment_RequiresAdministrationPolicy()
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server);

        var response = await client.PostAsync("/wolfauth/v1/admin/assignments", Json(AssignmentRequest()));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(0, store.AssignmentCalls);
    }

    /// <summary>
    /// An administrator's assignment change carries the actor and scope to the store.
    /// </summary>
    [Fact]
    public async Task Assignment_ForwardsScopedActor()
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server, admin: true);

        var response = await client.PostAsync("/wolfauth/v1/admin/assignments", Json(AssignmentRequest()));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal((WolfAuthSubjectId)"admin-1", store.LastAssignment?.ActorSubjectId);
        Assert.Equal(Scope, store.LastAssignment?.Scope);
    }

    /// <summary>
    /// The administration endpoint rejects a missing assignment and foreign scope.
    /// </summary>
    [Theory]
    [InlineData("null-assignment", HttpStatusCode.BadRequest)]
    [InlineData("cross-tenant", HttpStatusCode.Forbidden)]
    public async Task Assignment_RejectsInvalidRequest(string variant, HttpStatusCode expected)
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server, admin: true);
        var body = variant == "cross-tenant"
            ? AssignmentRequest().Replace("tenant-a", "tenant-b", StringComparison.Ordinal)
            : AssignmentRequest().Replace(
                "\"assignment\":{\"assignmentId\":\"grant-1\",\"targetKind\":0,\"subjectId\":\"subject-1\",\"grantKind\":1,\"permissionKey\":\"projects.edit\",\"scopeKey\":\"global\"}",
                "\"assignment\":null", StringComparison.Ordinal);

        var response = await client.PostAsync("/wolfauth/v1/admin/assignments", Json(body));

        Assert.Equal(expected, response.StatusCode);
        Assert.Equal(0, store.AssignmentCalls);
    }

    /// <summary>
    /// Corrupt administration receipts cannot be presented as successful writes.
    /// </summary>
    [Theory]
    [InlineData("null")]
    [InlineData("scope")]
    [InlineData("actor")]
    [InlineData("result")]
    [InlineData("assignment")]
    [InlineData("missing-assignment")]
    public async Task Assignment_RejectsCorruptStoreReceipt(string variant)
    {
        var store = new StubStore { AssignmentMutation = (request, response) => variant switch
        {
            "null" => null!,
            "scope" => response with { Scope = Scope with { TenantKey = "tenant-b" } },
            "actor" => response with { ActorSubjectId = "other-admin" },
            "result" => response with { Result = null! },
            "missing-assignment" => response with
            { Result = new WolfAuthAssignmentOperationResult() },
            _ => response with { Result = new WolfAuthAssignmentOperationResult
                { Assignment = request.Assignment with { AssignmentId = "other-grant" } } }
        } };
        using var server = CreateServer(store);
        using var client = ServiceClient(server, admin: true);

        var result = await client.PostAsync("/wolfauth/v1/admin/assignments",
            Json(AssignmentRequest()));

        Assert.Equal(HttpStatusCode.BadGateway, result.StatusCode);
    }

    /// <summary>
    /// A host validation failure is returned without pretending the assignment succeeded.
    /// </summary>
    [Fact]
    public async Task Assignment_ReturnsValidationFailure()
    {
        var store = new StubStore { AssignmentMutation = (_, response) => response with
        { Result = new WolfAuthAssignmentOperationResult
            { Validation = WolfAuthAssignmentValidationResult.Failure(["Invalid grant."]) } } };
        using var server = CreateServer(store);
        using var client = ServiceClient(server, admin: true);

        var result = await client.PostAsync("/wolfauth/v1/admin/assignments",
            Json(AssignmentRequest()));

        Assert.Equal(HttpStatusCode.OK, result.StatusCode);
        Assert.Contains("Invalid grant.", await result.Content.ReadAsStringAsync(),
            StringComparison.Ordinal);
    }

    /// <summary>
    /// Assignment removal requires an authenticated administrator and carries the actor.
    /// </summary>
    [Fact]
    public async Task Removal_ForwardsScopedActor()
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server, admin: true);
        const string body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"actorSubjectId":"admin-1","assignmentId":"grant-1"}
            """;

        var response = await client.PostAsync("/wolfauth/v1/admin/assignments/remove", Json(body));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal((WolfAuthSubjectId)"admin-1", store.LastRemoval?.ActorSubjectId);
        Assert.Equal("grant-1", store.LastRemoval?.AssignmentId);
    }

    /// <summary>
    /// Removal rejects a foreign scope or absent assignment identifier before writing.
    /// </summary>
    [Theory]
    [InlineData("scope", HttpStatusCode.Forbidden)]
    [InlineData("assignment-id", HttpStatusCode.BadRequest)]
    public async Task Removal_RejectsInvalidRequest(string variant, HttpStatusCode expected)
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server, admin: true);
        var body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"actorSubjectId":"admin-1","assignmentId":"grant-1"}
            """;
        body = variant == "scope"
            ? body.Replace("tenant-a", "tenant-b", StringComparison.Ordinal)
            : body.Replace("\"assignmentId\":\"grant-1\"", "\"assignmentId\":\"\"",
                StringComparison.Ordinal);

        var response = await client.PostAsync("/wolfauth/v1/admin/assignments/remove", Json(body));

        Assert.Equal(expected, response.StatusCode);
        Assert.Null(store.LastRemoval);
    }

    /// <summary>
    /// Removal rejects a store receipt for another scope, actor or assignment.
    /// </summary>
    [Theory]
    [InlineData("null")]
    [InlineData("scope")]
    [InlineData("actor")]
    [InlineData("assignment-id")]
    public async Task Removal_RejectsCorruptStoreReceipt(string variant)
    {
        var store = new StubStore { RemovalMutation = (_, response) => variant switch
        {
            "null" => null!,
            "scope" => response with { Scope = Scope with { EnvironmentKey = "uat" } },
            "actor" => response with { ActorSubjectId = "other-admin" },
            _ => response with { AssignmentId = "other-grant" }
        } };
        using var server = CreateServer(store);
        using var client = ServiceClient(server, admin: true);
        const string body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"actorSubjectId":"admin-1","assignmentId":"grant-1"}
            """;

        var result = await client.PostAsync("/wolfauth/v1/admin/assignments/remove", Json(body));

        Assert.Equal(HttpStatusCode.BadGateway, result.StatusCode);
    }

    /// <summary>
    /// The protected version page identifies the served scope without changing policy state.
    /// </summary>
    [Fact]
    public async Task InfoPage_RequiresServiceAndShowsScope()
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server);
        client.DefaultRequestHeaders.Accept.ParseAdd("text/html");

        var response = await client.GetAsync("/wolfauth/v1");
        var html = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("tenant-a", html, StringComparison.Ordinal);
        Assert.Contains("qa", html, StringComparison.Ordinal);
        Assert.Equal(0, store.DecisionCalls);
    }

    /// <summary>
    /// The version endpoint also presents the scope as JSON to service callers.
    /// </summary>
    [Fact]
    public async Task InfoPage_ReturnsJsonScope()
    {
        using var server = CreateServer(new StubStore());
        using var client = ServiceClient(server);

        var response = await client.GetAsync("/wolfauth/v1");
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("v1", body.RootElement.GetProperty("version").GetString());
        Assert.Equal("tenant-a", body.RootElement.GetProperty("scope")
            .GetProperty("tenantKey").GetString());
    }

    /// <summary>
    /// A non-HTML Accept header still returns JSON from the protected version route.
    /// </summary>
    [Fact]
    public async Task InfoPage_RespectsJsonAcceptHeader()
    {
        using var server = CreateServer(new StubStore());
        using var client = ServiceClient(server);
        client.DefaultRequestHeaders.Accept.ParseAdd("application/json");

        var response = await client.GetAsync("/wolfauth/v1");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
    }

    /// <summary>The shared administration abstraction reads direct grants through the protected HTTP contract.</summary>
    [Fact]
    public async Task AssignmentQuery_ClientReadsDirectSubjectGrants()
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = server.CreateClient();
        client.BaseAddress = new Uri("http://localhost/wolfauth/");
        IWolfAuthAdministrationService evaluator = new WolfAuthRemoteEvaluator(client,
            new WolfAuthRemoteClientOptions { Scope = Scope }, new StubTokenProvider("test-admin-token"));

        var assignments = await evaluator.GetSubjectAssignmentsAsync("subject-1");

        Assert.Equal("direct", Assert.Single(assignments).AssignmentId);
        Assert.Equal((WolfAuthSubjectId)"subject-1", assignments[0].SubjectId);
        Assert.Equal(1, store.AssignmentQueryCalls);
    }

    /// <summary>Only an authorized administrator can inspect direct subject assignments.</summary>
    [Theory]
    [InlineData(false, HttpStatusCode.Unauthorized)]
    [InlineData(true, HttpStatusCode.Forbidden)]
    public async Task AssignmentQuery_DeniesUnauthenticatedAndNonAdminCallers(bool authenticated, HttpStatusCode expected)
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = authenticated ? ServiceClient(server) : server.CreateClient();
        var response = await client.PostAsync("/wolfauth/v1/admin/assignments/query", Json(AssignmentQuery()));
        Assert.Equal(expected, response.StatusCode);
        Assert.Equal(0, store.AssignmentQueryCalls);
    }

    /// <summary>Scope and subject errors stop before host persistence is queried.</summary>
    [Theory]
    [InlineData("scope", HttpStatusCode.Forbidden)]
    [InlineData("subject", HttpStatusCode.BadRequest)]
    public async Task AssignmentQuery_RejectsInvalidRequest(string invalid, HttpStatusCode expected)
    {
        var store = new StubStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server, admin: true);
        var body = invalid == "scope" ? AssignmentQuery().Replace("tenant-a", "tenant-b", StringComparison.Ordinal)
            : AssignmentQuery().Replace("subject-1", "", StringComparison.Ordinal);
        var response = await client.PostAsync("/wolfauth/v1/admin/assignments/query", Json(body));
        Assert.Equal(expected, response.StatusCode);
        Assert.Equal(0, store.AssignmentQueryCalls);
    }

    /// <summary>A host cannot return another scope, subject or non-direct grant through this API.</summary>
    [Theory]
    [InlineData("scope")]
    [InlineData("subject")]
    [InlineData("assignments")]
    [InlineData("entry")]
    [InlineData("target")]
    [InlineData("grant-subject")]
    [InlineData("null")]
    public async Task AssignmentQuery_RejectsInvalidStoreResponse(string invalid)
    {
        var store = new StubStore { AssignmentQueryMutation = (_, response) => invalid switch
        {
            "scope" => response with { Scope = Scope with { TenantKey = "other" } },
            "subject" => response with { SubjectId = "other" },
            "assignments" => response with { Assignments = null! },
            "entry" => response with { Assignments = [null!] },
            "target" => response with { Assignments = [response.Assignments[0] with
                { TargetKind = WolfAuthAssignmentTargetKind.ExternalGroup }] },
            "grant-subject" => response with { Assignments = [response.Assignments[0] with { SubjectId = "other" }] },
            _ => null!
        } };
        using var server = CreateServer(store);
        using var client = ServiceClient(server, admin: true);
        var response = await client.PostAsync("/wolfauth/v1/admin/assignments/query", Json(AssignmentQuery()));
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Equal(1, store.AssignmentQueryCalls);
    }

    private static string AssignmentQuery() => """
        {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"subjectId":"subject-1"}
        """;

    private static string AssignmentRequest() => """
        {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"actorSubjectId":"admin-1","assignment":{"assignmentId":"grant-1","targetKind":0,"subjectId":"subject-1","grantKind":1,"permissionKey":"projects.edit","scopeKey":"global"}}
        """;

    private static StringContent Json(string body) => new(body, Encoding.UTF8, "application/json");

    private static HttpClient ServiceClient(TestServer server, bool admin = false)
    {
        var client = server.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
            "Bearer", admin ? "test-admin-token" : "test-service-token");
        return client;
    }

    private static TestServer CreateServer(StubStore store)
    {
        var builder = new WebHostBuilder()
            .ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddAuthentication("Service")
                    .AddScheme<AuthenticationSchemeOptions, ServiceAuthenticationHandler>("Service", _ => { });
                services.AddAuthorization(options =>
                {
                    options.AddPolicy("policy-service", policy => policy.RequireAuthenticatedUser());
                    options.AddPolicy("policy-admin", policy => policy.RequireClaim("admin", "true"));
                });
                services.AddWolfAuth();
                services.AddSingleton<IWolfAuthRemotePolicyStore>(store);
            })
            .Configure(application =>
            {
                application.UseRouting();
                application.UseAuthentication();
                application.UseAuthorization();
                application.UseEndpoints(endpoints => endpoints.MapWolfAuthRemotePolicyApi(
                    Scope, "policy-service", "policy-admin"));
            });
        return new TestServer(builder);
    }

    private sealed class ServiceAuthenticationHandler : AuthenticationHandler<AuthenticationSchemeOptions>
    {
        public ServiceAuthenticationHandler(IOptionsMonitor<AuthenticationSchemeOptions> options,
            ILoggerFactory logger, System.Text.Encodings.Web.UrlEncoder encoder)
            : base(options, logger, encoder) { }

        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var token = Request.Headers.Authorization.ToString();
            if (token is not "Bearer test-service-token" and not "Bearer test-admin-token")
                return Task.FromResult(AuthenticateResult.NoResult());

            var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, "test-service") };
            if (token == "Bearer test-admin-token") claims.Add(new Claim("admin", "true"));
            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme.Name));
            return Task.FromResult(AuthenticateResult.Success(
                new AuthenticationTicket(principal, Scheme.Name)));
        }
    }

    private sealed class StubTokenProvider(string token) : IWolfAuthRemoteServiceTokenProvider
    {
        public ValueTask<string?> GetBearerTokenAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<string?>(token);
    }

    private sealed class StubStore : IWolfAuthRemotePolicyStore
    {
        public int DecisionCalls { get; private set; }
        public int AccessCalls { get; private set; }
        public int AssignmentQueryCalls { get; private set; }
        public Func<WolfAuthRemoteAssignmentsRequest, WolfAuthRemoteAssignmentsResponse,
            WolfAuthRemoteAssignmentsResponse>? AssignmentQueryMutation { get; init; }
        public int AssignmentCalls { get; private set; }
        public bool ReturnCrossTenantDecision { get; init; }
        public Func<WolfAuthRemoteDecisionRequest, WolfAuthRemoteDecisionResponse,
            WolfAuthRemoteDecisionResponse>? DecisionMutation { get; init; }
        public Func<WolfAuthRemoteAccessRequest, WolfAuthRemoteAccessResponse,
            WolfAuthRemoteAccessResponse>? AccessMutation { get; init; }
        public Func<WolfAuthRemoteAssignmentRequest, WolfAuthRemoteAssignmentResponse,
            WolfAuthRemoteAssignmentResponse>? AssignmentMutation { get; init; }
        public Func<WolfAuthRemoteRemovalRequest, WolfAuthRemoteRemovalResponse,
            WolfAuthRemoteRemovalResponse>? RemovalMutation { get; init; }
        public WolfAuthRemoteDecisionRequest? LastDecision { get; private set; }
        public WolfAuthRemoteAssignmentRequest? LastAssignment { get; private set; }
        public WolfAuthRemoteRemovalRequest? LastRemoval { get; private set; }

        public ValueTask<WolfAuthRemoteDecisionResponse> EvaluateAsync(
            WolfAuthRemoteDecisionRequest request, CancellationToken cancellationToken = default)
        {
            DecisionCalls++;
            LastDecision = request;
            var response = new WolfAuthRemoteDecisionResponse
            {
                Scope = ReturnCrossTenantDecision ? Scope with { TenantKey = "tenant-b" } : Scope,
                SubjectId = request.Subject.SubjectId,
                PolicyVersion = "policy-7",
                Result = WolfAuthEvaluationResult.Deny(WolfAuthEvaluationReason.DeniedMissingPermission,
                    scopeKey: request.ScopeKey, permissionKey: request.PermissionKey,
                    policyKey: request.PolicyKey)
            };
            return ValueTask.FromResult(DecisionMutation?.Invoke(request, response) ??
                (DecisionMutation is null ? response : null!));
        }

        public ValueTask<WolfAuthRemoteAccessResponse> GetEffectiveAccessAsync(
            WolfAuthRemoteAccessRequest request, CancellationToken cancellationToken = default)
        {
            AccessCalls++;
            var response = new WolfAuthRemoteAccessResponse
            { Scope = Scope, Access = new WolfAuthEffectiveAccess { Subject = request.Subject } };
            return ValueTask.FromResult(AccessMutation?.Invoke(request, response) ??
                (AccessMutation is null ? response : null!));
        }

        public ValueTask<WolfAuthRemoteAssignmentsResponse> GetSubjectAssignmentsAsync(
            WolfAuthRemoteAssignmentsRequest request, CancellationToken cancellationToken = default)
        {
            AssignmentQueryCalls++;
            var response = new WolfAuthRemoteAssignmentsResponse
            {
                Scope = Scope, SubjectId = request.SubjectId,
                Assignments = [new WolfAuthAssignment { AssignmentId = "direct", SubjectId = request.SubjectId,
                    TargetKind = WolfAuthAssignmentTargetKind.Subject, GrantKind = WolfAuthAssignmentGrantKind.Permission,
                    PermissionKey = "projects.edit" }]
            };
            return ValueTask.FromResult(AssignmentQueryMutation?.Invoke(request, response) ??
                (AssignmentQueryMutation is null ? response : null!));
        }

        public ValueTask<WolfAuthRemoteAssignmentResponse> UpsertAssignmentAsync(
            WolfAuthRemoteAssignmentRequest request, CancellationToken cancellationToken = default)
        {
            AssignmentCalls++;
            LastAssignment = request;
            var response = new WolfAuthRemoteAssignmentResponse
            {
                Scope = Scope, ActorSubjectId = request.ActorSubjectId,
                Result = new WolfAuthAssignmentOperationResult { Assignment = request.Assignment }
            };
            return ValueTask.FromResult(AssignmentMutation?.Invoke(request, response) ??
                (AssignmentMutation is null ? response : null!));
        }

        public ValueTask<WolfAuthRemoteRemovalResponse> RemoveAssignmentAsync(
            WolfAuthRemoteRemovalRequest request, CancellationToken cancellationToken = default)
        {
            LastRemoval = request;
            var response = new WolfAuthRemoteRemovalResponse
            { Scope = Scope, ActorSubjectId = request.ActorSubjectId,
                AssignmentId = request.AssignmentId, Removed = true };
            return ValueTask.FromResult(RemovalMutation?.Invoke(request, response) ??
                (RemovalMutation is null ? response : null!));
        }
    }
}
