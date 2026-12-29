using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using WolfAuth.AspNetCore;
using WolfAuth.EntityFrameworkCore;
using WolfAuth.EntraIdWebSite;
using HttpJsonOptions = Microsoft.AspNetCore.Http.Json.JsonOptions;

namespace WolfAuth.Tests.Integration;

/// <summary>
/// Tests WolfAuth behavior through an ASP.NET Core host.
/// </summary>
public sealed class WolfAuthAspNetCoreIntegrationTests
{
    /// <summary>
    /// Verifies the local-state API denies non-admins and exposes committed data to admins.
    /// </summary>
    [Fact]
    public async Task LocalStateApi_RequiresAdminPolicyAndDisplaysPersistedData()
    {
        using var server = await CreateServerAsync(grantProtectedPermission: true, StorageBackend.EntityFramework);
        await using (var scope = server.Services.CreateAsyncScope())
        {
            var store = scope.ServiceProvider.GetRequiredService<IWolfAuthTeamStore>();
            await store.UpsertTeamAsync(new WolfAuthTeam { TeamKey = "ops", DisplayName = "<Operations>" });
            await scope.ServiceProvider.GetRequiredService<IWolfAuthUnitOfWork>().CommitAsync();
            await scope.ServiceProvider.GetRequiredService<IWolfAuthResourceOwnershipStore>()
                .CreateOwnershipAsync(new WolfAuthResourceOwnership
                { ResourceKey = "project:42", TeamKey = "ops" }, "subject-1", "Initial assignment", "policy-1");
            await scope.ServiceProvider.GetRequiredService<IWolfAuthUnitOfWork>().CommitAsync();
        }

        using var client = server.CreateClient();
        Assert.Equal(HttpStatusCode.Forbidden,
            (await client.GetAsync("/security/local-state/")).StatusCode);

        client.DefaultRequestHeaders.Add("X-Test-Admin", "true");
        using var apiResponse = await client.GetAsync("/security/local-state/");
        Assert.Equal(HttpStatusCode.OK, apiResponse.StatusCode);
        using var json = await apiResponse.Content.ReadFromJsonAsync<JsonDocument>();
        Assert.Equal("ops", json!.RootElement.GetProperty("teams")[0].GetProperty("teamKey").GetString());
        Assert.Single(json.RootElement.GetProperty("subjects").EnumerateArray());
        Assert.Equal("project:42", json.RootElement.GetProperty("resourceOwnerships")[0].GetProperty("resourceKey").GetString());

        using var pageRequest = new HttpRequestMessage(HttpMethod.Get, "/security/local-state/");
        pageRequest.Headers.Accept.ParseAdd("application/json");
        pageRequest.Headers.Accept.ParseAdd("text/html");
        using var pageResponse = await client.SendAsync(pageRequest);
        var html = await pageResponse.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, pageResponse.StatusCode);
        Assert.Contains("&lt;Operations&gt;", html, StringComparison.Ordinal);
        Assert.Contains("Initial assignment", html, StringComparison.Ordinal);
        Assert.Contains("policy-1", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<Operations>", html, StringComparison.Ordinal);
    }

    /// <summary>
    /// Verifies local state cannot be served without a configured local reader.
    /// </summary>
    [Fact]
    public async Task LocalStateApi_FailsClosedWithoutLocalStore()
    {
        using var server = await CreateServerAsync(grantProtectedPermission: false, StorageBackend.Default);
        using var client = server.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-Admin", "true");

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            client.GetAsync("/security/local-state/"));
    }

    /// <summary>
    /// Verifies authenticated resource decisions return Forbidden for non-owners and expose audited overrides.
    /// </summary>
    [Fact]
    public async Task ResourceDecisionApi_EnforcesOwnershipAndShowsAudit()
    {
        using var server = await CreateServerAsync(grantProtectedPermission: true, StorageBackend.EntityFramework);
        await using (var scope = server.Services.CreateAsyncScope())
        {
            var services = scope.ServiceProvider;
            var subjects = services.GetRequiredService<IWolfAuthSubjectStore>();
            var assignments = services.GetRequiredService<IWolfAuthAssignmentStore>();
            var teams = services.GetRequiredService<IWolfAuthTeamStore>();
            var unitOfWork = services.GetRequiredService<IWolfAuthUnitOfWork>();
            foreach (var subjectId in new[] { "outsider", "admin", "scoped-admin", "ungranted" })
            {
                await subjects.UpsertSubjectAsync(new WolfAuthStoredSubject
                { Subject = TestSubject(subjectId) });
            }

            await assignments.UpsertAssignmentAsync(SubjectPermission(
                "outsider-permission", "outsider", ContractPermission));
            await assignments.UpsertAssignmentAsync(new WolfAuthAssignment
            {
                AssignmentId = "admin-role",
                TargetKind = WolfAuthAssignmentTargetKind.Subject,
                SubjectId = "admin",
                GrantKind = WolfAuthAssignmentGrantKind.Role,
                RoleKey = WolfAuthRoleKey.Administrator
            });
            await assignments.UpsertAssignmentAsync(SubjectPermission(
                "scoped-admin-permission", "scoped-admin", ContractPermission)
                with { ScopeKey = "scope-b" });
            await assignments.UpsertAssignmentAsync(new WolfAuthAssignment
            {
                AssignmentId = "scoped-admin-role",
                TargetKind = WolfAuthAssignmentTargetKind.Subject,
                SubjectId = "scoped-admin",
                GrantKind = WolfAuthAssignmentGrantKind.Role,
                RoleKey = WolfAuthRoleKey.Administrator,
                ScopeKey = "scope-a"
            });
            await teams.UpsertTeamAsync(new WolfAuthTeam { TeamKey = "ops", DisplayName = "Operations" });
            await unitOfWork.CommitAsync();
            await teams.AddMembershipAsync(new WolfAuthTeamMembership
            { TeamKey = "ops", SubjectId = "subject-1" });
            await services.GetRequiredService<IWolfAuthResourceOwnershipStore>()
                .CreateOwnershipAsync(new WolfAuthResourceOwnership
                { ResourceKey = "project:42", TeamKey = "ops" }, "admin", "Initial owner", "policy-1");
            await unitOfWork.CommitAsync();
        }

        using var client = server.CreateClient();
        var jsonOptions = server.Services.GetRequiredService<IOptions<HttpJsonOptions>>().Value.SerializerOptions;
        var request = new WolfAuthResourceDecisionRequest
        {
            PermissionKey = ContractPermission,
            ResourceKey = "project:42"
        };

        async Task<(HttpStatusCode Status, WolfAuthEvaluationReason Reason)> Check(
            string subjectId, WolfAuthResourceDecisionRequest? decisionRequest = null)
        {
            client.DefaultRequestHeaders.Remove("X-Test-Subject");
            client.DefaultRequestHeaders.Add("X-Test-Subject", subjectId);
            using var response = await client.PostAsJsonAsync(
                "/security/resource-decisions/", decisionRequest ?? request, jsonOptions);
            using var json = await response.Content.ReadFromJsonAsync<JsonDocument>();
            return (response.StatusCode, (WolfAuthEvaluationReason)json!.RootElement.GetProperty("reason").GetInt32());
        }

        Assert.Equal((HttpStatusCode.OK, WolfAuthEvaluationReason.AllowedByResourceOwner),
            await Check("subject-1"));
        Assert.Equal((HttpStatusCode.Forbidden, WolfAuthEvaluationReason.DeniedResourceOwnership),
            await Check("outsider"));
        Assert.Equal((HttpStatusCode.OK, WolfAuthEvaluationReason.AllowedByAdministratorOverride),
            await Check("admin"));
        Assert.Equal((HttpStatusCode.Forbidden, WolfAuthEvaluationReason.DeniedMissingPermission),
            await Check("ungranted"));
        Assert.Equal((HttpStatusCode.Forbidden, WolfAuthEvaluationReason.DeniedResourceOwnership),
            await Check("scoped-admin", request with { ScopeKey = "scope-b" }));
        Assert.Equal((HttpStatusCode.OK, WolfAuthEvaluationReason.AllowedByAdministratorOverride),
            await Check("scoped-admin", request with { ScopeKey = "scope-a" }));
        Assert.Equal((HttpStatusCode.Forbidden, WolfAuthEvaluationReason.DeniedInvalidRequest),
            await Check("subject-1", request with { ResourceKey = "" }));
        Assert.Equal((HttpStatusCode.Forbidden, WolfAuthEvaluationReason.DeniedResourceOwnership),
            await Check("admin", request with { ResourceKey = "project:missing" }));

        client.DefaultRequestHeaders.Remove("X-Test-Subject");
        client.DefaultRequestHeaders.Add("X-Test-Admin", "true");
        using var pageRequest = new HttpRequestMessage(HttpMethod.Get, "/security/local-state/");
        pageRequest.Headers.Accept.ParseAdd("text/html");
        using var pageResponse = await client.SendAsync(pageRequest);
        var html = await pageResponse.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, pageResponse.StatusCode);
        Assert.Contains("DeniedResourceOwnership", html, StringComparison.Ordinal);
        Assert.Contains("AllowedByAdministratorOverride", html, StringComparison.Ordinal);
        Assert.Contains("resource: project:42", html, StringComparison.Ordinal);
        Assert.Contains("outcome: denied", html, StringComparison.Ordinal);
        Assert.Contains("test-policy-1", html, StringComparison.Ordinal);
    }

    /// <summary>
    /// Verifies the local-state page handles inactive teams and absent optional audit fields.
    /// </summary>
    [Fact]
    public void LocalStatePage_RendersOptionalFieldsSafely()
    {
        var snapshot = new WolfAuthLocalStateSnapshot
        {
            Subjects = [new WolfAuthStoredSubject
            {
                Subject = new WolfAuthSubject
                { SubjectId = "subject-1", Provider = "test", ExternalUserId = "subject-1" }
            }],
            Teams = [new WolfAuthTeam { TeamKey = "old", DisplayName = "Old team", IsActive = false }],
            Roles = [
                new WolfAuthRole { Key = "reader", DisplayName = "Reader" },
                new WolfAuthRole { Key = "unnamed-role" }
            ],
            Permissions = [
                new WolfAuthPermission { Key = "contracts.view", DisplayName = "View" },
                new WolfAuthPermission { Key = "unnamed.permission" }
            ],
            Assignments = [SubjectPermission("grant-1", "subject-1", "contracts.view")],
            RecentAudit = [new WolfAuthAuditRecord
            { Action = WolfAuthAuditAction.AuthorizationEvaluated, Succeeded = false }]
        };

        var html = new WolfAuthLocalStatePageRenderer().Render(snapshot);

        Assert.Contains("Old team (inactive)", html, StringComparison.Ordinal);
        Assert.Contains("reader — Reader", html, StringComparison.Ordinal);
        Assert.Contains("contracts.view — View", html, StringComparison.Ordinal);
        Assert.Contains("unnamed-role —", html, StringComparison.Ordinal);
        Assert.Contains("unnamed.permission —", html, StringComparison.Ordinal);
        Assert.Contains("grant-1", html, StringComparison.Ordinal);
        Assert.Contains("outcome: denied", html, StringComparison.Ordinal);
    }

    private const string ContractPermission = "contracts.events.view";
    private const string UnavailablePolicy = "contracts.policy.unavailable";

    private enum StorageBackend
    {
        Default,
        EntityFramework,
        MissingProvider
    }

    /// <summary>
    /// Verifies ordinary permission requests persist actor, reason and host policy version across scopes.
    /// </summary>
    [Theory]
    [InlineData(true, HttpStatusCode.OK, WolfAuthEvaluationReason.AllowedByDirectPermission)]
    [InlineData(false, HttpStatusCode.Forbidden, WolfAuthEvaluationReason.DeniedMissingPermission)]
    public async Task ProtectedEndpoint_PersistsDecisionAudit(
        bool grantPermission, HttpStatusCode expectedStatus, WolfAuthEvaluationReason expectedReason)
    {
        using var server = await CreateServerAsync(grantPermission, StorageBackend.EntityFramework);
        using var client = server.CreateClient();

        using var response = await client.GetAsync("/contracts");
        await using var scope = server.Services.CreateAsyncScope();
        var records = await scope.ServiceProvider.GetRequiredService<IWolfAuthAuditStore>().GetRecentAsync();
        var record = Assert.Single(records, item =>
            item.Action == WolfAuthAuditAction.AuthorizationEvaluated);

        Assert.Equal(expectedStatus, response.StatusCode);
        Assert.Equal((WolfAuthSubjectId)"subject-1", record.ActorSubjectId);
        Assert.Equal(expectedReason.ToString(), record.Metadata["reason"]);
        Assert.Equal("test-policy-1", record.Metadata["policyVersion"]);
        Assert.Equal(grantPermission, record.Succeeded);
    }

    /// <summary>
    /// Verifies EF-backed authorization fails closed without a host policy version.
    /// </summary>
    [Fact]
    public async Task ProtectedEndpoint_RequiresPolicyVersionForDurableAudit()
    {
        using var server = await CreateServerAsync(
            grantProtectedPermission: true, StorageBackend.EntityFramework,
            configurePolicyVersion: false);
        using var client = server.CreateClient();

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            client.GetAsync("/contracts"));

        Assert.Contains("configure a WolfAuth policy version", exception.Message);
    }

    /// <summary>
    /// Verifies a protected endpoint allows subjects with matching assignments.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProtectedEndpoint_AllowsSubjectWithPermissionAssignment(bool useDatabase)
    {
        using var server = await CreateServerAsync(
            grantProtectedPermission: true,
            useDatabase ? StorageBackend.EntityFramework : StorageBackend.Default);
        using var client = server.CreateClient();

        var response = await client.GetAsync("/contracts");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    /// <summary>
    /// Verifies a protected endpoint denies subjects without matching assignments.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProtectedEndpoint_DeniesSubjectWithoutPermissionAssignment(bool useDatabase)
    {
        using var server = await CreateServerAsync(
            grantProtectedPermission: false,
            useDatabase ? StorageBackend.EntityFramework : StorageBackend.Default);
        using var client = server.CreateClient();

        var response = await client.GetAsync("/contracts");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    /// <summary>
    /// Verifies a missing EF provider aborts authorization even when the default store would grant access.
    /// </summary>
    [Fact]
    public async Task ProtectedEndpoint_FailsClosedWhenEntityFrameworkProviderIsMissing()
    {
        using var server = await CreateServerAsync(grantProtectedPermission: false, StorageBackend.MissingProvider);
        using var client = server.CreateClient();

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => client.GetAsync("/contracts"));

        Assert.Contains("configure exactly one database provider", exception.Message);
    }

    /// <summary>
    /// Verifies that a policy evaluator error aborts the request even when the subject has its required permission.
    /// </summary>
    [Fact]
    public async Task ProtectedEndpoint_FailsClosedWhenPolicyEvaluationThrows()
    {
        using var server = await CreateServerAsync(grantProtectedPermission: true, StorageBackend.EntityFramework);
        using var client = server.CreateClient();

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => client.GetAsync("/policy-protected"));

        Assert.Equal("Test policy unavailable.", exception.Message);
    }

    /// <summary>
    /// Verifies the effective-access API returns grants persisted by the configured store.
    /// </summary>
    [Fact]
    public async Task AdminApi_ReportsEffectiveAccessFromConfiguredDatabase()
    {
        using var server = await CreateServerAsync(grantProtectedPermission: true, StorageBackend.EntityFramework);
        using var client = server.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-Admin", "true");
        var jsonOptions = server.Services.GetRequiredService<IOptions<HttpJsonOptions>>().Value.SerializerOptions;

        var access = await client.GetFromJsonAsync<WolfAuthEffectiveAccess>(
            "/security/subjects/subject-1/effective-access", jsonOptions);

        Assert.NotNull(access);
        Assert.True(access.IsKnownSubject);
        Assert.Equal("Test Subject", access.Subject.DisplayName);
        Assert.True(access.HasPermission(ContractPermission));
    }

    /// <summary>
    /// Verifies the existing dashboard displays permissions from the configured EF store.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SampleDashboard_RendersPersistedEffectiveAccess(bool grantProtectedPermission)
    {
        using var server = await CreateServerAsync(grantProtectedPermission, StorageBackend.EntityFramework);
        using var client = server.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-Admin", "true");
        var jsonOptions = server.Services.GetRequiredService<IOptions<HttpJsonOptions>>().Value.SerializerOptions;
        var access = await client.GetFromJsonAsync<WolfAuthEffectiveAccess>(
            "/security/subjects/subject-1/effective-access", jsonOptions);

        Assert.NotNull(access);
        var html = new EntraIdPageRenderer().Dashboard(TestPrincipal("subject-1"), access.Subject, access);
        Assert.Contains("Test Subject", html, StringComparison.Ordinal);
        Assert.DoesNotContain("In-memory control", html, StringComparison.Ordinal);
        Assert.Equal(grantProtectedPermission, html.Contains(ContractPermission, StringComparison.Ordinal));
    }

    /// <summary>
    /// Verifies the administration API handles effective access, validation, upsert, and removal.
    /// </summary>
    [Fact]
    public async Task AdminApi_HandlesEffectiveAccessValidationUpsertAndRemoval()
    {
        using var server = await CreateServerAsync(grantProtectedPermission: false, StorageBackend.Default);
        using var client = server.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-Admin", "true");
        var jsonOptions = server.Services
            .GetRequiredService<IOptions<HttpJsonOptions>>()
            .Value
            .SerializerOptions;
        var assignment = SubjectPermission("assignment-1", "subject-1", ContractPermission);

        var effectiveAccess = await client.GetAsync("/security/subjects/subject-1/effective-access");
        var validation = await client.PostAsJsonAsync("/security/assignments/validate", assignment, jsonOptions);
        var upsert = await client.PostAsJsonAsync("/security/assignments", new WolfAuthAssignmentRequest
        {
            ActorSubjectId = "admin-1",
            Assignment = assignment
        }, jsonOptions);
        var removal = await client.DeleteAsync("/security/assignments/assignment-1");

        Assert.Equal(HttpStatusCode.OK, effectiveAccess.StatusCode);
        Assert.Equal(HttpStatusCode.OK, validation.StatusCode);
        Assert.Equal(HttpStatusCode.OK, upsert.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, removal.StatusCode);
    }

    /// <summary>
    /// Verifies administrator policy, subject validation, and the direct assignment query contract.
    /// </summary>
    [Fact]
    public async Task AdminApi_RejectsNonAdministratorsAndInvalidTargets()
    {
        using var server = await CreateServerAsync(grantProtectedPermission: false, StorageBackend.Default);
        using var client = server.CreateClient();
        var options = server.Services.GetRequiredService<IOptions<HttpJsonOptions>>().Value.SerializerOptions;
        var valid = SubjectPermission("direct-1", "subject-1", ContractPermission);

        var denied = await client.PostAsJsonAsync("/security/assignments",
            new WolfAuthAssignmentRequest { Assignment = valid }, options);
        Assert.Equal(HttpStatusCode.Forbidden, denied.StatusCode);

        client.DefaultRequestHeaders.Add("X-Test-Admin", "true");
        var missingUser = await client.PostAsJsonAsync("/security/assignments",
            new WolfAuthAssignmentRequest
            {
                Assignment = SubjectPermission("missing-user", "unknown", ContractPermission)
            }, options);
        var missingRole = await client.PostAsJsonAsync("/security/assignments",
            new WolfAuthAssignmentRequest
            {
                Assignment = new WolfAuthAssignment
                {
                    AssignmentId = "missing-role",
                    TargetKind = WolfAuthAssignmentTargetKind.Subject,
                    SubjectId = "subject-1",
                    GrantKind = WolfAuthAssignmentGrantKind.Role,
                    RoleKey = "unknown"
                }
            }, options);
        var missingPermission = await client.PostAsJsonAsync("/security/assignments",
            new WolfAuthAssignmentRequest
            {
                Assignment = SubjectPermission("missing-permission", "subject-1", "unknown.permission")
            }, options);
        var empty = await client.GetFromJsonAsync<WolfAuthAssignment[]>(
            "/security/subjects/subject-1/assignments", options);
        var missing = await client.GetAsync("/security/subjects/unknown/assignments");

        Assert.Equal(HttpStatusCode.BadRequest, missingUser.StatusCode);
        Assert.Contains("not found", await missingUser.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.BadRequest, missingRole.StatusCode);
        Assert.Contains("not registered", await missingRole.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.BadRequest, missingPermission.StatusCode);
        Assert.Contains("not registered", await missingPermission.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Empty(Assert.IsType<WolfAuthAssignment[]>(empty));
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
    }

    /// <summary>
    /// Verifies assignment mutations and actor audit records survive separate EF Core request scopes.
    /// </summary>
    [Fact]
    public async Task AdminApi_PersistsAssignmentAndAuditTogether()
    {
        using var server = await CreateServerAsync(grantProtectedPermission: false, StorageBackend.EntityFramework);
        using var client = server.CreateClient();
        client.DefaultRequestHeaders.Add("X-Test-Admin", "true");
        var options = server.Services.GetRequiredService<IOptions<HttpJsonOptions>>().Value.SerializerOptions;
        var assignment = SubjectPermission("direct-1", "subject-1", ContractPermission);

        var upsert = await client.PostAsJsonAsync("/security/assignments",
            new WolfAuthAssignmentRequest
            {
                Assignment = assignment,
                ActorSubjectId = "spoofed"
            }, options);
        var listed = await client.GetFromJsonAsync<WolfAuthAssignment[]>(
            "/security/subjects/subject-1/assignments", options);
        var removal = await client.DeleteAsync("/security/assignments/direct-1");
        var afterRemoval = await client.GetFromJsonAsync<WolfAuthAssignment[]>(
            "/security/subjects/subject-1/assignments", options);
        await using (var scope = server.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<IWolfAuthAuditStore>().AppendAsync(
                new WolfAuthAuditRecord
                { Action = WolfAuthAuditAction.AuthorizationEvaluated, Message = "decision" });
            await scope.ServiceProvider.GetRequiredService<IWolfAuthUnitOfWork>().CommitAsync();
        }
        var audit = await client.GetFromJsonAsync<WolfAuthAuditRecord[]>(
            "/security/audit/assignments", options);
        var identityAudit = await client.GetFromJsonAsync<WolfAuthAuditRecord[]>(
            "/security/audit/identity?take=1", options);
        var invalidTake = await client.GetAsync("/security/audit/identity?take=101");

        Assert.Equal(HttpStatusCode.OK, upsert.StatusCode);
        Assert.Equal("direct-1", Assert.Single(Assert.IsType<WolfAuthAssignment[]>(listed)).AssignmentId);
        Assert.Equal(HttpStatusCode.NoContent, removal.StatusCode);
        Assert.Empty(Assert.IsType<WolfAuthAssignment[]>(afterRemoval));
        Assert.Contains(Assert.IsType<WolfAuthAuditRecord[]>(audit), record =>
            record.Action == WolfAuthAuditAction.AssignmentUpserted &&
            record.ActorSubjectId == (WolfAuthSubjectId)"subject-1" &&
            record.CorrelationId is not null &&
            record.Metadata["grantKey"] == ContractPermission);
        Assert.Contains(audit!, record =>
            record.Action == WolfAuthAuditAction.AssignmentRemoved &&
            record.ActorSubjectId == (WolfAuthSubjectId)"subject-1" &&
            record.CorrelationId is not null);
        Assert.DoesNotContain(audit!, record =>
            record.Action == WolfAuthAuditAction.AuthorizationEvaluated);
        Assert.Equal(WolfAuthAuditAction.AssignmentRemoved,
            Assert.Single(Assert.IsType<WolfAuthAuditRecord[]>(identityAudit)).Action);
        Assert.Equal(HttpStatusCode.BadRequest, invalidTake.StatusCode);
    }

    /// <summary>
    /// Creates a test server hosting WolfAuth endpoints.
    /// </summary>
    /// <param name="grantProtectedPermission">Whether to seed the protected endpoint permission.</param>
    /// <param name="storage">The persistence configuration used by the test host.</param>
    /// <param name="configurePolicyVersion">Whether the host supplies its policy version.</param>
    /// <returns>The configured test server.</returns>
    private static async Task<TestServer> CreateServerAsync(
        bool grantProtectedPermission, StorageBackend storage, bool configurePolicyVersion = true)
    {
        var subject = TestSubject("subject-1");
        var permission = SubjectPermission("protected-permission", subject.SubjectId, ContractPermission);
        IReadOnlyList<WolfAuthAssignment> assignments = grantProtectedPermission
            ? [permission]
            : [];
        var codec = new WolfAuthPolicyNameCodec();
        var databaseName = Guid.NewGuid().ToString("N");

        var builder = new WebHostBuilder()
            .ConfigureServices(services =>
            {
                services.AddRouting();
                services
                    .AddAuthentication("Test")
                    .AddScheme<AuthenticationSchemeOptions, TestAuthenticationHandler>("Test", _ => { });
                services.AddWolfAuth(wolf =>
                {
                    if (configurePolicyVersion)
                    {
                        wolf.Options.PolicyVersion = "test-policy-1";
                    }

                    wolf.Registry.AddPermission(ContractPermission);
                    wolf.Registry.AddRole("reader", role => role.AddPermission(ContractPermission));
                    wolf.Registry.AddRole(WolfAuthRoleKey.Administrator,
                        role => role.AddPermission(ContractPermission));
                    wolf.Registry.AddPolicy(UnavailablePolicy, requiredPermissions: [ContractPermission]);
                    var defaultStoreSubject = storage == StorageBackend.Default
                        ? subject
                        : subject with { DisplayName = "In-memory control" };
                    wolf.Store = new WolfAuthInMemoryPersistenceStore(
                        [new WolfAuthStoredSubject { Subject = defaultStoreSubject }],
                        storage == StorageBackend.Default ? assignments : [permission]);
                });
                services.AddAuthorization(options =>
                    options.AddPolicy("local-admin", policy => policy.RequireClaim("admin", "true")));
                services.AddSingleton<IWolfAuthPolicyEvaluator, UnavailablePolicyEvaluator>();

                if (storage == StorageBackend.EntityFramework)
                {
                    services.AddWolfAuthEntityFrameworkCore(options => options.UseInMemoryDatabase(databaseName));
                }
                else if (storage == StorageBackend.MissingProvider)
                {
                    services.AddWolfAuthEntityFrameworkCore(_ => { });
                }
            })
            .Configure(application =>
            {
                application.UseRouting();
                application.UseAuthentication();
                application.UseAuthorization();
                application.UseEndpoints(endpoints =>
                {
                    endpoints
                        .MapGet("/contracts", () => Results.Ok(new { message = "allowed" }))
                        .RequireAuthorization(codec.CreatePermissionPolicyName(ContractPermission));
                    endpoints
                        .MapGet("/policy-protected", () => Results.Ok())
                        .RequireAuthorization(codec.CreatePolicyPolicyName(UnavailablePolicy));
                    endpoints.MapWolfAuthAdminApi("local-admin", "/security");
                    endpoints.MapWolfAuthLocalStateApi("local-admin", "/security/local-state");
                    endpoints.MapWolfAuthResourceDecisionApi("/security/resource-decisions");
                });
            });

        var server = new TestServer(builder);
        if (storage != StorageBackend.EntityFramework)
        {
            return server;
        }

        try
        {
            await using var scope = server.Services.CreateAsyncScope();
            var services = scope.ServiceProvider;
            await services.GetRequiredService<IWolfAuthSubjectStore>()
                .UpsertSubjectAsync(new WolfAuthStoredSubject { Subject = subject });
            if (grantProtectedPermission)
            {
                await services.GetRequiredService<IWolfAuthAssignmentStore>().UpsertAssignmentAsync(permission);
            }

            await services.GetRequiredService<IWolfAuthUnitOfWork>().CommitAsync();
            return server;
        }
        catch
        {
            server.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Creates a subject permission assignment.
    /// </summary>
    /// <param name="assignmentId">The assignment identifier.</param>
    /// <param name="subjectId">The subject identifier.</param>
    /// <param name="permissionKey">The permission key.</param>
    /// <returns>The assignment.</returns>
    private static WolfAuthAssignment SubjectPermission(
        string assignmentId,
        WolfAuthSubjectId subjectId,
        WolfAuthPermissionKey permissionKey)
    {
        return new WolfAuthAssignment
        {
            AssignmentId = assignmentId,
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = subjectId,
            GrantKind = WolfAuthAssignmentGrantKind.Permission,
            PermissionKey = permissionKey
        };
    }

    /// <summary>
    /// Creates an authenticated test principal.
    /// </summary>
    /// <param name="subjectId">The subject identifier.</param>
    /// <param name="isAdmin">Whether the test principal has administrator access.</param>
    /// <returns>The authenticated test principal.</returns>
    private static ClaimsPrincipal TestPrincipal(string subjectId, bool isAdmin = false)
    {
        var claims = new List<Claim> { new("sub", subjectId) };
        if (isAdmin)
        {
            claims.Add(new Claim("admin", "true"));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, "test"));
    }

    /// <summary>
    /// Creates a test subject.
    /// </summary>
    /// <param name="subjectId">The subject identifier.</param>
    /// <returns>The test subject.</returns>
    private static WolfAuthSubject TestSubject(string subjectId)
    {
        return new WolfAuthSubject
        {
            SubjectId = subjectId,
            Provider = "test",
            ExternalUserId = subjectId,
            DisplayName = "Test Subject"
        };
    }

    /// <summary>
    /// Simulates an unavailable host-defined policy at the real policy evaluation boundary.
    /// </summary>
    private sealed class UnavailablePolicyEvaluator : IWolfAuthPolicyEvaluator
    {
        /// <inheritdoc />
        public WolfAuthPolicyKey PolicyKey => UnavailablePolicy;

        /// <inheritdoc />
        public ValueTask<WolfAuthEvaluationResult> EvaluateAsync(
            WolfAuthEvaluationContext context,
            CancellationToken cancellationToken = default)
        {
            return ValueTask.FromException<WolfAuthEvaluationResult>(
                new InvalidOperationException("Test policy unavailable."));
        }
    }

    /// <summary>
    /// Authenticates every integration-test request as the seeded subject.
    /// </summary>
    private sealed class TestAuthenticationHandler : AuthenticationHandler<AuthenticationSchemeOptions>
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="TestAuthenticationHandler"/> class.
        /// </summary>
        /// <param name="options">The authentication scheme options.</param>
        /// <param name="logger">The logger factory.</param>
        /// <param name="encoder">The URL encoder.</param>
        public TestAuthenticationHandler(
            IOptionsMonitor<AuthenticationSchemeOptions> options,
            ILoggerFactory logger,
            UrlEncoder encoder)
            : base(options, logger, encoder)
        {
        }

        /// <inheritdoc />
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var ticket = new AuthenticationTicket(
                TestPrincipal(Request.Headers["X-Test-Subject"].FirstOrDefault() ?? "subject-1",
                    Request.Headers["X-Test-Admin"] == "true"),
                Scheme.Name);

            return Task.FromResult(AuthenticateResult.Success(ticket));
        }
    }
}
