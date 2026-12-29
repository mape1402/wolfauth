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

    private const string ContractPermission = "contracts.events.view";
    private const string UnavailablePolicy = "contracts.policy.unavailable";

    private enum StorageBackend
    {
        Default,
        EntityFramework,
        MissingProvider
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
    /// Creates a test server hosting WolfAuth endpoints.
    /// </summary>
    /// <param name="grantProtectedPermission">Whether to seed the protected endpoint permission.</param>
    /// <param name="storage">The persistence configuration used by the test host.</param>
    /// <returns>The configured test server.</returns>
    private static async Task<TestServer> CreateServerAsync(bool grantProtectedPermission, StorageBackend storage)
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
                    wolf.Registry.AddPermission(ContractPermission);
                    wolf.Registry.AddRole("reader", role => role.AddPermission(ContractPermission));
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
                    endpoints.MapWolfAuthAdminApi("/security");
                    endpoints.MapWolfAuthLocalStateApi("local-admin", "/security/local-state");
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
                TestPrincipal("subject-1", Request.Headers["X-Test-Admin"] == "true"),
                Scheme.Name);

            return Task.FromResult(AuthenticateResult.Success(ticket));
        }
    }
}
