using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using WolfAuth.AspNetCore;

namespace WolfAuth.Tests.Integration;

/// <summary>
/// Tests scoped catalog visibility and review-ready proposal history over HTTP.
/// </summary>
public sealed class WolfAuthRemoteCatalogApiTests
{
    private static readonly WolfAuthRemoteScope Scope = new()
    { TenantKey = "tenant-a", EnvironmentKey = "qa" };

    private const string Proposal = """
        {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"actorSubjectId":"admin-1","expectedPolicyVersion":"policy-7","reason":"Permission correction","permissions":[{"key":"projects.edit"}],"roles":[],"policies":[]}
        """;

    /// <summary>
    /// An unauthenticated caller cannot inspect the authoritative catalog.
    /// </summary>
    [Fact]
    public async Task Catalog_RequiresServiceAuthentication()
    {
        var store = new StubCatalogStore();
        using var server = CreateServer(store);

        var response = await server.CreateClient().GetAsync("/wolfauth/v1/catalog");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(0, store.CurrentCalls);
    }

    /// <summary>
    /// A service sees the versioned active catalog for the configured scope.
    /// </summary>
    [Fact]
    public async Task Catalog_ReturnsCurrentVersionAndPermission()
    {
        var store = new StubCatalogStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server);

        var response = await client.GetAsync("/wolfauth/v1/catalog");
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("policy-7", body.RootElement.GetProperty("policyVersion").GetString());
        Assert.Equal("tenant-a", body.RootElement.GetProperty("scope")
            .GetProperty("tenantKey").GetString());
        Assert.Equal("projects.edit", body.RootElement.GetProperty("permissions")[0]
            .GetProperty("key").GetString());
        Assert.Equal(1, store.CurrentCalls);
    }

    /// <summary>
    /// The protected HTML summary encodes the host-provided policy version.
    /// </summary>
    [Fact]
    public async Task Catalog_HtmlEncodesVersion()
    {
        var store = new StubCatalogStore
        { Current = Snapshot() with { PolicyVersion = "<script>" } };
        using var server = CreateServer(store);
        using var client = ServiceClient(server);
        client.DefaultRequestHeaders.Accept.ParseAdd("text/html");

        var response = await client.GetAsync("/wolfauth/v1/catalog");
        var html = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>", html, StringComparison.Ordinal);
    }

    /// <summary>
    /// An unknown catalog scope has no active policy version.
    /// </summary>
    [Fact]
    public async Task Catalog_ReturnsNotFoundWhenUnknown()
    {
        using var server = CreateServer(new StubCatalogStore { Current = null });
        using var client = ServiceClient(server);

        var response = await client.GetAsync("/wolfauth/v1/catalog");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    /// <summary>
    /// A catalog from another scope or without an active version fails closed.
    /// </summary>
    [Theory]
    [InlineData("scope")]
    [InlineData("version")]
    public async Task Catalog_RejectsInvalidStoreSnapshot(string variant)
    {
        var current = variant == "scope"
            ? Snapshot() with { Scope = Scope with { TenantKey = "tenant-b" } }
            : Snapshot() with { PolicyVersion = "" };
        using var server = CreateServer(new StubCatalogStore { Current = current });
        using var client = ServiceClient(server);

        var response = await client.GetAsync("/wolfauth/v1/catalog");

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
    }

    /// <summary>
    /// Review history is reserved for the host's administration policy.
    /// </summary>
    [Fact]
    public async Task History_RequiresAdministrationPolicy()
    {
        var store = new StubCatalogStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server);

        var response = await client.GetAsync("/wolfauth/v1/catalog/changes/");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(0, store.HistoryCalls);
    }

    /// <summary>
    /// The history contains the actor, reason, base and proposed versions.
    /// </summary>
    [Fact]
    public async Task History_ReturnsApprovalReadyEvidence()
    {
        var store = new StubCatalogStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server, admin: true);

        var response = await client.GetAsync("/wolfauth/v1/catalog/changes/");
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var change = body.RootElement[0];

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("admin-1", change.GetProperty("actorSubjectId").GetString());
        Assert.Equal("Permission correction", change.GetProperty("reason").GetString());
        Assert.Equal("policy-7", change.GetProperty("basePolicyVersion").GetString());
        Assert.Equal("policy-8", change.GetProperty("proposedPolicyVersion").GetString());
        Assert.Equal(1, store.HistoryCalls);
    }

    /// <summary>
    /// The host cannot expose a corrupt or cross-tenant history record.
    /// </summary>
    [Theory]
    [InlineData("null-list")]
    [InlineData("null-record")]
    [InlineData("scope")]
    [InlineData("change-id")]
    [InlineData("actor")]
    [InlineData("reason")]
    [InlineData("base-version")]
    [InlineData("proposed-version")]
    [InlineData("timestamp")]
    [InlineData("catalog")]
    [InlineData("catalog-scope")]
    [InlineData("catalog-version")]
    public async Task History_RejectsInvalidRecord(string variant)
    {
        var record = variant switch
        {
            "actor" => Record() with { ActorSubjectId = default },
            "reason" => Record() with { Reason = "" },
            "base-version" => Record() with { BasePolicyVersion = "" },
            _ => Mutate(Record(), variant)
        };
        var store = new StubCatalogStore
        { History = variant == "null-list" ? null! : [record] };
        using var server = CreateServer(store);
        using var client = ServiceClient(server, admin: true);

        var response = await client.GetAsync("/wolfauth/v1/catalog/changes/");

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
    }

    /// <summary>
    /// A service caller cannot stage an authoritative policy proposal.
    /// </summary>
    [Fact]
    public async Task StageChange_RequiresAdministrationPolicy()
    {
        var store = new StubCatalogStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server);

        var response = await client.PostAsync("/wolfauth/v1/catalog/changes/", Json(Proposal));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(0, store.StageCalls);
    }

    /// <summary>
    /// Proposals for another tenant are rejected before reaching persistence.
    /// </summary>
    [Fact]
    public async Task StageChange_RejectsCrossTenantRequest()
    {
        var store = new StubCatalogStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server, admin: true);
        var request = Proposal.Replace("tenant-a", "tenant-b", StringComparison.Ordinal);

        var response = await client.PostAsync("/wolfauth/v1/catalog/changes/", Json(request));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(0, store.StageCalls);
    }

    /// <summary>
    /// Missing expected version or reason cannot create an unauditable proposal.
    /// </summary>
    [Theory]
    [InlineData("version")]
    [InlineData("reason")]
    public async Task StageChange_RejectsMissingAuditInput(string variant)
    {
        var store = new StubCatalogStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server, admin: true);
        var request = variant == "version"
            ? Proposal.Replace("\"expectedPolicyVersion\":\"policy-7\"",
                "\"expectedPolicyVersion\":\"\"", StringComparison.Ordinal)
            : Proposal.Replace("\"reason\":\"Permission correction\"",
                "\"reason\":\"\"", StringComparison.Ordinal);

        var response = await client.PostAsync("/wolfauth/v1/catalog/changes/", Json(request));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(0, store.StageCalls);
    }

    /// <summary>
    /// A valid proposal reaches persistence with the actor, reason and expected version.
    /// </summary>
    [Fact]
    public async Task StageChange_PreservesAuditInput()
    {
        var store = new StubCatalogStore();
        using var server = CreateServer(store);
        using var client = ServiceClient(server, admin: true);

        var response = await client.PostAsync("/wolfauth/v1/catalog/changes/", Json(Proposal));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal((WolfAuthSubjectId)"admin-1", store.LastProposal?.ActorSubjectId);
        Assert.Equal("Permission correction", store.LastProposal?.Reason);
        Assert.Equal("policy-7", store.LastProposal?.ExpectedPolicyVersion);
        Assert.Equal(1, store.StageCalls);
    }

    /// <summary>
    /// A host version conflict cannot be represented as a successful proposal.
    /// </summary>
    [Fact]
    public async Task StageChange_ReportsVersionConflict()
    {
        using var server = CreateServer(new StubCatalogStore { StageResult = null });
        using var client = ServiceClient(server, admin: true);

        var response = await client.PostAsync("/wolfauth/v1/catalog/changes/", Json(Proposal));

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
    }

    /// <summary>
    /// Persistence must echo the proposed scope, actor, reason and version chain.
    /// </summary>
    [Theory]
    [InlineData("scope")]
    [InlineData("change-id")]
    [InlineData("actor")]
    [InlineData("reason")]
    [InlineData("base-version")]
    [InlineData("proposed-version")]
    [InlineData("timestamp")]
    [InlineData("catalog")]
    [InlineData("catalog-scope")]
    [InlineData("catalog-version")]
    public async Task StageChange_RejectsCorruptReceipt(string variant)
    {
        using var server = CreateServer(new StubCatalogStore
        { StageResult = Mutate(Record(), variant) });
        using var client = ServiceClient(server, admin: true);

        var response = await client.PostAsync("/wolfauth/v1/catalog/changes/", Json(Proposal));

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
    }

    private static WolfAuthRemoteCatalogChangeRecord Mutate(
        WolfAuthRemoteCatalogChangeRecord record, string variant) => variant switch
    {
        "null-record" => null!,
        "scope" => record with { Scope = Scope with { TenantKey = "tenant-b" } },
        "change-id" => record with { ChangeId = "" },
        "actor" => record with { ActorSubjectId = "other-admin" },
        "reason" => record with { Reason = "Other reason" },
        "base-version" => record with { BasePolicyVersion = "policy-6" },
        "proposed-version" => record with { ProposedPolicyVersion = "" },
        "timestamp" => record with { RecordedAt = default },
        "catalog" => record with { ProposedCatalog = null! },
        "catalog-scope" => record with { ProposedCatalog = record.ProposedCatalog with
            { Scope = Scope with { EnvironmentKey = "uat" } } },
        "catalog-version" => record with { ProposedCatalog = record.ProposedCatalog with
            { PolicyVersion = "policy-other" } },
        _ => record
    };

    private static WolfAuthRemoteCatalogSnapshot Snapshot() => new()
    {
        Scope = Scope, PolicyVersion = "policy-7",
        Permissions = [new WolfAuthPermission { Key = "projects.edit" }]
    };

    private static WolfAuthRemoteCatalogChangeRecord Record() => new()
    {
        ChangeId = "change-1", Scope = Scope, ActorSubjectId = "admin-1",
        Reason = "Permission correction", BasePolicyVersion = "policy-7",
        ProposedPolicyVersion = "policy-8", RecordedAt = DateTimeOffset.UtcNow,
        ProposedCatalog = Snapshot() with { PolicyVersion = "policy-8" }
    };

    private static StringContent Json(string body) => new(body, Encoding.UTF8, "application/json");

    private static HttpClient ServiceClient(TestServer server, bool admin = false)
    {
        var client = server.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
            "Bearer", admin ? "test-admin-token" : "test-service-token");
        return client;
    }

    private static TestServer CreateServer(StubCatalogStore store)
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
                services.AddSingleton<IWolfAuthRemoteCatalogStore>(store);
            })
            .Configure(application =>
            {
                application.UseRouting();
                application.UseAuthentication();
                application.UseAuthorization();
                application.UseEndpoints(endpoints => endpoints.MapWolfAuthRemoteCatalogApi(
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

    private sealed class StubCatalogStore : IWolfAuthRemoteCatalogStore
    {
        public WolfAuthRemoteCatalogSnapshot? Current { get; init; } = Snapshot();
        public IReadOnlyList<WolfAuthRemoteCatalogChangeRecord> History { get; init; } = [Record()];
        public WolfAuthRemoteCatalogChangeRecord? StageResult { get; init; } = Record();
        public int CurrentCalls { get; private set; }
        public int HistoryCalls { get; private set; }
        public int StageCalls { get; private set; }
        public WolfAuthRemoteCatalogChangeRequest? LastProposal { get; private set; }

        public ValueTask<WolfAuthRemoteCatalogSnapshot?> GetCurrentAsync(
            WolfAuthRemoteScope scope, CancellationToken cancellationToken = default)
        {
            CurrentCalls++;
            return ValueTask.FromResult(Current);
        }

        public ValueTask<WolfAuthRemoteCatalogChangeRecord?> StageChangeAsync(
            WolfAuthRemoteCatalogChangeRequest request, CancellationToken cancellationToken = default)
        {
            StageCalls++;
            LastProposal = request;
            return ValueTask.FromResult(StageResult);
        }

        public ValueTask<IReadOnlyList<WolfAuthRemoteCatalogChangeRecord>> GetChangeHistoryAsync(
            WolfAuthRemoteScope scope, CancellationToken cancellationToken = default)
        {
            HistoryCalls++;
            return ValueTask.FromResult(History);
        }
    }
}
