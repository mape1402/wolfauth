using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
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
/// Verifies protected JSON and HTML visibility for remote decision cache state.
/// </summary>
public sealed class WolfAuthRemoteCacheStatusApiTests
{
    private static readonly WolfAuthRemoteScope Scope = new()
    { TenantKey = "tenant-a", EnvironmentKey = "qa" };

    /// <summary>
    /// An unauthenticated caller cannot inspect cache state.
    /// </summary>
    [Fact]
    public async Task Status_RequiresAuthentication()
    {
        using var server = CreateServer(new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1)));

        var response = await server.CreateClient().GetAsync("/wolfauth/remote-cache/");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    /// <summary>
    /// An ordinary service principal cannot inspect the operator status route.
    /// </summary>
    [Fact]
    public async Task Status_RequiresOperatorPolicy()
    {
        using var server = CreateServer(new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1)));
        using var client = Client(server, isOperator: false);

        var response = await client.GetAsync("/wolfauth/remote-cache/");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    /// <summary>
    /// The operator sees the cached version and expiration as JSON.
    /// </summary>
    [Fact]
    public async Task Status_ReportsVersionedEntry()
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        cache.Set(Scope, Context(), Allowed("policy-7"));
        using var server = CreateServer(cache);
        using var client = Client(server, isOperator: true);

        var response = await client.GetAsync("/wolfauth/remote-cache/");
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("policy-7", body.RootElement.GetProperty("policyVersion").GetString());
        Assert.Equal(1, body.RootElement.GetProperty("entryCount").GetInt32());
        Assert.False(body.RootElement.GetProperty("versionConflict").GetBoolean());
        Assert.Equal("qa", body.RootElement.GetProperty("scope")
            .GetProperty("environmentKey").GetString());
    }

    /// <summary>
    /// The HTML status exposes a version conflict while encoding version text.
    /// </summary>
    [Fact]
    public async Task Status_HtmlShowsConflictAndEncodesVersion()
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        cache.Set(Scope, Context(), Allowed("<policy-7>"));
        cache.Set(Scope, Context(), Allowed("policy-8"));
        using var server = CreateServer(cache);
        using var client = Client(server, isOperator: true);
        client.DefaultRequestHeaders.Accept.ParseAdd("text/html");

        var response = await client.GetAsync("/wolfauth/remote-cache/");
        var html = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("&lt;policy-7&gt;", html, StringComparison.Ordinal);
        Assert.Contains("conflict", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<policy-7>", html, StringComparison.Ordinal);
    }

    /// <summary>
    /// An empty cache reports an unknown version and a current state in HTML.
    /// </summary>
    [Fact]
    public async Task Status_HtmlShowsEmptyCurrentState()
    {
        using var server = CreateServer(new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1)));
        using var client = Client(server, isOperator: true);
        client.DefaultRequestHeaders.Accept.ParseAdd("text/html");

        var response = await client.GetAsync("/wolfauth/remote-cache/");
        var html = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("unknown", html, StringComparison.Ordinal);
        Assert.Contains("State: current", html, StringComparison.Ordinal);
    }

    /// <summary>
    /// An explicit JSON Accept value takes the status JSON branch.
    /// </summary>
    [Fact]
    public async Task Status_RespectsJsonAcceptHeader()
    {
        using var server = CreateServer(new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1)));
        using var client = Client(server, isOperator: true);
        client.DefaultRequestHeaders.Accept.ParseAdd("application/json");

        var response = await client.GetAsync("/wolfauth/remote-cache/");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
    }

    private static WolfAuthEvaluationContext Context() =>
        WolfAuthEvaluationContext.ForPermission(new WolfAuthSubject
        { SubjectId = "subject-1", Provider = "test", ExternalUserId = "subject-1" },
            "projects.edit");

    private static WolfAuthEvaluationResult Allowed(string version) =>
        WolfAuthEvaluationResult.Allow(WolfAuthEvaluationReason.AllowedByDirectPermission,
            permissionKey: "projects.edit") with { PolicyVersion = version };

    private static HttpClient Client(TestServer server, bool isOperator)
    {
        var client = server.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
            "Bearer", isOperator ? "test-operator-token" : "test-service-token");
        return client;
    }

    private static TestServer CreateServer(WolfAuthRemoteDecisionCache cache)
    {
        var builder = new WebHostBuilder()
            .ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddAuthentication("Service")
                    .AddScheme<AuthenticationSchemeOptions, ServiceAuthenticationHandler>("Service", _ => { });
                services.AddAuthorization(options => options.AddPolicy("operator", policy =>
                    policy.RequireClaim("operator", "true")));
                services.AddSingleton(cache);
            })
            .Configure(application =>
            {
                application.UseRouting();
                application.UseAuthentication();
                application.UseAuthorization();
                application.UseEndpoints(endpoints => endpoints.MapWolfAuthRemoteCacheStatusApi(
                    Scope, "operator"));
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
            if (token is not "Bearer test-service-token" and not "Bearer test-operator-token")
                return Task.FromResult(AuthenticateResult.NoResult());

            var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, "test-service") };
            if (token == "Bearer test-operator-token") claims.Add(new Claim("operator", "true"));
            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme.Name));
            return Task.FromResult(AuthenticateResult.Success(
                new AuthenticationTicket(principal, Scheme.Name)));
        }
    }
}
