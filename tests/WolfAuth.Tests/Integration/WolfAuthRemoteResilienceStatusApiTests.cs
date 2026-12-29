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
/// Verifies operator-only visibility of the remote circuit and fallback configuration.
/// </summary>
public sealed class WolfAuthRemoteResilienceStatusApiTests
{
    /// <summary>
    /// Anonymous and ordinary service callers cannot inspect resilience settings.
    /// </summary>
    [Theory]
    [InlineData(null, HttpStatusCode.Unauthorized)]
    [InlineData("service", HttpStatusCode.Forbidden)]
    public async Task Status_RequiresOperatorPolicy(string? token, HttpStatusCode expected)
    {
        using var server = CreateServer(new WolfAuthRemoteCircuitBreaker(1,
            TimeSpan.FromSeconds(30)));
        using var client = Client(server, token);

        var response = await client.GetAsync("/wolfauth/remote-resilience/");

        Assert.Equal(expected, response.StatusCode);
    }

    /// <summary>
    /// The JSON status reports an open circuit and both configured fallback policies.
    /// </summary>
    [Fact]
    public async Task Status_ReportsCircuitAndDegradedPolicies()
    {
        var circuit = new WolfAuthRemoteCircuitBreaker(1, TimeSpan.FromSeconds(30));
        Assert.True(circuit.TryEnter(out var generation));
        circuit.Fail(generation);
        using var server = CreateServer(circuit);
        using var client = Client(server, "operator");

        var response = await client.GetAsync("/wolfauth/remote-resilience/");
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("open", body.RootElement.GetProperty("circuit")
            .GetProperty("state").GetString());
        Assert.Equal("UseCachedDecision", body.RootElement
            .GetProperty("permissionDegradedPolicy").GetString());
        Assert.Equal("Deny", body.RootElement.GetProperty("policyDegradedPolicy").GetString());
        Assert.Equal("00:00:05", body.RootElement.GetProperty("decisionTimeout").GetString());
    }

    /// <summary>
    /// The HTML status encodes scope input and shows circuit and fallback modes.
    /// </summary>
    [Fact]
    public async Task Status_HtmlEncodesScopeAndShowsMode()
    {
        using var server = CreateServer(new WolfAuthRemoteCircuitBreaker(1,
            TimeSpan.FromSeconds(30)));
        using var client = Client(server, "operator");
        client.DefaultRequestHeaders.Accept.ParseAdd("text/html");

        var response = await client.GetAsync("/wolfauth/remote-resilience/");
        var html = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("&lt;tenant&gt;", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<tenant>", html, StringComparison.Ordinal);
        Assert.Contains("Circuit: closed", html, StringComparison.Ordinal);
        Assert.Contains("Permission fallback: UseCachedDecision", html, StringComparison.Ordinal);
    }

    private static HttpClient Client(TestServer server, string? token)
    {
        var client = server.CreateClient();
        if (token is not null)
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    private static TestServer CreateServer(WolfAuthRemoteCircuitBreaker circuit)
    {
        var builder = new WebHostBuilder()
            .ConfigureServices(services =>
            {
                services.AddRouting();
                services.AddAuthentication("Service")
                    .AddScheme<AuthenticationSchemeOptions, ServiceAuthenticationHandler>("Service", _ => { });
                services.AddAuthorization(options => options.AddPolicy("operator", policy =>
                    policy.RequireClaim("operator", "true")));
                services.AddSingleton(circuit);
                services.AddSingleton(new WolfAuthRemoteClientOptions
                {
                    Scope = new WolfAuthRemoteScope
                    { TenantKey = "<tenant>", EnvironmentKey = "qa" },
                    PermissionDegradedPolicy = WolfAuthRemoteDegradedPolicy.UseCachedDecision
                });
            })
            .Configure(application =>
            {
                application.UseRouting();
                application.UseAuthentication();
                application.UseAuthorization();
                application.UseEndpoints(endpoints =>
                    endpoints.MapWolfAuthRemoteResilienceStatusApi("operator"));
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
            if (token is not "Bearer service" and not "Bearer operator")
                return Task.FromResult(AuthenticateResult.NoResult());

            var claims = new List<Claim> { new(ClaimTypes.NameIdentifier, "test-service") };
            if (token == "Bearer operator") claims.Add(new Claim("operator", "true"));
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(
                new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme.Name)), Scheme.Name)));
        }
    }
}
