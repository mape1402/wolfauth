using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using WolfAuth.AspNetCore;

namespace WolfAuth.Tests.Governance;

/// <summary>Exercises authenticated local APIs and remote governance across a real HTTP pipeline.</summary>
public sealed class WolfAuthGovernanceApiTests
{
    private readonly WolfAuthRemoteScope _scope = new() { TenantKey = "tenant-a", EnvironmentKey = "qa" };
    private readonly JsonSerializerOptions _json = new WolfAuthGovernanceJson().Create();

    /// <summary>Unauthenticated services cannot reach the authority.</summary>
    [Fact]
    public async Task AuthorityRequiresServiceAuthentication()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        using var server = Server(host);
        using var client = server.CreateClient();
        var response = await client.PostAsJsonAsync("/wolfauth/v1/governance/snapshot", Request("admin"), _json);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    /// <summary>The authority rejects mismatched scope, version and invalid operation payloads before mutation.</summary>
    [Theory]
    [InlineData("scope", 403)]
    [InlineData("version", 409)]
    [InlineData("actor", 400)]
    [InlineData("payload", 400)]
    [InlineData("route", 400)]
    public async Task AuthorityValidatesDelegationEnvelope(string invalid, int status)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        using var server = Server(host);
        using var client = server.CreateClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", "test-service");
        var request = Request("admin");
        request = invalid switch
        {
            "scope" => request with { Scope = _scope with { TenantKey = "other" } },
            "version" => request with { ExpectedPolicyVersion = "old" },
            "actor" => request with { ActorSubjectId = default },
            "payload" => request with { Change = Team("x") },
            _ => request
        };
        var response = await client.PostAsJsonAsync("/wolfauth/v1/governance/" + (invalid == "route" ? "invalid" : "snapshot"), request, _json);
        Assert.Equal((HttpStatusCode)status, response.StatusCode);
        Assert.Null(await host.Store.FindTeamAsync("x"));
    }

    /// <summary>The remote implementation uses the same contract, actual actor grants, audit and persistence.</summary>
    [Fact]
    public async Task RemoteRoundTripUsesActualActorAndRecordsAudit()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        using var server = Server(host);
        using var client = server.CreateClient();
        IWolfAuthGovernanceService remote = new WolfAuthRemoteGovernanceService(client,
            new() { Scope = _scope }, host.Policy, new Tokens());
        var snapshot = await remote.GetSnapshotAsync("admin");
        Assert.True(snapshot.Succeeded);
        Assert.True(snapshot.Value!.CanManage);
        Assert.True((await remote.ApplyAsync("admin", Team("gamma"))).Succeeded);
        Assert.False((await remote.ApplyAsync("alice", Team("forbidden"))).Succeeded);
        Assert.Null(await host.Store.FindTeamAsync("forbidden"));
        Assert.NotNull(await host.Store.FindTeamAsync("gamma"));
        var simulation = await remote.SimulateAsync("admin", new() { ExpectedPolicyVersion = "v1", ProposedPolicyVersion = "v2",
            Proposed = snapshot.Value, Checks = [new() { CheckId = "read", SubjectId = "alice", PermissionKey = "orders.read",
                Resource = new() { ResourceKey = "orders:1" } }] });
        Assert.True(simulation.Succeeded);
        Assert.Single(simulation.Value!.Impacts);
    }

    /// <summary>Host APIs derive their actor from the principal accessor instead of trusting submitted actor properties.</summary>
    [Fact]
    public async Task HostApiUsesCurrentActor()
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        using var server = Server(host);
        using var client = server.CreateClient();
        client.DefaultRequestHeaders.Authorization = new("Bearer", "test-service");
        var response = await client.PostAsJsonAsync("/wolfauth/governance/change", Team("gamma"), _json);
        var result = await response.Content.ReadFromJsonAsync<WolfAuthGovernanceResult<bool>>(_json);
        Assert.True(result!.Succeeded);
        var snapshot = await client.GetFromJsonAsync<WolfAuthGovernanceResult<WolfAuthGovernanceSnapshot>>("/wolfauth/governance/", _json);
        Assert.True(snapshot!.Succeeded);
        var simulation = await client.PostAsJsonAsync("/wolfauth/governance/simulate", new WolfAuthGovernanceSimulationRequest
        { ExpectedPolicyVersion = "v1", ProposedPolicyVersion = "v2", Proposed = snapshot.Value!,
            Checks = [new() { CheckId = "read", SubjectId = "alice", PermissionKey = "orders.read" }] }, _json);
        Assert.True((await simulation.Content.ReadFromJsonAsync<WolfAuthGovernanceResult<WolfAuthGovernanceSimulation>>(_json))!.Succeeded);
        Assert.Equal("admin", (await host.Store.ReadLocalStateAsync()).RecentAudit
            .Single(item => item.Action == WolfAuthAuditAction.GovernanceChanged).ActorSubjectId!.Value.Value);
    }

    private WolfAuthRemoteGovernanceRequest Request(string actor) => new()
        { Scope = _scope, ActorSubjectId = new(actor), ExpectedPolicyVersion = "v1" };
    private WolfAuthGovernanceChange Team(string key) => new() { Operation = WolfAuthGovernanceOperation.UpsertTeam,
        Team = new() { TeamKey = key, DisplayName = key } };

    /// <summary>Structured policy failures remain closed across the actual authenticated HTTP authority and remote client.</summary>
    [Theory]
    [InlineData("remote-unavailable")]
    [InlineData("remote-invalid")]
    [InlineData("degraded-cache")]
    [InlineData("inconsistent-allow")]
    public async Task ReturnedPolicyFailuresStayClosedOverHttp(string behavior)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var candidate = new WolfAuthGovernanceReturnedPolicyFixture(host, behavior, "v2");
        using var server = Server(host, candidate.Service);
        using var client = server.CreateClient();
        IWolfAuthGovernanceService remote = new WolfAuthRemoteGovernanceService(client, new() { Scope = _scope }, host.Policy, new Tokens());
        var result = await remote.SimulateAsync("admin", await candidate.RequestAsync());
        Assert.False(result.Succeeded);
        Assert.Null(result.Value);
        Assert.Equal("policy-error", result.Reason);
        Assert.False(Assert.Single((await host.Store.ReadLocalStateAsync()).RecentAudit).Succeeded);
    }

    private TestServer Server(WolfAuthGovernanceFixture host, IWolfAuthGovernanceService? governance = null) => new(new WebHostBuilder()
        .ConfigureServices(services =>
        {
            services.AddRouting();
            services.AddAuthentication("test").AddScheme<AuthenticationSchemeOptions, Authentication>("test", _ => { });
            services.AddAuthorization(options => options.AddPolicy("service", policy => policy.RequireAuthenticatedUser()));
            services.AddWolfAuth();
            services.AddSingleton(host.Policy);
            services.AddSingleton<IWolfAuthGovernanceService>(governance ?? host.Service);
            services.AddSingleton<IWolfAuthCurrentSubjectAccessor>(new Actor(host.Subject("admin")));
        })
        .Configure(app =>
        {
            app.UseRouting(); app.UseAuthentication(); app.UseAuthorization();
            app.UseEndpoints(endpoints =>
            {
                endpoints.MapWolfAuthRemoteGovernanceApi(_scope, "service");
                endpoints.MapWolfAuthGovernanceApi("service");
            });
        }));

    private sealed class Tokens : IWolfAuthRemoteServiceTokenProvider
    {
        public ValueTask<string?> GetBearerTokenAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<string?>("test-service");
    }
    private sealed class Actor(WolfAuthSubject subject) : IWolfAuthCurrentSubjectAccessor
    {
        public ValueTask<WolfAuthSubject?> GetCurrentSubjectAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult<WolfAuthSubject?>(subject);
    }
    private sealed class Authentication(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync() => Task.FromResult(
            Request.Headers.Authorization.ToString() == "Bearer test-service"
                ? AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(
                    new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "service")], Scheme.Name)), Scheme.Name))
                : AuthenticateResult.NoResult());
    }
}
