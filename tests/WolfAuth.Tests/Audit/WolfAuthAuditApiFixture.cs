using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using WolfAuth.AspNetCore;
using WolfAuth.Tests.Governance;

namespace WolfAuth.Tests.Audit;

/// <summary>Hosts actual local and remote audit APIs with independent transport and actor authorization.</summary>
internal sealed class WolfAuthAuditApiFixture : IDisposable
{
    public WolfAuthRemoteScope Scope { get; } = new() { TenantKey = "tenant", EnvironmentKey = "qa" };
    public TestServer Server { get; }

    public WolfAuthAuditApiFixture(WolfAuthGovernanceFixture host, string? actor = "admin")
    {
        Server = new(new WebHostBuilder().ConfigureServices(services =>
        {
            services.AddRouting();
            services.AddAuthentication("test").AddScheme<AuthenticationSchemeOptions, Authentication>("test", _ => { });
            services.AddAuthorization(options => options.AddPolicy("service", policy => policy.RequireAuthenticatedUser()));
            services.AddWolfAuth().AddWolfAuthCorrelatedAudit().AddWolfAuthPolicyMigration(Scope);
            services.AddSingleton(host.Policy);
            services.AddSingleton<IWolfAuthSubjectStore>(host.Store);
            services.AddSingleton<IWolfAuthAuditStore>(host.Store);
            services.AddSingleton<IWolfAuthPolicyMigrationStore>(host.Store);
            services.AddSingleton<IWolfAuthPermissionRegistry>(host.Registry);
            services.AddSingleton<IWolfAuthEvaluator>(new WolfAuthEvaluator(host.Registry,
                new WolfAuthEffectiveAccessResolver(host.Store, host.Registry, host.Policy), host.Policy));
            services.AddSingleton<IWolfAuthCurrentSubjectAccessor>(new Actor(actor is null ? null : host.Subject(actor)));
        }).Configure(app =>
        {
            app.UseRouting(); app.UseAuthentication(); app.UseAuthorization();
            app.UseEndpoints(endpoints =>
            {
                endpoints.MapWolfAuthCorrelatedAuditApi("service");
                endpoints.MapWolfAuthRemoteCorrelatedAuditApi(Scope, "service");
                endpoints.MapWolfAuthPolicyMigrationApi("service");
                endpoints.MapWolfAuthRemotePolicyMigrationApi(Scope, "service");
            });
        }));
    }

    public void Dispose() => Server.Dispose();

    internal sealed class Tokens : IWolfAuthRemoteServiceTokenProvider
    {
        public ValueTask<string?> GetBearerTokenAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult<string?>("fixture-service");
    }

    private sealed class Actor(WolfAuthSubject? subject) : IWolfAuthCurrentSubjectAccessor
    {
        public ValueTask<WolfAuthSubject?> GetCurrentSubjectAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult(subject);
    }

    private sealed class Authentication(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync() => Task.FromResult(
            Request.Headers.Authorization.ToString() == "Bearer fixture-service"
                ? AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(new ClaimsIdentity(
                    [new Claim(ClaimTypes.NameIdentifier, "service")], Scheme.Name)), Scheme.Name)) : AuthenticateResult.NoResult());
    }
}
