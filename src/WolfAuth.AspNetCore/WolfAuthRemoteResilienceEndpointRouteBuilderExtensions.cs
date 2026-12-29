using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace WolfAuth.AspNetCore;

/// <summary>
/// Maps protected visibility for remote decision failure handling.
/// </summary>
public static class WolfAuthRemoteResilienceEndpointRouteBuilderExtensions
{
    /// <summary>
    /// Maps circuit state and explicit permission and policy fallback settings.
    /// </summary>
    /// <param name="endpoints">The endpoint route builder.</param>
    /// <param name="operatorPolicy">The host policy for viewing resilience state.</param>
    /// <param name="prefix">The route prefix.</param>
    /// <returns>The protected route group.</returns>
    public static RouteGroupBuilder MapWolfAuthRemoteResilienceStatusApi(
        this IEndpointRouteBuilder endpoints,
        string operatorPolicy,
        string prefix = "/wolfauth/remote-resilience")
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(operatorPolicy);
        var group = endpoints.MapGroup(prefix).RequireAuthorization(operatorPolicy);
        group.MapGet("/", (HttpContext context, WolfAuthRemoteClientOptions options,
            WolfAuthRemoteCircuitBreaker circuit) =>
        {
            var status = circuit.GetStatus();
            if (context.Request.Headers.Accept.ToString().Contains(
                    "text/html", StringComparison.OrdinalIgnoreCase))
            {
                var tenant = HtmlEncoder.Default.Encode(options.Scope.TenantKey);
                var environment = HtmlEncoder.Default.Encode(options.Scope.EnvironmentKey);
                return Results.Content($"<!doctype html><html lang=\"en\"><title>WolfAuth resilience</title>" +
                    $"<h1>WolfAuth remote resilience</h1><p>Tenant: {tenant}</p>" +
                    $"<p>Environment: {environment}</p><p>Circuit: {status.State}</p>" +
                    $"<p>Permission fallback: {options.PermissionDegradedPolicy}</p>" +
                    $"<p>Policy fallback: {options.PolicyDegradedPolicy}</p></html>", "text/html");
            }

            return Results.Json(new
            {
                scope = options.Scope,
                circuit = status,
                decisionTimeout = options.DecisionTimeout,
                permissionDegradedPolicy = options.PermissionDegradedPolicy.ToString(),
                policyDegradedPolicy = options.PolicyDegradedPolicy.ToString()
            });
        }).WithName("WolfAuthRemoteResilienceStatus");
        return group;
    }
}
