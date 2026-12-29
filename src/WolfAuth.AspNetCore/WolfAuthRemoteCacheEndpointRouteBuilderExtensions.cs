using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace WolfAuth.AspNetCore;

/// <summary>
/// Maps protected visibility for one service's remote decision cache.
/// </summary>
public static class WolfAuthRemoteCacheEndpointRouteBuilderExtensions
{
    /// <summary>
    /// Maps the cache's policy version, conflict and expiry status.
    /// </summary>
    /// <param name="endpoints">The endpoint route builder.</param>
    /// <param name="scope">The service's fixed tenant and environment.</param>
    /// <param name="operatorPolicy">The host policy for viewing cache state.</param>
    /// <param name="prefix">The route prefix.</param>
    /// <returns>The protected route group.</returns>
    public static RouteGroupBuilder MapWolfAuthRemoteCacheStatusApi(
        this IEndpointRouteBuilder endpoints,
        WolfAuthRemoteScope scope,
        string operatorPolicy,
        string prefix = "/wolfauth/remote-cache")
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentException.ThrowIfNullOrWhiteSpace(operatorPolicy);

        var group = endpoints.MapGroup(prefix).RequireAuthorization(operatorPolicy);
        group.MapGet("/", (HttpContext context, WolfAuthRemoteDecisionCache cache) =>
        {
            var status = cache.GetStatus(scope);
            if (context.Request.Headers.Accept.ToString().Contains(
                    "text/html", StringComparison.OrdinalIgnoreCase))
            {
                var tenant = HtmlEncoder.Default.Encode(scope.TenantKey);
                var environment = HtmlEncoder.Default.Encode(scope.EnvironmentKey);
                var version = HtmlEncoder.Default.Encode(status.PolicyVersion ?? "unknown");
                var conflict = status.VersionConflict ? "conflict" : "current";
                return Results.Content($"<!doctype html><html lang=\"en\"><title>WolfAuth cache</title>" +
                    $"<h1>WolfAuth remote cache</h1><p>Tenant: {tenant}</p>" +
                    $"<p>Environment: {environment}</p><p>Policy version: {version}</p>" +
                    $"<p>State: {conflict}</p><p>Entries: {status.EntryCount}</p></html>",
                    "text/html");
            }

            return Results.Json(status);
        }).WithName("WolfAuthRemoteCacheStatus");
        return group;
    }
}
