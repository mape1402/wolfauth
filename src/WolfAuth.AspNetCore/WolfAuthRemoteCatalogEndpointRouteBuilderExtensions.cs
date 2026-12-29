using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace WolfAuth.AspNetCore;

/// <summary>
/// Maps read and proposal endpoints for the authoritative remote policy catalog.
/// </summary>
public static class WolfAuthRemoteCatalogEndpointRouteBuilderExtensions
{
    /// <summary>
    /// Maps a protected catalog and review history over a host-owned durable store.
    /// </summary>
    /// <param name="endpoints">The endpoint route builder.</param>
    /// <param name="scope">The tenant and environment served by the host.</param>
    /// <param name="servicePolicy">The host's service authentication policy.</param>
    /// <param name="administrationPolicy">The host's catalog administration policy.</param>
    /// <param name="prefix">The route prefix used by remote clients.</param>
    /// <returns>The protected route group.</returns>
    public static RouteGroupBuilder MapWolfAuthRemoteCatalogApi(
        this IEndpointRouteBuilder endpoints,
        WolfAuthRemoteScope scope,
        string servicePolicy,
        string administrationPolicy,
        string prefix = "/wolfauth")
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentException.ThrowIfNullOrWhiteSpace(scope.TenantKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(scope.EnvironmentKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(servicePolicy);
        ArgumentException.ThrowIfNullOrWhiteSpace(administrationPolicy);

        var group = endpoints.MapGroup(prefix).RequireAuthorization(servicePolicy);
        group.MapGet("/v1/catalog", async Task<IResult> (
            HttpContext context,
            IWolfAuthRemoteCatalogStore store,
            CancellationToken cancellationToken) =>
        {
            var snapshot = await store.GetCurrentAsync(scope, cancellationToken);
            if (snapshot is null) return Results.NotFound();
            if (snapshot.Scope != scope || string.IsNullOrWhiteSpace(snapshot.PolicyVersion))
                return Results.StatusCode(StatusCodes.Status502BadGateway);

            if (context.Request.Headers.Accept.Any(value =>
                    value?.Contains("text/html", StringComparison.OrdinalIgnoreCase) == true))
            {
                var tenant = HtmlEncoder.Default.Encode(scope.TenantKey);
                var environment = HtmlEncoder.Default.Encode(scope.EnvironmentKey);
                var version = HtmlEncoder.Default.Encode(snapshot.PolicyVersion);
                return Results.Content($"<!doctype html><html lang=\"en\"><title>WolfAuth catalog</title>" +
                    $"<h1>WolfAuth catalog</h1><p>Tenant: {tenant}</p>" +
                    $"<p>Environment: {environment}</p><p>Version: {version}</p>" +
                    $"<p>Permissions: {snapshot.Permissions.Count}; Roles: {snapshot.Roles.Count}; " +
                    $"Policies: {snapshot.Policies.Count}</p></html>", "text/html");
            }

            return Results.Json(snapshot);
        }).WithName("WolfAuthRemoteGetCatalog");

        var admin = group.MapGroup("/v1/catalog/changes").RequireAuthorization(administrationPolicy);
        admin.MapGet("/", async Task<IResult> (
            IWolfAuthRemoteCatalogStore store,
            CancellationToken cancellationToken) =>
        {
            var history = await store.GetChangeHistoryAsync(scope, cancellationToken);
            return history is not null && history.All(change => IsValidRecord(change, scope))
                ? Results.Json(history)
                : Results.StatusCode(StatusCodes.Status502BadGateway);
        }).WithName("WolfAuthRemoteGetCatalogHistory");

        admin.MapPost("/", async Task<IResult> (
            WolfAuthRemoteCatalogChangeRequest request,
            IWolfAuthRemoteCatalogStore store,
            CancellationToken cancellationToken) =>
        {
            if (request.Scope != scope) return Results.StatusCode(StatusCodes.Status403Forbidden);
            if (string.IsNullOrWhiteSpace(request.ActorSubjectId.Value) ||
                string.IsNullOrWhiteSpace(request.ExpectedPolicyVersion) ||
                string.IsNullOrWhiteSpace(request.Reason)) return Results.BadRequest();

            var record = await store.StageChangeAsync(request, cancellationToken);
            if (record is null) return Results.Conflict();
            return IsValidRecord(record, scope) &&
                record.ActorSubjectId == request.ActorSubjectId &&
                record.Reason == request.Reason &&
                record.BasePolicyVersion == request.ExpectedPolicyVersion
                ? Results.Json(record)
                : Results.StatusCode(StatusCodes.Status502BadGateway);
        }).WithName("WolfAuthRemoteStageCatalogChange");

        return group;
    }

    private static bool IsValidRecord(
        WolfAuthRemoteCatalogChangeRecord? record, WolfAuthRemoteScope scope) =>
        record is not null && record.Scope == scope &&
        !string.IsNullOrWhiteSpace(record.ChangeId) &&
        !string.IsNullOrWhiteSpace(record.ActorSubjectId.Value) &&
        !string.IsNullOrWhiteSpace(record.Reason) &&
        !string.IsNullOrWhiteSpace(record.BasePolicyVersion) &&
        !string.IsNullOrWhiteSpace(record.ProposedPolicyVersion) &&
        record.RecordedAt != default &&
        record.ProposedCatalog is not null &&
        record.ProposedCatalog.Scope == scope &&
        record.ProposedCatalog.PolicyVersion == record.ProposedPolicyVersion;
}
