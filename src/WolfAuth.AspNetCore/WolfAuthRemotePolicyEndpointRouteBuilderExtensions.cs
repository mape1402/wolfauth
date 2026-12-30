using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace WolfAuth.AspNetCore;

/// <summary>
/// Maps the version-one policy service contract behind host-owned service policies.
/// </summary>
public static class WolfAuthRemotePolicyEndpointRouteBuilderExtensions
{
    /// <summary>
    /// Maps scoped decision, access and administration endpoints for one policy host scope.
    /// </summary>
    /// <param name="endpoints">The endpoint route builder.</param>
    /// <param name="scope">The tenant and environment served by this route group.</param>
    /// <param name="servicePolicy">The host policy authenticating service callers.</param>
    /// <param name="administrationPolicy">The host policy authorizing assignment changes.</param>
    /// <param name="prefix">The route prefix used by remote clients.</param>
    /// <returns>The protected route group.</returns>
    public static RouteGroupBuilder MapWolfAuthRemotePolicyApi(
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
        group.MapGet("/v1", (HttpContext context) =>
        {
            if (context.Request.Headers.Accept.Any(value =>
                    value?.Contains("text/html", StringComparison.OrdinalIgnoreCase) == true))
            {
                var tenant = HtmlEncoder.Default.Encode(scope.TenantKey);
                var environment = HtmlEncoder.Default.Encode(scope.EnvironmentKey);
                return Results.Content($"<!doctype html><html lang=\"en\"><title>WolfAuth policy service</title>" +
                    $"<h1>WolfAuth policy service v1</h1><p>Tenant: {tenant}</p>" +
                    $"<p>Environment: {environment}</p></html>", "text/html");
            }

            return Results.Json(new { version = "v1", scope });
        }).WithName("WolfAuthRemotePolicyInfo");

        group.MapPost("/v1/decisions", async Task<IResult> (
            WolfAuthRemoteDecisionRequest request,
            IWolfAuthRemotePolicyStore store,
            CancellationToken cancellationToken) =>
        {
            if (!MatchesScope(request.Scope, scope)) return Results.StatusCode(StatusCodes.Status403Forbidden);
            if (request.Subject is null || string.IsNullOrWhiteSpace(request.Subject.SubjectId.Value) ||
                !Enum.IsDefined(request.Kind) ||
                request.Kind == WolfAuthEvaluationKind.Permission && request.PermissionKey is null ||
                request.Kind == WolfAuthEvaluationKind.Policy && request.PolicyKey is null)
            {
                return Results.BadRequest();
            }

            var response = await store.EvaluateAsync(request, cancellationToken);
            var result = response?.Result;
            if (response is null || !MatchesScope(response.Scope, scope) ||
                response.SubjectId != request.Subject.SubjectId ||
                string.IsNullOrWhiteSpace(response.PolicyVersion) || result is null ||
                !Enum.IsDefined(result.Reason) ||
                result.IsAllowed != ((int)result.Reason < 100) ||
                result.ScopeKey != request.ScopeKey ||
                result.PermissionKey != request.PermissionKey ||
                result.PolicyKey != request.PolicyKey ||
                result.PolicyVersion is not null && result.PolicyVersion != response.PolicyVersion)
            {
                return Results.StatusCode(StatusCodes.Status502BadGateway);
            }

            return Results.Json(response);
        }).WithName("WolfAuthRemoteEvaluateDecision");

        group.MapPost("/v1/effective-access", async Task<IResult> (
            WolfAuthRemoteAccessRequest request,
            IWolfAuthRemotePolicyStore store,
            CancellationToken cancellationToken) =>
        {
            if (!MatchesScope(request.Scope, scope)) return Results.StatusCode(StatusCodes.Status403Forbidden);
            if (request.Subject is null || string.IsNullOrWhiteSpace(request.Subject.SubjectId.Value))
                return Results.BadRequest();

            var response = await store.GetEffectiveAccessAsync(request, cancellationToken);
            return response is not null && MatchesScope(response.Scope, scope) &&
                response.Access?.Subject.SubjectId == request.Subject.SubjectId
                ? Results.Json(response)
                : Results.StatusCode(StatusCodes.Status502BadGateway);
        }).WithName("WolfAuthRemoteGetEffectiveAccess");

        var admin = group.MapGroup("/v1/admin").RequireAuthorization(administrationPolicy);
        admin.MapPost("/assignments/query", async Task<IResult> (
            WolfAuthRemoteAssignmentsRequest request,
            IWolfAuthRemotePolicyStore store,
            CancellationToken cancellationToken) =>
        {
            if (!MatchesScope(request.Scope, scope)) return Results.StatusCode(StatusCodes.Status403Forbidden);
            if (string.IsNullOrWhiteSpace(request.SubjectId.Value)) return Results.BadRequest();
            var response = await store.GetSubjectAssignmentsAsync(request, cancellationToken);
            return response is not null && response.Matches(scope, request.SubjectId)
                ? Results.Json(response) : Results.StatusCode(StatusCodes.Status502BadGateway);
        }).WithName("WolfAuthRemoteGetSubjectAssignments");

        admin.MapPost("/assignments", async Task<IResult> (
            WolfAuthRemoteAssignmentRequest request,
            IWolfAuthRemotePolicyStore store,
            CancellationToken cancellationToken) =>
        {
            if (!MatchesScope(request.Scope, scope)) return Results.StatusCode(StatusCodes.Status403Forbidden);
            if (string.IsNullOrWhiteSpace(request.ActorSubjectId.Value) || request.Assignment is null)
                return Results.BadRequest();

            var response = await store.UpsertAssignmentAsync(request, cancellationToken);
            return response is not null && MatchesScope(response.Scope, scope) &&
                response.ActorSubjectId == request.ActorSubjectId && response.Result is not null &&
                (!response.Result.Succeeded ||
                 response.Result.Assignment?.AssignmentId == request.Assignment.AssignmentId)
                ? Results.Json(response)
                : Results.StatusCode(StatusCodes.Status502BadGateway);
        }).WithName("WolfAuthRemoteUpsertAssignment");

        admin.MapPost("/assignments/remove", async Task<IResult> (
            WolfAuthRemoteRemovalRequest request,
            IWolfAuthRemotePolicyStore store,
            CancellationToken cancellationToken) =>
        {
            if (!MatchesScope(request.Scope, scope)) return Results.StatusCode(StatusCodes.Status403Forbidden);
            if (string.IsNullOrWhiteSpace(request.ActorSubjectId.Value) ||
                string.IsNullOrWhiteSpace(request.AssignmentId)) return Results.BadRequest();

            var response = await store.RemoveAssignmentAsync(request, cancellationToken);
            return response is not null && MatchesScope(response.Scope, scope) &&
                response.ActorSubjectId == request.ActorSubjectId &&
                response.AssignmentId == request.AssignmentId
                ? Results.Json(response)
                : Results.StatusCode(StatusCodes.Status502BadGateway);
        }).WithName("WolfAuthRemoteRemoveAssignment");

        return group;
    }

    private static bool MatchesScope(WolfAuthRemoteScope? actual, WolfAuthRemoteScope expected) =>
        actual == expected;
}
