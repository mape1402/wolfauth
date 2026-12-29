using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

namespace WolfAuth.AspNetCore;

/// <summary>
/// Provides minimal API endpoint helpers for WolfAuth administration.
/// </summary>
public static class WolfAuthEndpointRouteBuilderExtensions
{
    /// <summary>
    /// Maps WolfAuth administration endpoints.
    /// </summary>
    /// <param name="endpoints">The endpoint route builder.</param>
    /// <param name="prefix">The route prefix.</param>
    /// <returns>The created route group.</returns>
    public static RouteGroupBuilder MapWolfAuthAdminApi(
        this IEndpointRouteBuilder endpoints,
        string prefix = "/wolfauth")
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        var group = endpoints.MapGroup(prefix);

        group.MapGet(
                "/subjects/{subjectId}/effective-access",
                (string subjectId, IWolfAuthAdminEndpointHandler handler, CancellationToken cancellationToken) =>
                    handler.GetEffectiveAccessAsync(subjectId, cancellationToken))
            .WithName("WolfAuthGetEffectiveAccess");
        group.MapPost(
                "/assignments/validate",
                (WolfAuthAssignment assignment, IWolfAuthAdminEndpointHandler handler, CancellationToken cancellationToken) =>
                    handler.ValidateAssignmentAsync(assignment, cancellationToken))
            .WithName("WolfAuthValidateAssignment");
        group.MapPost(
                "/assignments",
                (WolfAuthAssignmentRequest request, IWolfAuthAdminEndpointHandler handler, CancellationToken cancellationToken) =>
                    handler.UpsertAssignmentAsync(request, cancellationToken))
            .WithName("WolfAuthUpsertAssignment");
        group.MapDelete(
                "/assignments/{assignmentId}",
                (string assignmentId, IWolfAuthAdminEndpointHandler handler, CancellationToken cancellationToken) =>
                    handler.RemoveAssignmentAsync(assignmentId, cancellationToken))
            .WithName("WolfAuthRemoveAssignment");

        return group;
    }

    /// <summary>
    /// Maps a read-only local-state API and HTML page behind a host admin policy.
    /// </summary>
    /// <param name="endpoints">The endpoint route builder.</param>
    /// <param name="adminPolicy">The host-defined authorization policy for viewing local state.</param>
    /// <param name="prefix">The route prefix.</param>
    /// <returns>The protected route group.</returns>
    public static RouteGroupBuilder MapWolfAuthLocalStateApi(
        this IEndpointRouteBuilder endpoints,
        string adminPolicy,
        string prefix = "/wolfauth/local-state")
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(adminPolicy);

        var group = endpoints.MapGroup(prefix).RequireAuthorization(adminPolicy);
        group.MapGet("/", async (
                HttpContext context,
                [FromServices] IWolfAuthLocalStateReader reader,
                WolfAuthLocalStatePageRenderer renderer,
                CancellationToken cancellationToken) =>
            {
                var snapshot = await reader.ReadLocalStateAsync(cancellationToken);
                return context.Request.Headers.Accept.Any(value =>
                    value?.Contains("text/html", StringComparison.OrdinalIgnoreCase) == true)
                    ? Results.Content(renderer.Render(snapshot), "text/html")
                    : Results.Json(snapshot);
            })
            .WithName("WolfAuthGetLocalState");
        return group;
    }

    /// <summary>
    /// Maps an authenticated resource decision API with explicit denial reasons.
    /// </summary>
    /// <param name="endpoints">The endpoint route builder.</param>
    /// <param name="prefix">The route prefix.</param>
    /// <returns>The authenticated route group.</returns>
    public static RouteGroupBuilder MapWolfAuthResourceDecisionApi(
        this IEndpointRouteBuilder endpoints,
        string prefix = "/wolfauth/resource-decisions")
    {
        ArgumentNullException.ThrowIfNull(endpoints);

        var group = endpoints.MapGroup(prefix).RequireAuthorization();
        group.MapPost("/", async (
                WolfAuthResourceDecisionRequest request,
                IWolfAuthCurrentSubjectAccessor subjects,
                IWolfAuthEvaluator evaluator,
                IWolfAuthUnitOfWork unitOfWork,
                WolfAuthOptions options,
                CancellationToken cancellationToken) =>
            {
                if (string.IsNullOrWhiteSpace(options.PolicyVersion))
                {
                    throw new InvalidOperationException("The host must configure a WolfAuth policy version.");
                }

                var subject = await subjects.GetCurrentSubjectAsync(cancellationToken);
                if (subject is null)
                {
                    return Results.Forbid();
                }

                var context = WolfAuthEvaluationContext.ForPermission(
                    subject, request.PermissionKey, request.ScopeKey,
                    new WolfAuthResourceReference { ResourceKey = request.ResourceKey })
                    with { PolicyVersion = options.PolicyVersion };
                var result = await evaluator.CanAsync(context, cancellationToken);
                await unitOfWork.CommitAsync(cancellationToken);
                return Results.Json(result, statusCode: result.IsAllowed
                    ? StatusCodes.Status200OK
                    : StatusCodes.Status403Forbidden);
            })
            .WithName("WolfAuthEvaluateResourceDecision");
        return group;
    }
}
