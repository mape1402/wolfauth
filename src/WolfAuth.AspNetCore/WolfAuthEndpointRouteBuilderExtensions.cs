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
    /// <param name="adminPolicy">The host-defined administrator policy.</param>
    /// <param name="prefix">The route prefix.</param>
    /// <returns>The created route group.</returns>
    public static RouteGroupBuilder MapWolfAuthAdminApi(
        this IEndpointRouteBuilder endpoints,
        string adminPolicy,
        string prefix = "/wolfauth")
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(adminPolicy);

        var group = endpoints.MapGroup(prefix)
            .RequireAuthorization(adminPolicy)
            .WithTags("WolfAuth Administration");

        group.MapGet(
                "/subjects/{subjectId}/assignments",
                (string subjectId, IWolfAuthAdminEndpointHandler handler, CancellationToken cancellationToken) =>
                    handler.GetSubjectAssignmentsAsync(subjectId, cancellationToken))
            .WithName("WolfAuthGetSubjectAssignments")
            .WithSummary("List a subject's direct role and permission assignments")
            .Produces<IReadOnlyList<WolfAuthAssignment>>()
            .Produces(StatusCodes.Status404NotFound);

        group.MapGet(
                "/subjects/{subjectId}/effective-access",
                (string subjectId, IWolfAuthAdminEndpointHandler handler, CancellationToken cancellationToken) =>
                    handler.GetEffectiveAccessAsync(subjectId, cancellationToken))
            .WithName("WolfAuthGetEffectiveAccess")
            .WithSummary("Inspect a subject's effective access")
            .Produces<WolfAuthEffectiveAccess>()
            .Produces(StatusCodes.Status404NotFound);
        group.MapPost(
                "/assignments/validate",
                (WolfAuthAssignment assignment, IWolfAuthAdminEndpointHandler handler, CancellationToken cancellationToken) =>
                    handler.ValidateAssignmentAsync(assignment, cancellationToken))
            .WithName("WolfAuthValidateAssignment")
            .WithSummary("Validate an assignment without saving it")
            .Produces<WolfAuthAssignmentValidationResult>()
            .Produces<WolfAuthAssignmentValidationResult>(StatusCodes.Status400BadRequest);
        group.MapPost(
                "/assignments",
                async (WolfAuthAssignmentRequest request, IWolfAuthAdminEndpointHandler handler,
                    IWolfAuthCurrentSubjectAccessor subjects, CancellationToken cancellationToken) =>
                {
                    var actor = await subjects.GetCurrentSubjectAsync(cancellationToken);
                    return actor is null
                        ? Results.Forbid()
                        : await handler.UpsertAssignmentAsync(
                            request with { ActorSubjectId = actor.SubjectId }, cancellationToken);
                })
            .WithName("WolfAuthUpsertAssignment")
            .WithSummary("Create or replace a role or permission assignment")
            .Produces<WolfAuthAssignmentOperationResult>()
            .Produces<WolfAuthAssignmentOperationResult>(StatusCodes.Status400BadRequest)
            .Produces(StatusCodes.Status403Forbidden);
        group.MapDelete(
                "/assignments/{assignmentId}",
                async (string assignmentId, IWolfAuthAdminEndpointHandler handler,
                    IWolfAuthCurrentSubjectAccessor subjects, CancellationToken cancellationToken) =>
                {
                    var actor = await subjects.GetCurrentSubjectAsync(cancellationToken);
                    return actor is null
                        ? Results.Forbid()
                        : await handler.RemoveAssignmentAsync(assignmentId, actor.SubjectId, cancellationToken);
                })
            .WithName("WolfAuthRemoveAssignment")
            .WithSummary("Revoke an assignment")
            .Produces(StatusCodes.Status204NoContent)
            .Produces(StatusCodes.Status404NotFound)
            .Produces(StatusCodes.Status403Forbidden);

        group.MapGet(
                "/audit/assignments",
                async (IWolfAuthAuditStore audit, CancellationToken cancellationToken) =>
                {
                    var records = await audit.GetRecentAsync(cancellationToken: cancellationToken);
                    return Results.Ok(records.Where(record =>
                        record.Action is WolfAuthAuditAction.AssignmentUpserted or
                            WolfAuthAuditAction.AssignmentRemoved));
                })
            .WithName("WolfAuthGetAssignmentAudit")
            .WithSummary("List recent assignment change audit records")
            .Produces<IReadOnlyList<WolfAuthAuditRecord>>();

        group.MapGet(
                "/audit/identity",
                async (int? take, IWolfAuthIdentityAuditService audit, CancellationToken cancellationToken) =>
                {
                    if (take is < 1 or > 100)
                    {
                        return Results.BadRequest("take must be between 1 and 100.");
                    }

                    return Results.Ok(await audit.GetRecentAsync(take ?? 100, cancellationToken));
                })
            .WithName("WolfAuthGetIdentityAudit")
            .WithSummary("Query and export recent identity and permission-change audit records")
            .Produces<IReadOnlyList<WolfAuthAuditRecord>>()
            .Produces(StatusCodes.Status400BadRequest);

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
