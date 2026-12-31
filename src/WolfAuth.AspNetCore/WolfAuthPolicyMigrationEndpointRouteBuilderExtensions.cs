using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace WolfAuth.AspNetCore;

/// <summary>Maps explicitly authenticated migration APIs without accepting host actors from client bodies.</summary>
public static class WolfAuthPolicyMigrationEndpointRouteBuilderExtensions
{
    /// <summary>Maps host migration capabilities through the mode-independent service and current subject accessor.</summary>
    public static RouteGroupBuilder MapWolfAuthPolicyMigrationApi(this IEndpointRouteBuilder endpoints,
        string authenticationPolicy, string prefix = "/wolfauth/migration")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(authenticationPolicy);
        var group = endpoints.MapGroup(prefix).RequireAuthorization(authenticationPolicy);
        group.MapGet("/", async Task<IResult> (IWolfAuthCurrentSubjectAccessor actors, IWolfAuthPolicyMigrationService service, CancellationToken token) =>
        {
            var actor = await actors.GetCurrentSubjectAsync(token);
            return actor is null ? Results.Unauthorized() : Results.Json(await service.ExportAsync(actor.SubjectId, token));
        });
        group.MapPost("/compare", async Task<IResult> (WolfAuthPolicyMigrationCompareRequest request,
            IWolfAuthCurrentSubjectAccessor actors, IWolfAuthPolicyMigrationService service, CancellationToken token) =>
        {
            var actor = await actors.GetCurrentSubjectAsync(token);
            return actor is null ? Results.Unauthorized() : Results.Json(await service.CompareAsync(actor.SubjectId, request.Package, request.Checks, token));
        });
        group.MapPost("/import", async Task<IResult> (WolfAuthPolicyMigrationImportRequest request,
            IWolfAuthCurrentSubjectAccessor actors, IWolfAuthPolicyMigrationService service, CancellationToken token) =>
        {
            var actor = await actors.GetCurrentSubjectAsync(token);
            return actor is null ? Results.Unauthorized() : Results.Json(await service.ImportAsync(actor.SubjectId, request.Package, request.ExpectedTargetStateStamp, token));
        });
        return group;
    }

    /// <summary>Maps authority routes protected by both trusted service authentication and fresh actor permissions.</summary>
    public static RouteGroupBuilder MapWolfAuthRemotePolicyMigrationApi(this IEndpointRouteBuilder endpoints,
        WolfAuthRemoteScope scope, string servicePolicy, string prefix = "/wolfauth/v1/migration")
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentException.ThrowIfNullOrWhiteSpace(scope.TenantKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(scope.EnvironmentKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(servicePolicy);
        var group = endpoints.MapGroup(prefix).RequireAuthorization(servicePolicy);
        group.MapPost("/{operation}", async Task<IResult> (string operation, WolfAuthRemotePolicyMigrationRequest request,
            WolfAuthOptions options, WolfAuthAuditContext context, IWolfAuthPolicyMigrationService service, CancellationToken token) =>
        {
            if (request.Scope != scope) return Results.StatusCode(StatusCodes.Status403Forbidden);
            if (string.IsNullOrWhiteSpace(options.PolicyVersion) || request.ExpectedPolicyVersion != options.PolicyVersion)
                return Results.Conflict();
            if (string.IsNullOrWhiteSpace(request.ActorSubjectId.Value) || request.Checks is null) return Results.BadRequest();
            return operation switch
            {
                "export" when request.Package is null && request.Checks.Count == 0 && request.ExpectedTargetStateStamp is null =>
                    Response(scope, request, operation, context, await service.ExportAsync(request.ActorSubjectId, token)),
                "compare" when request.Package is not null && request.Checks.Count > 0 && request.ExpectedTargetStateStamp is null =>
                    Response(scope, request, operation, context, await service.CompareAsync(request.ActorSubjectId, request.Package, request.Checks, token)),
                "import" when request.Package is not null && request.Checks.Count == 0 && !string.IsNullOrWhiteSpace(request.ExpectedTargetStateStamp) =>
                    Response(scope, request, operation, context, await service.ImportAsync(request.ActorSubjectId, request.Package, request.ExpectedTargetStateStamp, token)),
                _ => Results.BadRequest()
            };
        });
        return group;
    }

    private static IResult Response<T>(WolfAuthRemoteScope scope, WolfAuthRemotePolicyMigrationRequest request,
        string operation, WolfAuthAuditContext context, WolfAuthGovernanceResult<T> result) => Results.Json(
        new WolfAuthRemotePolicyMigrationResponse<T> { Scope = scope, ActorSubjectId = request.ActorSubjectId,
            Operation = operation, CorrelationId = context.CorrelationId, Result = result });
}
