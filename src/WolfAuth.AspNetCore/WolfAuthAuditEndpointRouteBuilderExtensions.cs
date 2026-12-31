using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace WolfAuth.AspNetCore;

/// <summary>Maps explicit authenticated audit capabilities for host actors and trusted remote services.</summary>
public static class WolfAuthAuditEndpointRouteBuilderExtensions
{
    /// <summary>Maps a host query whose actor comes only from the authenticated subject accessor.</summary>
    public static RouteGroupBuilder MapWolfAuthCorrelatedAuditApi(this IEndpointRouteBuilder endpoints,
        string authenticationPolicy, string prefix = "/wolfauth/audit")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(authenticationPolicy);
        var group = endpoints.MapGroup(prefix).RequireAuthorization(authenticationPolicy);
        group.MapPost("/query", async Task<IResult> (WolfAuthAuditQuery query, IWolfAuthCurrentSubjectAccessor actors,
            IWolfAuthCorrelatedAuditService service, CancellationToken token) =>
        {
            var actor = await actors.GetCurrentSubjectAsync(token);
            return actor is null ? Results.Unauthorized() : Results.Json(await service.ReadAsync(actor.SubjectId, query, token));
        });
        return group;
    }

    /// <summary>Maps a scoped authority query that also requires fresh actor authorization inside the service.</summary>
    public static RouteGroupBuilder MapWolfAuthRemoteCorrelatedAuditApi(this IEndpointRouteBuilder endpoints,
        WolfAuthRemoteScope scope, string servicePolicy, string prefix = "/wolfauth/v1/audit")
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentException.ThrowIfNullOrWhiteSpace(scope.TenantKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(scope.EnvironmentKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(servicePolicy);
        var group = endpoints.MapGroup(prefix).RequireAuthorization(servicePolicy);
        group.MapPost("/query", async Task<IResult> (WolfAuthRemoteAuditRequest request, WolfAuthOptions options,
            IWolfAuthCorrelatedAuditService service, CancellationToken token) =>
        {
            if (request.Scope != scope) return Results.StatusCode(StatusCodes.Status403Forbidden);
            if (string.IsNullOrWhiteSpace(options.PolicyVersion) || request.ExpectedPolicyVersion != options.PolicyVersion)
                return Results.Conflict();
            if (request.Query is null) return Results.BadRequest();
            return Results.Json(new WolfAuthRemoteAuditResponse { Scope = scope, ActorSubjectId = request.ActorSubjectId,
                CorrelationId = request.Query.CorrelationId, Result = await service.ReadAsync(request.ActorSubjectId, request.Query, token) });
        });
        return group;
    }
}
