using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace WolfAuth.AspNetCore;

/// <summary>Accepts scoped actor delegation only through a host-defined trusted service policy.</summary>
public static class WolfAuthRemoteGovernanceEndpointRouteBuilderExtensions
{
    /// <summary>Maps remote authority routes backed by local governance, never by a proxy back to themselves.</summary>
    public static RouteGroupBuilder MapWolfAuthRemoteGovernanceApi(this IEndpointRouteBuilder endpoints,
        WolfAuthRemoteScope scope, string servicePolicy, string prefix = "/wolfauth/v1/governance")
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentException.ThrowIfNullOrWhiteSpace(scope.TenantKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(scope.EnvironmentKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(servicePolicy);
        var group = endpoints.MapGroup(prefix).RequireAuthorization(servicePolicy);
        group.MapPost("/{operation}", async Task<IResult> (string operation, WolfAuthRemoteGovernanceRequest request,
            WolfAuthOptions options, IWolfAuthGovernanceService service, CancellationToken token) =>
        {
            if (request.Scope != scope) return Results.StatusCode(StatusCodes.Status403Forbidden);
            if (string.IsNullOrWhiteSpace(request.ActorSubjectId.Value) ||
                string.IsNullOrWhiteSpace(options.PolicyVersion) || request.ExpectedPolicyVersion != options.PolicyVersion)
                return Results.Conflict();
            return operation switch
            {
                "snapshot" when request.Change is null && request.Simulation is null => Results.Json(
                    new WolfAuthRemoteGovernanceResponse<WolfAuthGovernanceSnapshot> { Scope = scope,
                        ActorSubjectId = request.ActorSubjectId, Operation = operation,
                        Result = await service.GetSnapshotAsync(request.ActorSubjectId, token) }),
                "change" when request.Change is not null && request.Simulation is null => Results.Json(
                    new WolfAuthRemoteGovernanceResponse<bool> { Scope = scope,
                        ActorSubjectId = request.ActorSubjectId, Operation = operation,
                        Result = await service.ApplyAsync(request.ActorSubjectId, request.Change, token) }),
                "simulate" when request.Simulation is not null && request.Change is null => Results.Json(
                    new WolfAuthRemoteGovernanceResponse<WolfAuthGovernanceSimulation> { Scope = scope,
                        ActorSubjectId = request.ActorSubjectId, Operation = operation,
                        Result = await service.SimulateAsync(request.ActorSubjectId, request.Simulation, token) }),
                _ => Results.BadRequest()
            };
        });
        return group;
    }
}
