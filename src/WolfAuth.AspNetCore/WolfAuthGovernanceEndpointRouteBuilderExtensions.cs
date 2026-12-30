using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace WolfAuth.AspNetCore;

/// <summary>Maps governance API capabilities using the authenticated current actor in either mode.</summary>
public static class WolfAuthGovernanceEndpointRouteBuilderExtensions
{
    /// <summary>Maps authenticated host APIs; request bodies cannot supply the current actor or privileges.</summary>
    public static RouteGroupBuilder MapWolfAuthGovernanceApi(this IEndpointRouteBuilder endpoints,
        string authenticationPolicy, string prefix = "/wolfauth/governance")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(authenticationPolicy);
        var group = endpoints.MapGroup(prefix).RequireAuthorization(authenticationPolicy);
        group.MapGet("/", async (IWolfAuthCurrentSubjectAccessor actors, IWolfAuthGovernanceService service, CancellationToken token) =>
        {
            var actor = await actors.GetCurrentSubjectAsync(token);
            return actor is null ? Results.Unauthorized() : Results.Json(await service.GetSnapshotAsync(actor.SubjectId, token));
        });
        group.MapPost("/change", async (WolfAuthGovernanceChange change, IWolfAuthCurrentSubjectAccessor actors,
            IWolfAuthGovernanceService service, CancellationToken token) =>
        {
            var actor = await actors.GetCurrentSubjectAsync(token);
            return actor is null ? Results.Unauthorized() : Results.Json(await service.ApplyAsync(actor.SubjectId, change, token));
        });
        group.MapPost("/simulate", async (WolfAuthGovernanceSimulationRequest request, IWolfAuthCurrentSubjectAccessor actors,
            IWolfAuthGovernanceService service, CancellationToken token) =>
        {
            var actor = await actors.GetCurrentSubjectAsync(token);
            return actor is null ? Results.Unauthorized() : Results.Json(await service.SimulateAsync(actor.SubjectId, request, token));
        });
        return group;
    }
}
