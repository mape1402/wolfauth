using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace WolfAuth.AspNetCore;

/// <summary>Opts hosts into the same governance contract in local or remote mode.</summary>
public static class WolfAuthGovernanceServiceCollectionExtensions
{
    /// <summary>Adds local governance over the host's explicitly registered governance store.</summary>
    public static IServiceCollection AddWolfAuthGovernance(this IServiceCollection services)
    {
        services.TryAddScoped<IWolfAuthGovernanceService, WolfAuthGovernanceService>();
        return services;
    }

    /// <summary>Adds remote governance using the existing host service credential provider and scope.</summary>
    public static IServiceCollection AddWolfAuthRemoteGovernance(this IServiceCollection services)
    {
        services.AddHttpClient<WolfAuthRemoteGovernanceService>();
        services.Replace(ServiceDescriptor.Scoped<IWolfAuthGovernanceService>(provider =>
            provider.GetRequiredService<WolfAuthRemoteGovernanceService>()));
        return services;
    }
}
