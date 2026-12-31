using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace WolfAuth.AspNetCore;

/// <summary>Opts hosts into protected correlated audit queries through one mode-independent contract.</summary>
public static class WolfAuthAuditServiceCollectionExtensions
{
    /// <summary>Adds local queries after the host has registered WolfAuth and its audit persistence.</summary>
    public static IServiceCollection AddWolfAuthCorrelatedAudit(this IServiceCollection services)
    {
        services.TryAddScoped<IWolfAuthCorrelatedAuditService, WolfAuthCorrelatedAuditService>();
        return services;
    }

    /// <summary>Selects remote queries using the existing fixed scope and service credential provider.</summary>
    public static IServiceCollection AddWolfAuthRemoteCorrelatedAudit(this IServiceCollection services)
    {
        services.AddHttpClient<WolfAuthRemoteCorrelatedAuditService>();
        services.Replace(ServiceDescriptor.Scoped<IWolfAuthCorrelatedAuditService>(provider =>
            provider.GetRequiredService<WolfAuthRemoteCorrelatedAuditService>()));
        return services;
    }
}
