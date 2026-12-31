using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace WolfAuth.AspNetCore;

/// <summary>Opts hosts into a compatible policy migration without altering consuming-library authorization interfaces.</summary>
public static class WolfAuthPolicyMigrationServiceCollectionExtensions
{
    /// <summary>Adds local migration over the host's explicitly registered atomic migration store.</summary>
    public static IServiceCollection AddWolfAuthPolicyMigration(this IServiceCollection services, WolfAuthRemoteScope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentException.ThrowIfNullOrWhiteSpace(scope.TenantKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(scope.EnvironmentKey);
        services.AddSingleton(scope);
        services.TryAddScoped<IWolfAuthPolicyMigrationService, WolfAuthPolicyMigrationService>();
        return services;
    }

    /// <summary>Selects the remote authority with the existing configured transport and credential provider.</summary>
    public static IServiceCollection AddWolfAuthRemotePolicyMigration(this IServiceCollection services)
    {
        services.AddHttpClient<WolfAuthRemotePolicyMigrationService>();
        services.Replace(ServiceDescriptor.Scoped<IWolfAuthPolicyMigrationService>(provider =>
            provider.GetRequiredService<WolfAuthRemotePolicyMigrationService>()));
        return services;
    }
}
