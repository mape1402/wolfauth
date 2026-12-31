using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace WolfAuth.EntityFrameworkCore;

/// <summary>
/// Provides service registration for WolfAuth's Entity Framework Core persistence.
/// </summary>
public static class WolfAuthEntityFrameworkServiceCollectionExtensions
{
    /// <summary>
    /// Uses a host-configured Entity Framework Core provider for WolfAuth persistence.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">The host's database provider and context configuration.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddWolfAuthEntityFrameworkCore(
        this IServiceCollection services,
        Action<DbContextOptionsBuilder> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);

        services.AddDbContext<WolfAuthDbContext>(configure);
        services.TryAddScoped<WolfAuthEntityFrameworkStore>();

        services.RemoveAll<IWolfAuthAuthorizationStore>();
        services.RemoveAll<IWolfAuthSubjectStore>();
        services.RemoveAll<IWolfAuthAssignmentStore>();
        services.RemoveAll<IWolfAuthTeamStore>();
        services.RemoveAll<IWolfAuthCatalogStore>();
        services.RemoveAll<IWolfAuthServiceCatalogStore>();
        services.RemoveAll<IWolfAuthGovernanceStore>();
        services.RemoveAll<IWolfAuthResourceOwnershipStore>();
        services.RemoveAll<IWolfAuthLocalStateReader>();
        services.RemoveAll<IWolfAuthAuditStore>();
        services.RemoveAll<IWolfAuthUnitOfWork>();

        services.AddScoped<IWolfAuthAuthorizationStore>(provider => provider.GetRequiredService<WolfAuthEntityFrameworkStore>());
        services.AddScoped<IWolfAuthSubjectStore>(provider => provider.GetRequiredService<WolfAuthEntityFrameworkStore>());
        services.AddScoped<IWolfAuthAssignmentStore>(provider => provider.GetRequiredService<WolfAuthEntityFrameworkStore>());
        services.AddScoped<IWolfAuthTeamStore>(provider => provider.GetRequiredService<WolfAuthEntityFrameworkStore>());
        services.AddScoped<IWolfAuthCatalogStore>(provider => provider.GetRequiredService<WolfAuthEntityFrameworkStore>());
        services.AddScoped<IWolfAuthServiceCatalogStore>(provider => provider.GetRequiredService<WolfAuthEntityFrameworkStore>());
        services.AddScoped<IWolfAuthGovernanceStore>(provider => provider.GetRequiredService<WolfAuthEntityFrameworkStore>());
        services.AddScoped<IWolfAuthPolicyMigrationStore>(provider => provider.GetRequiredService<WolfAuthEntityFrameworkStore>());
        services.AddScoped<IWolfAuthResourceOwnershipStore>(provider => provider.GetRequiredService<WolfAuthEntityFrameworkStore>());
        services.AddScoped<IWolfAuthLocalStateReader>(provider => provider.GetRequiredService<WolfAuthEntityFrameworkStore>());
        services.AddScoped<IWolfAuthAuditStore>(provider => provider.GetRequiredService<WolfAuthEntityFrameworkStore>());
        services.AddScoped<IWolfAuthUnitOfWork>(provider => provider.GetRequiredService<WolfAuthEntityFrameworkStore>());
        services.AddScoped<IWolfAuthDecisionAuditStore, WolfAuthEntityFrameworkDecisionAuditStore>();

        return services;
    }
}
