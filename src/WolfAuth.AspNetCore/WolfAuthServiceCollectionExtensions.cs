using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace WolfAuth.AspNetCore;

/// <summary>
/// Provides ASP.NET Core service registration helpers for WolfAuth.
/// </summary>
public static class WolfAuthServiceCollectionExtensions
{
    /// <summary>
    /// Selects remote evaluation and administration for a service already registered with WolfAuth.
    /// </summary>
    /// <param name="services">The service collection after <see cref="AddWolfAuth"/>.</param>
    /// <param name="options">The fixed tenant and environment scope.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddWolfAuthRemote(
        this IServiceCollection services,
        WolfAuthRemoteClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);
        if (options.DecisionTimeout <= TimeSpan.Zero ||
            options.CircuitFailureThreshold <= 0 || options.CircuitOpenDuration <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options),
                "Remote decision timeout, failure threshold and circuit duration must be positive.");
        if (!Enum.IsDefined(options.PermissionDegradedPolicy) ||
            !Enum.IsDefined(options.PolicyDegradedPolicy) ||
            options.DecisionCacheTimeToLive is null &&
            (options.PermissionDegradedPolicy == WolfAuthRemoteDegradedPolicy.UseCachedDecision ||
             options.PolicyDegradedPolicy == WolfAuthRemoteDegradedPolicy.UseCachedDecision))
            throw new ArgumentException("Cached degraded decisions require a configured decision cache.",
                nameof(options));
        if (options.DecisionCacheTimeToLive is { } lifetime)
        {
            services.TryAddSingleton(new WolfAuthRemoteDecisionCache(lifetime));
        }
        services.TryAddSingleton(new WolfAuthRemoteCircuitBreaker(
            options.CircuitFailureThreshold, options.CircuitOpenDuration));
        services.Replace(ServiceDescriptor.Singleton(options));
        services.AddHttpClient<WolfAuthRemoteEvaluator>();
        services.Replace(ServiceDescriptor.Scoped<IWolfAuthEvaluator>(serviceProvider =>
            new WolfAuthAuditingEvaluator(
                serviceProvider.GetRequiredService<WolfAuthRemoteEvaluator>(),
                serviceProvider.GetRequiredService<IWolfAuthAuditStore>(),
                serviceProvider.GetService<IWolfAuthDecisionAuditStore>(),
                serviceProvider.GetRequiredService<WolfAuthAuditContext>())));
        services.Replace(ServiceDescriptor.Scoped<IWolfAuthAdministrationService>(serviceProvider =>
            serviceProvider.GetRequiredService<WolfAuthRemoteEvaluator>()));
        return services;
    }

    /// <summary>
    /// Adds WolfAuth services to an ASP.NET Core application.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="configure">An optional configuration callback.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddWolfAuth(
        this IServiceCollection services,
        Action<WolfAuthAspNetCoreBuilder>? configure = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        var builder = new WolfAuthAspNetCoreBuilder();
        configure?.Invoke(builder);

        var registry = builder.Registry.Build();

        services.AddLogging();
        services.AddAuthorization();
        services.AddHttpContextAccessor();
        services.TryAddScoped<WolfAuthHttpAuditContextFactory>();
        services.TryAddScoped(provider => provider.GetRequiredService<WolfAuthHttpAuditContextFactory>().Create());
        services.ConfigureHttpJsonOptions(options =>
        {
            options.SerializerOptions.Converters.Add(new WolfAuthJsonStringKeyConverterFactory());
        });
        services.TryAddSingleton(builder.Options);
        services.TryAddSingleton(builder.ClaimsMapping);
        services.TryAddSingleton<IWolfAuthPermissionRegistry>(registry);
        services.TryAddSingleton(builder.Store);
        services.TryAddSingleton<IWolfAuthAuthorizationStore>(serviceProvider =>
            serviceProvider.GetRequiredService<WolfAuthInMemoryPersistenceStore>());
        services.TryAddSingleton<IWolfAuthSubjectStore>(serviceProvider =>
            serviceProvider.GetRequiredService<WolfAuthInMemoryPersistenceStore>());
        services.TryAddSingleton<IWolfAuthAssignmentStore>(serviceProvider =>
            serviceProvider.GetRequiredService<WolfAuthInMemoryPersistenceStore>());
        services.TryAddSingleton<IWolfAuthAuditStore>(serviceProvider =>
            serviceProvider.GetRequiredService<WolfAuthInMemoryPersistenceStore>());
        services.TryAddSingleton<IWolfAuthUnitOfWork>(serviceProvider =>
            serviceProvider.GetRequiredService<WolfAuthInMemoryPersistenceStore>());
        services.TryAddSingleton<IWolfAuthAssignmentValidator, WolfAuthAssignmentValidator>();
        services.TryAddSingleton<IWolfAuthPolicyNameCodec, WolfAuthPolicyNameCodec>();
        services.TryAddSingleton<IWolfAuthSubjectResolver>(serviceProvider =>
            new WolfAuthClaimsPrincipalSubjectResolver(
                serviceProvider.GetRequiredService<WolfAuthClaimsPrincipalMappingOptions>()));
        services.TryAddScoped<IWolfAuthCurrentSubjectAccessor, WolfAuthCurrentSubjectAccessor>();
        services.TryAddScoped<IWolfAuthProvisioningService, WolfAuthProvisioningService>();
        services.TryAddScoped<IWolfAuthAdministrationService, WolfAuthAdministrationService>();
        services.TryAddScoped<IWolfAuthIdentityAuditService, WolfAuthIdentityAuditService>();
        services.TryAddScoped<IWolfAuthAdminEndpointHandler, WolfAuthAdminEndpointHandler>();
        services.TryAddSingleton<WolfAuthLocalStatePageRenderer>();

        if (builder.EnableEffectiveAccessCache)
        {
            services.TryAddSingleton(builder.CacheOptions);
            services.TryAddSingleton<IWolfAuthEffectiveAccessCache, WolfAuthMemoryEffectiveAccessCache>();
        }

        services.TryAddScoped<IWolfAuthEffectiveAccessResolver>(serviceProvider =>
            CreateEffectiveAccessResolver(serviceProvider, builder.EnableEffectiveAccessCache));
        services.TryAddScoped<IWolfAuthEvaluator>(CreateEvaluator);
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IAuthorizationHandler, WolfAuthPermissionAuthorizationHandler>());
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IAuthorizationHandler, WolfAuthPolicyAuthorizationHandler>());
        services.AddSingleton<IAuthorizationPolicyProvider, WolfAuthAuthorizationPolicyProvider>();

        return services;
    }

    /// <summary>
    /// Creates the effective access resolver used by ASP.NET Core registrations.
    /// </summary>
    /// <param name="serviceProvider">The service provider.</param>
    /// <param name="enableCache">Whether to decorate the resolver with cache.</param>
    /// <returns>The configured effective access resolver.</returns>
    private static IWolfAuthEffectiveAccessResolver CreateEffectiveAccessResolver(
        IServiceProvider serviceProvider,
        bool enableCache)
    {
        var resolver = new WolfAuthEffectiveAccessResolver(
            serviceProvider.GetRequiredService<IWolfAuthAuthorizationStore>(),
            serviceProvider.GetRequiredService<IWolfAuthPermissionRegistry>(),
            serviceProvider.GetRequiredService<WolfAuthOptions>());

        if (!enableCache)
        {
            return resolver;
        }

        return new WolfAuthCachedEffectiveAccessResolver(
            resolver,
            serviceProvider.GetRequiredService<IWolfAuthEffectiveAccessCache>());
    }

    /// <summary>
    /// Creates the evaluator used by ASP.NET Core registrations.
    /// </summary>
    /// <param name="serviceProvider">The service provider.</param>
    /// <returns>The configured evaluator.</returns>
    private static IWolfAuthEvaluator CreateEvaluator(IServiceProvider serviceProvider)
    {
        var evaluator = new WolfAuthEvaluator(
            serviceProvider.GetRequiredService<IWolfAuthPermissionRegistry>(),
            serviceProvider.GetRequiredService<IWolfAuthEffectiveAccessResolver>(),
            serviceProvider.GetRequiredService<WolfAuthOptions>(),
            serviceProvider.GetServices<IWolfAuthPolicyEvaluator>(),
            serviceProvider.GetService<IWolfAuthResourceOwnershipStore>(),
            serviceProvider.GetService<IWolfAuthTeamStore>());

        return new WolfAuthAuditingEvaluator(
            evaluator,
            serviceProvider.GetRequiredService<IWolfAuthAuditStore>(),
            serviceProvider.GetService<IWolfAuthDecisionAuditStore>(),
            serviceProvider.GetRequiredService<WolfAuthAuditContext>());
    }
}
