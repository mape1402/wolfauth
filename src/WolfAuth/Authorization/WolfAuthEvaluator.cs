namespace WolfAuth;

/// <summary>
/// Evaluates WolfAuth authorization decisions using effective access and host policy evaluators.
/// </summary>
public sealed class WolfAuthEvaluator : IWolfAuthEvaluator
{
    private readonly IWolfAuthPermissionRegistry _registry;
    private readonly IWolfAuthEffectiveAccessResolver _effectiveAccessResolver;
    private readonly WolfAuthOptions _options;
    private readonly IReadOnlyDictionary<WolfAuthPolicyKey, IWolfAuthPolicyEvaluator> _policyEvaluators;
    private readonly IWolfAuthResourceOwnershipStore? _ownershipStore;
    private readonly IWolfAuthTeamStore? _teamStore;

    /// <summary>
    /// Initializes a new instance of the <see cref="WolfAuthEvaluator"/> class.
    /// </summary>
    /// <param name="registry">The host permission registry.</param>
    /// <param name="effectiveAccessResolver">The effective access resolver.</param>
    /// <param name="options">The authorization options.</param>
    /// <param name="policyEvaluators">Host policy evaluators.</param>
    /// <param name="ownershipStore">The optional local resource ownership store.</param>
    /// <param name="teamStore">The optional local team store.</param>
    public WolfAuthEvaluator(
        IWolfAuthPermissionRegistry registry,
        IWolfAuthEffectiveAccessResolver effectiveAccessResolver,
        WolfAuthOptions? options = null,
        IEnumerable<IWolfAuthPolicyEvaluator>? policyEvaluators = null,
        IWolfAuthResourceOwnershipStore? ownershipStore = null,
        IWolfAuthTeamStore? teamStore = null)
    {
        _registry = registry;
        _effectiveAccessResolver = effectiveAccessResolver;
        _options = options ?? new WolfAuthOptions();
        _ownershipStore = ownershipStore;
        _teamStore = teamStore;
        _policyEvaluators = (policyEvaluators ?? [])
            .GroupBy(evaluator => evaluator.PolicyKey)
            .ToDictionary(group => group.Key, group => group.First());
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthEvaluationResult> CanAsync(
        WolfAuthEvaluationContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();

        return context.Kind switch
        {
            WolfAuthEvaluationKind.Permission => await EvaluatePermissionAsync(context, cancellationToken),
            WolfAuthEvaluationKind.Policy => await EvaluatePolicyAsync(context, cancellationToken),
            _ => WolfAuthEvaluationResult.Deny(
                WolfAuthEvaluationReason.DeniedInvalidRequest,
                "The evaluation kind is not supported.",
                context.ScopeKey)
        };
    }

    /// <inheritdoc />
    public ValueTask<WolfAuthEffectiveAccess> GetEffectiveAccessAsync(
        WolfAuthSubject subject,
        CancellationToken cancellationToken = default)
    {
        return _effectiveAccessResolver.ResolveAsync(subject, cancellationToken);
    }

    /// <summary>
    /// Evaluates a permission request against expanded effective access.
    /// </summary>
    /// <param name="context">The evaluation context.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The permission evaluation result.</returns>
    private async ValueTask<WolfAuthEvaluationResult> EvaluatePermissionAsync(
        WolfAuthEvaluationContext context,
        CancellationToken cancellationToken)
    {
        if (context.PermissionKey is not { } permissionKey)
        {
            return WolfAuthEvaluationResult.Deny(
                WolfAuthEvaluationReason.DeniedInvalidRequest,
                "A permission evaluation requires a permission key.",
                context.ScopeKey);
        }

        if (!_registry.TryGetPermission(permissionKey, out _))
        {
            return WolfAuthEvaluationResult.Deny(
                WolfAuthEvaluationReason.DeniedUnknownPermission,
                "The requested permission is not registered.",
                context.ScopeKey,
                permissionKey);
        }

        var effectiveAccess = await _effectiveAccessResolver.ResolveAsync(context.Subject, cancellationToken);

        if (_options.RequireKnownSubject && !effectiveAccess.IsKnownSubject && !HasBootstrapGrant(effectiveAccess))
        {
            return WolfAuthEvaluationResult.Deny(
                WolfAuthEvaluationReason.DeniedUnknownSubject,
                "The subject is not known by the authorization store.",
                context.ScopeKey,
                permissionKey) with
            {
                EffectiveAccess = effectiveAccess
            };
        }

        var matchingGrant = FindMatchingGrant(effectiveAccess, permissionKey, context.ScopeKey, context.Resource);
        if (matchingGrant is not null)
        {
            if (context.Resource is WolfAuthResourceReference resource)
            {
                return await EvaluateResourceOwnershipAsync(
                    context, resource, permissionKey, effectiveAccess, cancellationToken);
            }

            return WolfAuthEvaluationResult.Allow(
                GetAllowedReason(matchingGrant.Source),
                context.ScopeKey,
                permissionKey,
                roleKey: matchingGrant.RoleKey,
                effectiveAccess: effectiveAccess);
        }

        var hasSamePermissionElsewhere = effectiveAccess.Permissions.Any(grant =>
            grant.PermissionKey == permissionKey);
        var hasMatchingScope = effectiveAccess.Permissions.Any(grant =>
            grant.PermissionKey == permissionKey &&
            (grant.ScopeKey == WolfAuthScopeKey.Global || grant.ScopeKey == context.ScopeKey));

        return WolfAuthEvaluationResult.Deny(
            hasMatchingScope ? WolfAuthEvaluationReason.DeniedResourceMismatch :
                hasSamePermissionElsewhere ? WolfAuthEvaluationReason.DeniedScopeMismatch :
                WolfAuthEvaluationReason.DeniedMissingPermission,
            hasMatchingScope ? "The subject has the requested permission, but not for the requested resource." :
                hasSamePermissionElsewhere ? "The subject has the requested permission, but not for the requested scope." :
                "The subject does not have the requested permission.",
            context.ScopeKey,
            permissionKey) with
        {
            EffectiveAccess = effectiveAccess
        };
    }

    private async ValueTask<WolfAuthEvaluationResult> EvaluateResourceOwnershipAsync(
        WolfAuthEvaluationContext context,
        WolfAuthResourceReference resource,
        WolfAuthPermissionKey permissionKey,
        WolfAuthEffectiveAccess effectiveAccess,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(resource.ResourceKey) ||
            string.IsNullOrWhiteSpace(context.PolicyVersion) ||
            _ownershipStore is null || _teamStore is null)
        {
            return WolfAuthEvaluationResult.Deny(
                WolfAuthEvaluationReason.DeniedInvalidRequest,
                "Resource authorization requires a resource key, policy version and local ownership stores.",
                context.ScopeKey, permissionKey) with { EffectiveAccess = effectiveAccess };
        }

        WolfAuthResourceOwnership? ownership;
        WolfAuthTeam? team;
        try
        {
            ownership = await _ownershipStore.FindOwnershipAsync(resource.ResourceKey, cancellationToken);
            team = ownership is null
                ? null
                : await _teamStore.FindTeamAsync(ownership.TeamKey, cancellationToken);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return WolfAuthEvaluationResult.Deny(
                WolfAuthEvaluationReason.DeniedResourceOwnership,
                "The resource ownership could not be verified.",
                context.ScopeKey, permissionKey) with { EffectiveAccess = effectiveAccess };
        }
        if (team?.IsActive != true)
        {
            return WolfAuthEvaluationResult.Deny(
                WolfAuthEvaluationReason.DeniedResourceOwnership,
                "The resource has no active owning team.",
                context.ScopeKey, permissionKey) with { EffectiveAccess = effectiveAccess };
        }

        if (effectiveAccess.Permissions.Any(grant =>
            grant.RoleKey == WolfAuthRoleKey.Administrator &&
            (grant.ScopeKey == WolfAuthScopeKey.Global || grant.ScopeKey == context.ScopeKey) &&
            (grant.ResourceKey is null || grant.ResourceKey == resource.ResourceKey)))
        {
            return WolfAuthEvaluationResult.Allow(
                WolfAuthEvaluationReason.AllowedByAdministratorOverride,
                context.ScopeKey, permissionKey, roleKey: WolfAuthRoleKey.Administrator,
                effectiveAccess: effectiveAccess);
        }

        IReadOnlyList<WolfAuthTeamMembership> memberships;
        try
        {
            memberships = await _teamStore.GetMembershipsAsync(team.TeamKey, cancellationToken);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return WolfAuthEvaluationResult.Deny(
                WolfAuthEvaluationReason.DeniedResourceOwnership,
                "The resource membership could not be verified.",
                context.ScopeKey, permissionKey) with { EffectiveAccess = effectiveAccess };
        }
        if (memberships.All(membership => membership.SubjectId != context.Subject.SubjectId))
        {
            return WolfAuthEvaluationResult.Deny(
                WolfAuthEvaluationReason.DeniedResourceOwnership,
                "The subject does not belong to the resource's owning team.",
                context.ScopeKey, permissionKey) with { EffectiveAccess = effectiveAccess };
        }

        return WolfAuthEvaluationResult.Allow(
            WolfAuthEvaluationReason.AllowedByResourceOwner,
            context.ScopeKey, permissionKey, effectiveAccess: effectiveAccess);
    }

    /// <summary>
    /// Evaluates a policy request by checking required permissions and dispatching to a host evaluator.
    /// </summary>
    /// <param name="context">The evaluation context.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The policy evaluation result.</returns>
    private async ValueTask<WolfAuthEvaluationResult> EvaluatePolicyAsync(
        WolfAuthEvaluationContext context,
        CancellationToken cancellationToken)
    {
        if (context.PolicyKey is not { } policyKey)
        {
            return WolfAuthEvaluationResult.Deny(
                WolfAuthEvaluationReason.DeniedInvalidRequest,
                "A policy evaluation requires a policy key.",
                context.ScopeKey);
        }

        if (!_registry.TryGetPolicy(policyKey, out var policy) || policy is null)
        {
            return WolfAuthEvaluationResult.Deny(
                WolfAuthEvaluationReason.DeniedPolicyNotRegistered,
                "The requested policy is not registered.",
                context.ScopeKey,
                policyKey: policyKey);
        }

        foreach (var requiredPermission in policy.RequiredPermissions)
        {
            var requiredPermissionResult = await EvaluatePermissionAsync(
                WolfAuthEvaluationContext.ForPermission(
                    context.Subject,
                    requiredPermission,
                    context.ScopeKey,
                    context.Resource) with { PolicyVersion = context.PolicyVersion },
                cancellationToken);

            if (!requiredPermissionResult.IsAllowed)
            {
                return WolfAuthEvaluationResult.Deny(
                    WolfAuthEvaluationReason.DeniedPolicyFailed,
                    "A required permission for the policy was not satisfied.",
                    context.ScopeKey,
                    policyKey: policyKey) with
                {
                    EffectiveAccess = requiredPermissionResult.EffectiveAccess,
                    Diagnostics = [$"Required permission failed: {requiredPermission}."]
                };
            }
        }

        if (!_policyEvaluators.TryGetValue(policyKey, out var policyEvaluator))
        {
            return WolfAuthEvaluationResult.Deny(
                WolfAuthEvaluationReason.DeniedPolicyNotRegistered,
                "No policy evaluator is registered for the requested policy.",
                context.ScopeKey,
                policyKey: policyKey);
        }

        var result = await policyEvaluator.EvaluateAsync(context, cancellationToken);
        if (result.IsAllowed)
        {
            return result;
        }

        return result.Reason == WolfAuthEvaluationReason.DeniedPolicyFailed
            ? result
            : result with { Reason = WolfAuthEvaluationReason.DeniedPolicyFailed };
    }

    /// <summary>
    /// Finds a grant that satisfies the requested permission and scope.
    /// </summary>
    /// <param name="effectiveAccess">The effective access snapshot.</param>
    /// <param name="permissionKey">The requested permission key.</param>
    /// <param name="scopeKey">The requested scope key.</param>
    /// <param name="resource">The requested resource, when any.</param>
    /// <returns>The matching grant when one exists; otherwise, <c>null</c>.</returns>
    private static WolfAuthPermissionGrant? FindMatchingGrant(
        WolfAuthEffectiveAccess effectiveAccess,
        WolfAuthPermissionKey permissionKey,
        WolfAuthScopeKey scopeKey,
        object? resource)
    {
        return effectiveAccess.Permissions.FirstOrDefault(grant =>
            grant.PermissionKey == permissionKey &&
            (grant.ScopeKey == WolfAuthScopeKey.Global || grant.ScopeKey == scopeKey) &&
            (grant.ResourceKey is null ||
             resource is WolfAuthResourceReference requested && grant.ResourceKey == requested.ResourceKey));
    }

    /// <summary>
    /// Determines whether effective access contains a bootstrap administrator grant.
    /// </summary>
    /// <param name="effectiveAccess">The effective access snapshot.</param>
    /// <returns><c>true</c> when bootstrap access exists; otherwise, <c>false</c>.</returns>
    private static bool HasBootstrapGrant(WolfAuthEffectiveAccess effectiveAccess)
    {
        return effectiveAccess.Permissions.Any(grant => grant.Source == WolfAuthGrantSource.Bootstrap);
    }

    /// <summary>
    /// Maps a grant source to the corresponding allow reason.
    /// </summary>
    /// <param name="grantSource">The source that produced the matching grant.</param>
    /// <returns>The allow reason for the grant source.</returns>
    private static WolfAuthEvaluationReason GetAllowedReason(WolfAuthGrantSource grantSource)
    {
        return grantSource switch
        {
            WolfAuthGrantSource.Direct => WolfAuthEvaluationReason.AllowedByDirectPermission,
            WolfAuthGrantSource.Role => WolfAuthEvaluationReason.AllowedByRole,
            WolfAuthGrantSource.ExternalGroup => WolfAuthEvaluationReason.AllowedByExternalGroup,
            WolfAuthGrantSource.Bootstrap => WolfAuthEvaluationReason.AllowedByBootstrapAdministrator,
            WolfAuthGrantSource.Default => WolfAuthEvaluationReason.AllowedByDefaultRole,
            _ => WolfAuthEvaluationReason.Allowed
        };
    }
}
