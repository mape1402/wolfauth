namespace WolfAuth;

/// <summary>
/// Identifies the kind of authorization evaluation being requested.
/// </summary>
public enum WolfAuthEvaluationKind
{
    /// <summary>
    /// The evaluation checks an atomic permission.
    /// </summary>
    Permission = 0,

    /// <summary>
    /// The evaluation checks a host-defined policy.
    /// </summary>
    Policy = 1
}

/// <summary>
/// Represents the input required to evaluate an authorization decision.
/// </summary>
public sealed record WolfAuthEvaluationContext
{
    /// <summary>
    /// Gets the subject being evaluated.
    /// </summary>
    public required WolfAuthSubject Subject { get; init; }

    /// <summary>
    /// Gets whether the evaluation targets a permission or policy.
    /// </summary>
    public required WolfAuthEvaluationKind Kind { get; init; }

    /// <summary>
    /// Gets the permission key when <see cref="Kind"/> is <see cref="WolfAuthEvaluationKind.Permission"/>.
    /// </summary>
    public WolfAuthPermissionKey? PermissionKey { get; init; }

    /// <summary>
    /// Gets the policy key when <see cref="Kind"/> is <see cref="WolfAuthEvaluationKind.Policy"/>.
    /// </summary>
    public WolfAuthPolicyKey? PolicyKey { get; init; }

    /// <summary>
    /// Gets the scope requested by the authorization check.
    /// </summary>
    public WolfAuthScopeKey ScopeKey { get; init; } = WolfAuthScopeKey.Global;

    /// <summary>
    /// Gets the optional resource associated with the authorization check.
    /// </summary>
    public object? Resource { get; init; }

    /// <summary>
    /// Gets the typed resource reference when the host supplied one.
    /// </summary>
    public WolfAuthResourceReference? ResourceReference => Resource as WolfAuthResourceReference;

    /// <summary>
    /// Gets the host policy version used for a resource decision.
    /// </summary>
    public string? PolicyVersion { get; init; }

    /// <summary>
    /// Gets host-provided evaluation data.
    /// </summary>
    public IReadOnlyDictionary<string, object?> Items { get; init; } = new Dictionary<string, object?>();

    /// <summary>
    /// Creates a permission evaluation context.
    /// </summary>
    /// <param name="subject">The subject being evaluated.</param>
    /// <param name="permissionKey">The requested permission key.</param>
    /// <param name="scopeKey">The requested scope, or global when omitted.</param>
    /// <param name="resource">The optional resource associated with the check.</param>
    /// <returns>A permission evaluation context.</returns>
    public static WolfAuthEvaluationContext ForPermission(
        WolfAuthSubject subject,
        WolfAuthPermissionKey permissionKey,
        WolfAuthScopeKey? scopeKey = null,
        object? resource = null)
    {
        return new WolfAuthEvaluationContext
        {
            Subject = subject,
            Kind = WolfAuthEvaluationKind.Permission,
            PermissionKey = permissionKey,
            ScopeKey = scopeKey ?? WolfAuthScopeKey.Global,
            Resource = resource
        };
    }

    /// <summary>
    /// Creates a typed resource permission request without host domain types.
    /// </summary>
    /// <param name="subject">The subject being evaluated.</param>
    /// <param name="permissionKey">The requested action or permission.</param>
    /// <param name="resource">The typed resource reference.</param>
    /// <param name="scopeKey">The requested scope, or global when omitted.</param>
    /// <returns>A resource permission evaluation context.</returns>
    public static WolfAuthEvaluationContext ForResourcePermission(
        WolfAuthSubject subject,
        WolfAuthPermissionKey permissionKey,
        WolfAuthResourceReference resource,
        WolfAuthScopeKey? scopeKey = null)
    {
        ArgumentNullException.ThrowIfNull(resource);
        ValidateResourceReference(resource);
        return ForPermission(subject, permissionKey, scopeKey, resource);
    }

    /// <summary>
    /// Creates a policy evaluation context.
    /// </summary>
    /// <param name="subject">The subject being evaluated.</param>
    /// <param name="policyKey">The requested policy key.</param>
    /// <param name="scopeKey">The requested scope, or global when omitted.</param>
    /// <param name="resource">The optional resource associated with the check.</param>
    /// <returns>A policy evaluation context.</returns>
    public static WolfAuthEvaluationContext ForPolicy(
        WolfAuthSubject subject,
        WolfAuthPolicyKey policyKey,
        WolfAuthScopeKey? scopeKey = null,
        object? resource = null)
    {
        return new WolfAuthEvaluationContext
        {
            Subject = subject,
            Kind = WolfAuthEvaluationKind.Policy,
            PolicyKey = policyKey,
            ScopeKey = scopeKey ?? WolfAuthScopeKey.Global,
            Resource = resource
        };
    }

    /// <summary>
    /// Creates a typed resource policy request without host domain types.
    /// </summary>
    /// <param name="subject">The subject being evaluated.</param>
    /// <param name="policyKey">The requested policy.</param>
    /// <param name="resource">The typed resource reference.</param>
    /// <param name="scopeKey">The requested scope, or global when omitted.</param>
    /// <returns>A resource policy evaluation context.</returns>
    public static WolfAuthEvaluationContext ForResourcePolicy(
        WolfAuthSubject subject,
        WolfAuthPolicyKey policyKey,
        WolfAuthResourceReference resource,
        WolfAuthScopeKey? scopeKey = null)
    {
        ArgumentNullException.ThrowIfNull(resource);
        ValidateResourceReference(resource);
        return ForPolicy(subject, policyKey, scopeKey, resource);
    }

    /// <summary>
    /// Validates the fields required by a typed resource decision.
    /// </summary>
    /// <param name="resource">The host resource reference.</param>
    private static void ValidateResourceReference(WolfAuthResourceReference resource)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(resource.ResourceKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(resource.ResourceType);
        ArgumentException.ThrowIfNullOrWhiteSpace(resource.ResourceId);
    }
}
