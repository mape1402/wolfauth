namespace WolfAuth;

/// <summary>
/// Carries one versioned authorization decision to the remote policy service.
/// </summary>
public sealed record WolfAuthRemoteDecisionRequest
{
    /// <summary>
    /// Gets the tenant and environment that bound this decision.
    /// </summary>
    public required WolfAuthRemoteScope Scope { get; init; }

    /// <summary>
    /// Gets the subject being evaluated.
    /// </summary>
    public required WolfAuthSubject Subject { get; init; }

    /// <summary>
    /// Gets the decision kind.
    /// </summary>
    public required WolfAuthEvaluationKind Kind { get; init; }

    /// <summary>
    /// Gets the permission key when this is a permission decision.
    /// </summary>
    public WolfAuthPermissionKey? PermissionKey { get; init; }

    /// <summary>
    /// Gets the policy key when this is a policy decision.
    /// </summary>
    public WolfAuthPolicyKey? PolicyKey { get; init; }

    /// <summary>
    /// Gets the authorization scope within the tenant and environment.
    /// </summary>
    public WolfAuthScopeKey ScopeKey { get; init; } = WolfAuthScopeKey.Global;

    /// <summary>
    /// Gets the host resource key when present.
    /// </summary>
    public string? ResourceKey { get; init; }

    /// <summary>
    /// Gets the policy version requested by the caller when present.
    /// </summary>
    public string? RequestedPolicyVersion { get; init; }
}
