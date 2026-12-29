namespace WolfAuth.AspNetCore;

/// <summary>
/// Describes a resource permission check for the authenticated caller.
/// </summary>
public sealed record WolfAuthResourceDecisionRequest
{
    /// <summary>
    /// Gets the permission to evaluate.
    /// </summary>
    public required WolfAuthPermissionKey PermissionKey { get; init; }

    /// <summary>
    /// Gets the stable host resource key.
    /// </summary>
    public required string ResourceKey { get; init; }

    /// <summary>
    /// Gets the host policy version used for the decision.
    /// </summary>
    public required string PolicyVersion { get; init; }

    /// <summary>
    /// Gets the requested scope, or global when omitted.
    /// </summary>
    public WolfAuthScopeKey ScopeKey { get; init; } = WolfAuthScopeKey.Global;
}
