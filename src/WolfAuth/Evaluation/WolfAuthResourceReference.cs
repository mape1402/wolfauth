namespace WolfAuth;

/// <summary>
/// Identifies a host resource whose local team ownership constrains access.
/// </summary>
public sealed record WolfAuthResourceReference
{
    /// <summary>
    /// Gets the stable host resource key.
    /// </summary>
    public required string ResourceKey { get; init; }

    /// <summary>
    /// Gets the host-defined resource type, when available.
    /// </summary>
    public string? ResourceType { get; init; }

    /// <summary>
    /// Gets the resource identifier within its type, when available.
    /// </summary>
    public string? ResourceId { get; init; }

    /// <summary>
    /// Gets the host-provided owner subject hint for policy evaluation.
    /// </summary>
    public WolfAuthSubjectId? OwnerSubjectId { get; init; }

    /// <summary>
    /// Gets the host-provided owner team hint for policy evaluation.
    /// </summary>
    public string? OwnerTeamKey { get; init; }

    /// <summary>
    /// Gets host-defined resource attributes for a policy evaluator.
    /// </summary>
    public IReadOnlyDictionary<string, string> Attributes { get; init; } =
        new Dictionary<string, string>();
}
