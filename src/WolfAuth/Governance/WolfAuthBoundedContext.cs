namespace WolfAuth;

/// <summary>Describes a bounded context in the host-owned governance catalog.</summary>
public sealed record WolfAuthBoundedContext
{
    /// <summary>Gets the stable context identifier.</summary>
    public required string ContextKey { get; init; }
    /// <summary>Gets the optional display name.</summary>
    public string? DisplayName { get; init; }
    /// <summary>Gets whether the context is available for new service definitions.</summary>
    public bool IsActive { get; init; } = true;
    /// <summary>Gets the typed resource key used by the existing ownership contract.</summary>
    public string ResourceKey => "bounded-context:" + ContextKey;
}
