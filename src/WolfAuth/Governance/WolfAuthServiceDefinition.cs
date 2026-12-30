namespace WolfAuth;

/// <summary>Describes a service and its explicit permission inventory within a bounded context.</summary>
public sealed record WolfAuthServiceDefinition
{
    /// <summary>Gets the stable service identifier.</summary>
    public required string ServiceKey { get; init; }
    /// <summary>Gets the context that owns the service catalog entry.</summary>
    public required string BoundedContextKey { get; init; }
    /// <summary>Gets the optional display name.</summary>
    public string? DisplayName { get; init; }
    /// <summary>Gets whether the service is active.</summary>
    public bool IsActive { get; init; } = true;
    /// <summary>Gets the explicit permissions whose impact belongs to this service.</summary>
    public IReadOnlyList<WolfAuthPermissionKey> PermissionKeys { get; init; } = [];
    /// <summary>Gets the typed resource key used by the existing ownership contract.</summary>
    public string ResourceKey => "service:" + ServiceKey;
}
