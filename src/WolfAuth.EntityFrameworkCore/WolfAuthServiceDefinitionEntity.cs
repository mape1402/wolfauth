namespace WolfAuth.EntityFrameworkCore;

/// <summary>Persists a service and its explicit permission inventory.</summary>
public sealed class WolfAuthServiceDefinitionEntity
{
    /// <summary>Gets or sets the stable service identifier.</summary>
    public string ServiceKey { get; set; } = string.Empty;
    /// <summary>Gets or sets the owning context identifier.</summary>
    public string BoundedContextKey { get; set; } = string.Empty;
    /// <summary>Gets or sets the optional display name.</summary>
    public string? DisplayName { get; set; }
    /// <summary>Gets or sets whether the service is active.</summary>
    public bool IsActive { get; set; } = true;
    /// <summary>Gets or sets the JSON array of explicit permission identifiers.</summary>
    public string PermissionsJson { get; set; } = "[]";
}
