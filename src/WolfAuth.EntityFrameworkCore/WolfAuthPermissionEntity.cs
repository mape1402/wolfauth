namespace WolfAuth.EntityFrameworkCore;

/// <summary>
/// Represents a persisted host-defined permission.
/// </summary>
public sealed class WolfAuthPermissionEntity
{
    /// <summary>
    /// Gets or sets the stable permission key.
    /// </summary>
    public string PermissionKey { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the serialized permission definition.
    /// </summary>
    public string DefinitionJson { get; set; } = string.Empty;
}
