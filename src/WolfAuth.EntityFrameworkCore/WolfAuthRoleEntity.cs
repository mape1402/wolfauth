namespace WolfAuth.EntityFrameworkCore;

/// <summary>
/// Represents a persisted host-defined role and its grants.
/// </summary>
public sealed class WolfAuthRoleEntity
{
    /// <summary>
    /// Gets or sets the stable role key.
    /// </summary>
    public string RoleKey { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the serialized role definition.
    /// </summary>
    public string DefinitionJson { get; set; } = string.Empty;
}
