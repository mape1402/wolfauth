namespace WolfAuth;

/// <summary>
/// Captures the authoritative permission, role and policy definitions for one remote scope.
/// </summary>
public sealed record WolfAuthRemoteCatalogSnapshot
{
    /// <summary>
    /// Gets the tenant and environment that own this catalog.
    /// </summary>
    public required WolfAuthRemoteScope Scope { get; init; }

    /// <summary>
    /// Gets the durable version of the active policy catalog.
    /// </summary>
    public required string PolicyVersion { get; init; }

    /// <summary>
    /// Gets the active atomic permission definitions.
    /// </summary>
    public IReadOnlyList<WolfAuthPermission> Permissions { get; init; } = [];

    /// <summary>
    /// Gets the active roles and their permission grants.
    /// </summary>
    public IReadOnlyList<WolfAuthRole> Roles { get; init; } = [];

    /// <summary>
    /// Gets the active host-defined policy metadata.
    /// </summary>
    public IReadOnlyList<WolfAuthPolicy> Policies { get; init; } = [];
}
