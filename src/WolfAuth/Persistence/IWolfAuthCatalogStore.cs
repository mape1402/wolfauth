namespace WolfAuth;

/// <summary>
/// Persists host-defined permissions and roles for the local authorization directory.
/// </summary>
public interface IWolfAuthCatalogStore
{
    /// <summary>
    /// Finds a persisted permission by key.
    /// </summary>
    /// <param name="key">The permission key.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The permission when present; otherwise, <c>null</c>.</returns>
    ValueTask<WolfAuthPermission?> FindPermissionAsync(
        WolfAuthPermissionKey key,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Gets all persisted permissions.
    /// </summary>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The persisted permissions.</returns>
    ValueTask<IReadOnlyList<WolfAuthPermission>> GetPermissionsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Inserts or updates a permission definition.
    /// </summary>
    /// <param name="permission">The permission to persist.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>A task that completes when the permission is staged.</returns>
    ValueTask UpsertPermissionAsync(
        WolfAuthPermission permission,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Finds a persisted role by key.
    /// </summary>
    /// <param name="key">The role key.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The role when present; otherwise, <c>null</c>.</returns>
    ValueTask<WolfAuthRole?> FindRoleAsync(WolfAuthRoleKey key, CancellationToken cancellationToken = default);

    /// <summary>
    /// Gets all persisted roles.
    /// </summary>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The persisted roles.</returns>
    ValueTask<IReadOnlyList<WolfAuthRole>> GetRolesAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Inserts or updates a role definition.
    /// </summary>
    /// <param name="role">The role to persist.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>A task that completes when the role is staged.</returns>
    ValueTask UpsertRoleAsync(WolfAuthRole role, CancellationToken cancellationToken = default);
}
