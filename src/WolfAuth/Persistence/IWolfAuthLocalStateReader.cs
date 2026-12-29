namespace WolfAuth;

/// <summary>
/// Reads a local authorization data view for administrators.
/// </summary>
public interface IWolfAuthLocalStateReader
{
    /// <summary>
    /// Reads persisted subjects, catalogs, ownership, assignments and recent audit.
    /// </summary>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The local state snapshot.</returns>
    ValueTask<WolfAuthLocalStateSnapshot> ReadLocalStateAsync(CancellationToken cancellationToken = default);
}
