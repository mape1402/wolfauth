using Microsoft.EntityFrameworkCore;

namespace WolfAuth.EntityFrameworkCore;

/// <summary>
/// Commits decision audit in a separate EF unit of work before authorization returns.
/// </summary>
public sealed class WolfAuthEntityFrameworkDecisionAuditStore : IWolfAuthDecisionAuditStore
{
    private readonly DbContextOptions<WolfAuthDbContext> _options;

    /// <summary>
    /// Initializes a decision audit store with the host-configured provider.
    /// </summary>
    /// <param name="options">The host-configured WolfAuth context options.</param>
    public WolfAuthEntityFrameworkDecisionAuditStore(DbContextOptions<WolfAuthDbContext> options)
    {
        _options = options;
    }

    /// <inheritdoc />
    public async ValueTask AppendDecisionAsync(
        WolfAuthAuditRecord record,
        CancellationToken cancellationToken = default)
    {
        await using var context = new WolfAuthDbContext(_options);
        var store = new WolfAuthEntityFrameworkStore(context);
        await store.AppendAsync(record, cancellationToken);
        await store.CommitAsync(cancellationToken);
    }
}
