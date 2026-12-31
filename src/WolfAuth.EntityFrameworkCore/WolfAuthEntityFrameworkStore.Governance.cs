using System.Text.Json;
using Microsoft.EntityFrameworkCore;

namespace WolfAuth.EntityFrameworkCore;

/// <summary>Implements the service catalog as part of the existing WolfAuth persistence unit.</summary>
public sealed partial class WolfAuthEntityFrameworkStore
{
    /// <inheritdoc />
    public void DiscardPendingChanges()
    {
        _dbContext.ChangeTracker.Clear();
        _policyReplacementStaged = false;
    }

    /// <inheritdoc />
    public async ValueTask CaptureTeamChangeAsync(string teamKey, CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.Teams.FindAsync([teamKey], cancellationToken);
        if (entity is not null) entity.GovernanceRevision = checked(entity.GovernanceRevision + 1);
    }

    /// <inheritdoc />
    public async ValueTask CaptureContextChangeAsync(string contextKey, CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.GovernanceContexts.FindAsync([contextKey], cancellationToken);
        if (entity is not null) entity.GovernanceRevision = checked(entity.GovernanceRevision + 1);
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<WolfAuthBoundedContext>> GetContextsAsync(
        CancellationToken cancellationToken = default) =>
        (await _dbContext.GovernanceContexts.AsNoTracking().OrderBy(item => item.ContextKey)
            .ToListAsync(cancellationToken)).Select(ToContext).ToArray();

    /// <inheritdoc />
    public async ValueTask<WolfAuthBoundedContext?> FindContextAsync(
        string contextKey, CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.GovernanceContexts.AsNoTracking()
            .SingleOrDefaultAsync(item => item.ContextKey == contextKey, cancellationToken);
        return entity is null ? null : ToContext(entity);
    }

    /// <inheritdoc />
    public async ValueTask UpsertContextAsync(WolfAuthBoundedContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        var entity = await _dbContext.GovernanceContexts.FindAsync([context.ContextKey], cancellationToken);
        if (entity is null)
        {
            entity = new WolfAuthBoundedContextEntity { ContextKey = context.ContextKey };
            await _dbContext.GovernanceContexts.AddAsync(entity, cancellationToken);
        }
        entity.DisplayName = context.DisplayName;
        entity.IsActive = context.IsActive;
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<WolfAuthServiceDefinition>> GetServicesAsync(
        CancellationToken cancellationToken = default) =>
        (await _dbContext.GovernanceServices.AsNoTracking().OrderBy(item => item.ServiceKey)
            .ToListAsync(cancellationToken)).Select(ToService).ToArray();

    /// <inheritdoc />
    public async ValueTask<WolfAuthServiceDefinition?> FindServiceAsync(
        string serviceKey, CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.GovernanceServices.AsNoTracking()
            .SingleOrDefaultAsync(item => item.ServiceKey == serviceKey, cancellationToken);
        return entity is null ? null : ToService(entity);
    }

    /// <inheritdoc />
    public async ValueTask UpsertServiceAsync(WolfAuthServiceDefinition service,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(service);
        var entity = await _dbContext.GovernanceServices.FindAsync([service.ServiceKey], cancellationToken);
        if (entity is null)
        {
            entity = new WolfAuthServiceDefinitionEntity { ServiceKey = service.ServiceKey };
            await _dbContext.GovernanceServices.AddAsync(entity, cancellationToken);
        }
        entity.BoundedContextKey = service.BoundedContextKey;
        entity.DisplayName = service.DisplayName;
        entity.IsActive = service.IsActive;
        entity.PermissionsJson = JsonSerializer.Serialize(service.PermissionKeys.Select(key => key.ToString()));
    }

    private WolfAuthBoundedContext ToContext(WolfAuthBoundedContextEntity entity) => new()
    {
        ContextKey = entity.ContextKey, DisplayName = entity.DisplayName, IsActive = entity.IsActive
    };

    private WolfAuthServiceDefinition ToService(WolfAuthServiceDefinitionEntity entity) => new()
    {
        ServiceKey = entity.ServiceKey, BoundedContextKey = entity.BoundedContextKey,
        DisplayName = entity.DisplayName, IsActive = entity.IsActive,
        PermissionKeys = (JsonSerializer.Deserialize<string[]>(entity.PermissionsJson)
            ?? throw new InvalidOperationException("The persisted service permission inventory is missing."))
            .Select(key => new WolfAuthPermissionKey(key)).ToArray()
    };
}
