namespace WolfAuth;

/// <summary>Persists the host's bounded-context and service inventory without owning host infrastructure.</summary>
public interface IWolfAuthServiceCatalogStore
{
    /// <summary>Lists stored bounded contexts.</summary>
    ValueTask<IReadOnlyList<WolfAuthBoundedContext>> GetContextsAsync(CancellationToken cancellationToken = default);
    /// <summary>Finds one exact context identifier.</summary>
    ValueTask<WolfAuthBoundedContext?> FindContextAsync(string contextKey, CancellationToken cancellationToken = default);
    /// <summary>Stages a context definition in the current unit of work.</summary>
    ValueTask UpsertContextAsync(WolfAuthBoundedContext context, CancellationToken cancellationToken = default);
    /// <summary>Lists stored service definitions.</summary>
    ValueTask<IReadOnlyList<WolfAuthServiceDefinition>> GetServicesAsync(CancellationToken cancellationToken = default);
    /// <summary>Finds one exact service identifier.</summary>
    ValueTask<WolfAuthServiceDefinition?> FindServiceAsync(string serviceKey, CancellationToken cancellationToken = default);
    /// <summary>Stages a service definition in the current unit of work.</summary>
    ValueTask UpsertServiceAsync(WolfAuthServiceDefinition service, CancellationToken cancellationToken = default);
}
