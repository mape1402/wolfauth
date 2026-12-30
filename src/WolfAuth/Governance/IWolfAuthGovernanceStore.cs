namespace WolfAuth;

/// <summary>Provides one cohesive persistence and audit unit for governance operations.</summary>
public interface IWolfAuthGovernanceStore : IWolfAuthServiceCatalogStore, IWolfAuthCatalogStore,
    IWolfAuthTeamStore, IWolfAuthResourceOwnershipStore, IWolfAuthLocalStateReader,
    IWolfAuthSubjectStore, IWolfAuthAuthorizationStore, IWolfAuthAssignmentStore,
    IWolfAuthAuditStore, IWolfAuthUnitOfWork
{
    /// <summary>Discards uncommitted changes after a failed governance operation; use one scoped unit per operation.</summary>
    void DiscardPendingChanges();
    /// <summary>Captures a team's optimistic revision before validating member or ownership changes.</summary>
    ValueTask CaptureTeamChangeAsync(string teamKey, CancellationToken cancellationToken = default);
    /// <summary>Captures a context revision before validating its service inventory or lifecycle.</summary>
    ValueTask CaptureContextChangeAsync(string contextKey, CancellationToken cancellationToken = default);
}
