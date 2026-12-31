namespace WolfAuth;

/// <summary>Provides optimistic, atomic policy replacement through the same persistence unit as governance.</summary>
public interface IWolfAuthPolicyMigrationStore : IWolfAuthGovernanceStore
{
    /// <summary>Reads a revision that changes on every committed subject, catalog, grant or ownership mutation.</summary>
    ValueTask<long> GetPolicyRevisionAsync(CancellationToken cancellationToken = default);
    /// <summary>Stages the complete policy replacement; commit must atomically reject an intervening revision.</summary>
    ValueTask StagePolicyReplacementAsync(WolfAuthGovernanceSnapshot state, long expectedRevision,
        CancellationToken cancellationToken = default);
}
