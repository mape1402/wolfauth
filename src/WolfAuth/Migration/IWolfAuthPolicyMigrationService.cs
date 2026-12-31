namespace WolfAuth;

/// <summary>Provides the same protected migration contract in Local and Remote modes.</summary>
public interface IWolfAuthPolicyMigrationService
{
    /// <summary>Exports policy data after fresh read authorization.</summary>
    ValueTask<WolfAuthGovernanceResult<WolfAuthPolicyMigrationPackage>> ExportAsync(WolfAuthSubjectId actorId,
        CancellationToken cancellationToken = default);
    /// <summary>Compares explicit decisions without changing either host.</summary>
    ValueTask<WolfAuthGovernanceResult<WolfAuthGovernanceSimulation>> CompareAsync(WolfAuthSubjectId actorId,
        WolfAuthPolicyMigrationPackage package, IReadOnlyList<WolfAuthGovernanceSimulationCheck> checks,
        CancellationToken cancellationToken = default);
    /// <summary>Imports one checked package and returns an exact, conflict-protected rollback package.</summary>
    ValueTask<WolfAuthGovernanceResult<WolfAuthPolicyMigrationReceipt>> ImportAsync(WolfAuthSubjectId actorId,
        WolfAuthPolicyMigrationPackage package, string expectedTargetStateStamp, CancellationToken cancellationToken = default);
}
