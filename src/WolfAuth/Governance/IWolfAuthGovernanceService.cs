namespace WolfAuth;

/// <summary>Provides the same protected administration and dry-run contract in Local and Remote modes.</summary>
public interface IWolfAuthGovernanceService
{
    /// <summary>Reads administration data and capabilities for the authenticated subject.</summary>
    ValueTask<WolfAuthGovernanceResult<WolfAuthGovernanceSnapshot>> GetSnapshotAsync(
        WolfAuthSubjectId actorId, CancellationToken cancellationToken = default);
    /// <summary>Applies one authorized, audited governance change.</summary>
    ValueTask<WolfAuthGovernanceResult<bool>> ApplyAsync(WolfAuthSubjectId actorId,
        WolfAuthGovernanceChange change, CancellationToken cancellationToken = default);
    /// <summary>Compares explicit decisions against a proposed policy without changing active authorization data.</summary>
    ValueTask<WolfAuthGovernanceResult<WolfAuthGovernanceSimulation>> SimulateAsync(WolfAuthSubjectId actorId,
        WolfAuthGovernanceSimulationRequest request, CancellationToken cancellationToken = default);
}
