namespace WolfAuth;

/// <summary>Provides the same protected audit query to Local and Remote hosts.</summary>
public interface IWolfAuthCorrelatedAuditService
{
    /// <summary>Reads a correlation only after fresh authorization of the authenticated actor.</summary>
    ValueTask<WolfAuthGovernanceResult<IReadOnlyList<WolfAuthCorrelatedAuditEntry>>> ReadAsync(
        WolfAuthSubjectId actorId, WolfAuthAuditQuery query, CancellationToken cancellationToken = default);
}
