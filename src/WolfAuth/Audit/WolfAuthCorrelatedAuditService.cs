namespace WolfAuth;

/// <summary>Applies fresh governance-read authorization before reading bounded, whitelisted audit evidence.</summary>
public sealed class WolfAuthCorrelatedAuditService(IWolfAuthSubjectStore subjects, IWolfAuthEvaluator evaluator,
    IWolfAuthAuditStore audit, WolfAuthOptions options) : IWolfAuthCorrelatedAuditService
{
    /// <inheritdoc />
    public async ValueTask<WolfAuthGovernanceResult<IReadOnlyList<WolfAuthCorrelatedAuditEntry>>> ReadAsync(
        WolfAuthSubjectId actorId, WolfAuthAuditQuery query, CancellationToken cancellationToken = default)
    {
        var version = options.PolicyVersion;
        try
        {
            if (query is null || query.CorrelationId == Guid.Empty || query.Take is < 1 or > 100)
                return Failure("invalid-query", version);
            if (string.IsNullOrWhiteSpace(version)) return Failure("policy-version-required", version);
            if (string.IsNullOrWhiteSpace(actorId.Value)) return Failure("unknown-actor", version);
            var actor = await subjects.FindSubjectAsync(actorId, cancellationToken);
            if (actor?.IsActive != true) return Failure("unknown-actor", version);
            var permission = WolfAuthGovernancePermissionRegistryExtensions.Read;
            var decision = await evaluator.CanAsync(WolfAuthEvaluationContext.ForPermission(actor.Subject, permission)
                with { PolicyVersion = version }, cancellationToken);
            if (decision is null || !Enum.IsDefined(decision.Reason) ||
                decision.Reason == WolfAuthEvaluationReason.AllowedByDegradedCache ||
                decision.PermissionKey != permission || decision.PolicyKey is not null || decision.ScopeKey != WolfAuthScopeKey.Global ||
                decision.PolicyVersion is not null && decision.PolicyVersion != version ||
                decision.IsAllowed != ((int)decision.Reason < 100))
                return Failure("policy-error", version);
            if (!decision.IsAllowed) return Failure(decision.Reason.ToString(), version);
            var records = await audit.GetRecentAsync(1000, cancellationToken);
            IReadOnlyList<WolfAuthCorrelatedAuditEntry> entries = records.Where(record =>
                    Guid.TryParse(record.CorrelationId, out var id) && id == query.CorrelationId && Enum.IsDefined(record.Action))
                .Take(query.Take).Select(record => new WolfAuthCorrelatedAuditEntry
                {
                    AuditId = record.AuditId, CorrelationId = query.CorrelationId, Action = record.Action,
                    ActorSubjectId = record.ActorSubjectId, SubjectId = record.SubjectId, Succeeded = record.Succeeded,
                    Reason = record.Metadata.GetValueOrDefault("reason") ?? record.Metadata.GetValueOrDefault("decisionReason") ?? record.Action.ToString(),
                    PolicyVersion = record.Metadata.GetValueOrDefault("policyVersion"), OccurredAt = record.OccurredAt
                }).ToArray();
            return new() { Succeeded = true, Reason = decision.Reason.ToString(), PolicyVersion = version, Value = entries };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception) { return Failure("provider-error", version); }
    }

    private WolfAuthGovernanceResult<IReadOnlyList<WolfAuthCorrelatedAuditEntry>> Failure(string reason, string? version) =>
        new() { Succeeded = false, Reason = reason, PolicyVersion = version };
}
