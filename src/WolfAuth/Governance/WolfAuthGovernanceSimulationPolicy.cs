namespace WolfAuth;

/// <summary>Rejects unavailable, degraded and inconsistent handler outcomes before generic policy normalization.</summary>
internal sealed class WolfAuthGovernanceSimulationPolicy : IWolfAuthPolicyEvaluator
{
    private readonly IWolfAuthReadOnlyPolicyEvaluator _inner;

    public WolfAuthGovernanceSimulationPolicy(IWolfAuthReadOnlyPolicyEvaluator inner) => _inner = inner;

    public WolfAuthPolicyKey PolicyKey => _inner.PolicyKey;

    public async ValueTask<WolfAuthEvaluationResult> EvaluateAsync(WolfAuthEvaluationContext context,
        CancellationToken cancellationToken = default)
    {
        var result = await _inner.EvaluateAsync(context, cancellationToken);
        if (result is null || !Enum.IsDefined(result.Reason) ||
            result.Reason is WolfAuthEvaluationReason.AllowedByDegradedCache or
                WolfAuthEvaluationReason.DeniedRemoteUnavailable or WolfAuthEvaluationReason.DeniedRemoteInvalidResponse or
                WolfAuthEvaluationReason.DeniedInvalidRequest ||
            result.IsAllowed != ((int)result.Reason < 100) ||
            result.PolicyKey != context.PolicyKey || result.PermissionKey is not null ||
            result.ScopeKey != context.ScopeKey ||
            result.PolicyVersion is not null && result.PolicyVersion != context.PolicyVersion)
            throw new InvalidOperationException("The policy handler did not return a complete, valid decision.");
        return result;
    }
}
