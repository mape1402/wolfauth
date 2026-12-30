namespace WolfAuth.Tests.Governance;

/// <summary>Returns structured policy outcomes through the real governance service and evaluator.</summary>
internal sealed class WolfAuthGovernanceReturnedPolicyFixture
{
    public WolfAuthGovernanceService Service { get; }

    public WolfAuthGovernanceReturnedPolicyFixture(WolfAuthGovernanceFixture host, string behavior, string? badVersion = null)
    {
        var builder = new WolfAuthPermissionRegistryBuilder();
        foreach (var permission in host.Registry.Permissions) builder.AddPermission(permission);
        builder.AddPolicy("orders.policy");
        var registry = builder.Build();
        var evaluator = new WolfAuthEvaluator(registry, new WolfAuthEffectiveAccessResolver(host.Store, registry, host.Policy), host.Policy);
        Service = new(host.Store, evaluator, registry, host.Policy, [new Policy(behavior, badVersion)]);
    }

    public async Task<WolfAuthGovernanceSimulationRequest> RequestAsync()
    {
        var snapshot = (await Service.GetSnapshotAsync("admin")).Value!;
        return new() { ExpectedPolicyVersion = "v1", ProposedPolicyVersion = "v2", Proposed = snapshot,
            Checks = [new() { CheckId = "policy", SubjectId = "alice", Kind = WolfAuthEvaluationKind.Policy, PolicyKey = "orders.policy" }] };
    }

    private sealed class Policy(string behavior, string? badVersion) : IWolfAuthReadOnlyPolicyEvaluator
    {
        public WolfAuthPolicyKey PolicyKey => "orders.policy";
        public ValueTask<WolfAuthEvaluationResult> EvaluateAsync(WolfAuthEvaluationContext context, CancellationToken cancellationToken = default)
        {
            var allowed = WolfAuthEvaluationResult.Allow(WolfAuthEvaluationReason.Allowed, context.ScopeKey, policyKey: PolicyKey)
                with { PolicyVersion = context.PolicyVersion };
            var denied = WolfAuthEvaluationResult.Deny(WolfAuthEvaluationReason.DeniedPolicyFailed,
                scopeKey: context.ScopeKey, policyKey: PolicyKey) with { PolicyVersion = context.PolicyVersion };
            if (badVersion is not null && context.PolicyVersion != badVersion) return ValueTask.FromResult(allowed);
            return ValueTask.FromResult(behavior switch
            {
                "remote-unavailable" => denied with { Reason = WolfAuthEvaluationReason.DeniedRemoteUnavailable },
                "remote-invalid" => denied with { Reason = WolfAuthEvaluationReason.DeniedRemoteInvalidResponse },
                "degraded-cache" => allowed with { Reason = WolfAuthEvaluationReason.AllowedByDegradedCache },
                "invalid-request" => denied with { Reason = WolfAuthEvaluationReason.DeniedInvalidRequest },
                "inconsistent-allow" => allowed with { Reason = WolfAuthEvaluationReason.DeniedPolicyFailed },
                "inconsistent-deny" => denied with { Reason = WolfAuthEvaluationReason.Allowed },
                "unknown-reason" => allowed with { Reason = (WolfAuthEvaluationReason)99 },
                "wrong-policy" => allowed with { PolicyKey = "other.policy" },
                "missing-policy" => allowed with { PolicyKey = null },
                "wrong-scope" => allowed with { ScopeKey = "other.scope" },
                "wrong-version" => allowed with { PolicyVersion = "other-version" },
                "unexpected-permission" => allowed with { PermissionKey = "orders.read" },
                "null-result" => null!,
                "deny" => denied,
                "versioned-deny" when context.PolicyVersion == "v2" => denied,
                _ => allowed
            });
        }
    }
}
