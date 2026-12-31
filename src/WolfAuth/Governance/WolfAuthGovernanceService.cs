namespace WolfAuth;

/// <summary>Authorizes and audits governance operations over one host-owned persistence unit.</summary>
public sealed class WolfAuthGovernanceService : IWolfAuthGovernanceService
{
    private readonly IWolfAuthGovernanceStore _store;
    private readonly IWolfAuthEvaluator _evaluator;
    private readonly IWolfAuthPermissionRegistry _registry;
    private readonly WolfAuthOptions _options;
    private readonly WolfAuthGovernanceMutations _mutations;
    private readonly WolfAuthGovernanceSimulator _simulator;
    private readonly WolfAuthAuditContext _auditContext;

    /// <summary>Preserves the original governance constructor for compiled consumers.</summary>
    public WolfAuthGovernanceService(IWolfAuthGovernanceStore store, IWolfAuthEvaluator evaluator,
        IWolfAuthPermissionRegistry registry, WolfAuthOptions options, IEnumerable<IWolfAuthReadOnlyPolicyEvaluator>? simulationPolicies)
        : this(store, evaluator, registry, options, simulationPolicies, null) { }

    /// <summary>Initializes explicit persistence, authorization, catalog and read-only simulation dependencies.</summary>
    public WolfAuthGovernanceService(IWolfAuthGovernanceStore store, IWolfAuthEvaluator evaluator,
        IWolfAuthPermissionRegistry registry, WolfAuthOptions options,
        IEnumerable<IWolfAuthReadOnlyPolicyEvaluator>? simulationPolicies = null,
        WolfAuthAuditContext? auditContext = null)
    {
        _store = store;
        _evaluator = evaluator;
        _registry = registry;
        _options = options;
        _auditContext = auditContext ?? new();
        _mutations = new(store, registry);
        _simulator = new(registry, options, simulationPolicies ?? []);
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthGovernanceResult<WolfAuthGovernanceSnapshot>> GetSnapshotAsync(
        WolfAuthSubjectId actorId, CancellationToken cancellationToken = default)
    {
        var version = _options.PolicyVersion;
        try
        {
            var authorization = await AuthorizeAsync(actorId, WolfAuthGovernancePermissionRegistryExtensions.Read,
                version, cancellationToken);
            if (authorization.Error is not null)
                return Result<WolfAuthGovernanceSnapshot>(false, authorization.Error, version);
            var state = await _store.ReadLocalStateAsync(cancellationToken);
            var snapshot = new WolfAuthGovernanceSnapshot
            {
                Contexts = await _store.GetContextsAsync(cancellationToken),
                Services = await _store.GetServicesAsync(cancellationToken),
                Permissions = _registry.Permissions.Concat(state.Permissions).GroupBy(item => item.Key)
                    .Select(group => group.Last()).ToArray(),
                Roles = _registry.Roles.Concat(state.Roles).GroupBy(item => item.Key)
                    .Select(group => group.Last()).ToArray(),
                Policies = _registry.Policies.ToArray(),
                SubjectIds = state.Subjects.Select(item => item.Subject.SubjectId).ToArray(),
                Teams = state.Teams, Memberships = state.TeamMemberships,
                Ownerships = state.ResourceOwnerships, Assignments = state.Assignments,
                RecentAudit = state.RecentAudit.Where(item => item.Action is
                    WolfAuthAuditAction.GovernanceChanged or WolfAuthAuditAction.PolicySimulated).ToArray(),
                CanManage = (await AuthorizeAsync(actorId, WolfAuthGovernancePermissionRegistryExtensions.Manage,
                    version, cancellationToken)).Error is null,
                CanTransfer = (await AuthorizeAsync(actorId, WolfAuthGovernancePermissionRegistryExtensions.Transfer,
                    version, cancellationToken)).Error is null,
                CanSimulate = (await AuthorizeAsync(actorId, WolfAuthGovernancePermissionRegistryExtensions.Simulate,
                    version, cancellationToken)).Error is null
            };
            return Result(true, authorization.Decision!.Reason.ToString(), version, snapshot);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception)
        {
            return Result<WolfAuthGovernanceSnapshot>(false, "provider-error", version);
        }
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthGovernanceResult<bool>> ApplyAsync(WolfAuthSubjectId actorId,
        WolfAuthGovernanceChange change, CancellationToken cancellationToken = default)
    {
        var version = _options.PolicyVersion;
        var operation = change is not null && Enum.IsDefined(change.Operation)
            ? change.Operation.ToString() : "invalid-change";
        try
        {
            var permission = change?.Operation is WolfAuthGovernanceOperation.CreateOwnership or
                WolfAuthGovernanceOperation.TransferOwnership
                ? WolfAuthGovernancePermissionRegistryExtensions.Transfer
                : WolfAuthGovernancePermissionRegistryExtensions.Manage;
            var authorization = await AuthorizeAsync(actorId, permission, version, cancellationToken);
            if (authorization.Error is not null)
                return await FailedAsync<bool>(actorId, WolfAuthAuditAction.GovernanceChanged,
                    operation, authorization.Error, version, cancellationToken);
            if (change is null)
                return await FailedAsync<bool>(actorId, WolfAuthAuditAction.GovernanceChanged,
                    operation, "invalid-change", version, cancellationToken);

            var reason = authorization.Decision!.Reason.ToString();
            var error = await _mutations.StageAsync(actorId, change, reason, version!, cancellationToken);
            if (error is not null)
            {
                _store.DiscardPendingChanges();
                return await FailedAsync<bool>(actorId, WolfAuthAuditAction.GovernanceChanged,
                    operation, error, version, cancellationToken);
            }
            await AuditAsync(actorId, WolfAuthAuditAction.GovernanceChanged, operation, true, reason,
                version, cancellationToken);
            await _store.CommitAsync(cancellationToken);
            return Result(true, reason, version, true);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            Discard();
            throw;
        }
        catch (Exception)
        {
            Discard();
            return await FailedAsync<bool>(actorId, WolfAuthAuditAction.GovernanceChanged,
                operation, "provider-error", version, cancellationToken);
        }
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthGovernanceResult<WolfAuthGovernanceSimulation>> SimulateAsync(
        WolfAuthSubjectId actorId, WolfAuthGovernanceSimulationRequest request,
        CancellationToken cancellationToken = default)
    {
        var version = _options.PolicyVersion;
        try
        {
            var authorization = await AuthorizeAsync(actorId, WolfAuthGovernancePermissionRegistryExtensions.Simulate,
                version, cancellationToken);
            if (authorization.Error is not null)
                return await FailedAsync<WolfAuthGovernanceSimulation>(actorId, WolfAuthAuditAction.PolicySimulated,
                    "simulate", authorization.Error, version, cancellationToken);
            var state = await _store.ReadLocalStateAsync(cancellationToken);
            var services = await _store.GetServicesAsync(cancellationToken);
            var result = await _simulator.CompareAsync(state, services, request, version!, cancellationToken);
            await AuditAsync(actorId, WolfAuthAuditAction.PolicySimulated, "simulate", result.Succeeded,
                result.Reason, version, cancellationToken);
            await _store.CommitAsync(cancellationToken);
            return result;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception)
        {
            Discard();
            return await FailedAsync<WolfAuthGovernanceSimulation>(actorId, WolfAuthAuditAction.PolicySimulated,
                "simulate", "policy-error", version, cancellationToken);
        }
    }

    private async ValueTask<(WolfAuthEvaluationResult? Decision, string? Error)> AuthorizeAsync(
        WolfAuthSubjectId actorId, WolfAuthPermissionKey permission, string? version, CancellationToken token)
    {
        if (string.IsNullOrWhiteSpace(version)) return (null, "policy-version-required");
        if (string.IsNullOrWhiteSpace(actorId.Value)) return (null, "unknown-actor");
        var actor = await _store.FindSubjectAsync(actorId, token);
        if (actor?.IsActive != true) return (null, "unknown-actor");
        var decision = await _evaluator.CanAsync(
            WolfAuthEvaluationContext.ForPermission(actor.Subject, permission) with { PolicyVersion = version }, token);
        if (decision is null || decision.Reason == WolfAuthEvaluationReason.AllowedByDegradedCache || !Enum.IsDefined(decision.Reason) ||
            decision.IsAllowed != ((int)decision.Reason < 100) ||
            decision.PermissionKey != permission || decision.ScopeKey != WolfAuthScopeKey.Global ||
            decision.PolicyVersion is not null && decision.PolicyVersion != version)
            return (null, "policy-error");
        return (decision, decision.IsAllowed ? null : decision.Reason.ToString());
    }

    private async ValueTask<WolfAuthGovernanceResult<T>> FailedAsync<T>(WolfAuthSubjectId actor,
        WolfAuthAuditAction action, string operation, string reason, string? version, CancellationToken token)
    {
        try
        {
            await AuditAsync(actor, action, operation, false, reason, version, token);
            await _store.CommitAsync(token);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception) { Discard(); }
        return Result<T>(false, reason, version);
    }

    private ValueTask AuditAsync(WolfAuthSubjectId actor, WolfAuthAuditAction action, string operation,
        bool succeeded, string reason, string? version, CancellationToken token) =>
        _store.AppendAsync(new WolfAuthAuditRecord
        {
            Action = action,
            ActorSubjectId = string.IsNullOrWhiteSpace(actor.Value) ? (WolfAuthSubjectId?)null : actor,
            SubjectId = string.IsNullOrWhiteSpace(actor.Value) ? (WolfAuthSubjectId?)null : actor,
            Succeeded = succeeded, Message = operation,
            Metadata = new Dictionary<string, string>
            {
                ["correlationId"] = _auditContext.CorrelationId.ToString("n"),
                ["decisionReason"] = reason,
                ["policyVersion"] = version ?? "unavailable",
                ["operation"] = operation
            }
        }, token);

    private void Discard()
    {
        try { _store.DiscardPendingChanges(); }
        catch (Exception) { }
    }

    private WolfAuthGovernanceResult<T> Result<T>(bool success, string reason, string? version, T? value = default) =>
        new() { Succeeded = success, Reason = reason, PolicyVersion = version, Value = value };
}
