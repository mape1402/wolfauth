namespace WolfAuth;

/// <summary>Exports, compares and atomically imports a compatible policy without changing consuming-library code.</summary>
public sealed class WolfAuthPolicyMigrationService(IWolfAuthPolicyMigrationStore store, IWolfAuthEvaluator evaluator,
    IWolfAuthPermissionRegistry registry, WolfAuthOptions options, WolfAuthRemoteScope scope, WolfAuthAuditContext auditContext,
    IEnumerable<IWolfAuthReadOnlyPolicyEvaluator> policies, IWolfAuthEffectiveAccessCache? cache = null) : IWolfAuthPolicyMigrationService
{
    private readonly WolfAuthPolicyStateSerializer _serializer = new();

    /// <inheritdoc />
    public async ValueTask<WolfAuthGovernanceResult<WolfAuthPolicyMigrationPackage>> ExportAsync(WolfAuthSubjectId actorId,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var authorizedRevision = await store.GetPolicyRevisionAsync(cancellationToken);
            var authorization = await AuthorizeAsync(actorId, WolfAuthGovernancePermissionRegistryExtensions.Read, cancellationToken);
            if (authorization.Error is not null) return await FailedAsync<WolfAuthPolicyMigrationPackage>(actorId,
                WolfAuthAuditAction.PolicyExported, authorization.Error, cancellationToken);
            var package = await ReadPackageAsync(cancellationToken);
            if (package.StoreRevision != authorizedRevision) return await FailedAsync<WolfAuthPolicyMigrationPackage>(actorId,
                WolfAuthAuditAction.PolicyExported, "state-conflict", cancellationToken);
            await AuditAsync(actorId, WolfAuthAuditAction.PolicyExported, true, authorization.Reason!, cancellationToken);
            await store.CommitAsync(cancellationToken);
            return Success("exported", package);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { Discard(); throw; }
        catch (Exception) { return await FailedAsync<WolfAuthPolicyMigrationPackage>(actorId, WolfAuthAuditAction.PolicyExported, "provider-error", cancellationToken); }
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthGovernanceResult<WolfAuthGovernanceSimulation>> CompareAsync(WolfAuthSubjectId actorId,
        WolfAuthPolicyMigrationPackage package, IReadOnlyList<WolfAuthGovernanceSimulationCheck> checks,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var authorizedRevision = await store.GetPolicyRevisionAsync(cancellationToken);
            var authorization = await AuthorizeAsync(actorId, WolfAuthGovernancePermissionRegistryExtensions.Simulate, cancellationToken);
            if (authorization.Error is not null) return await FailedAsync<WolfAuthGovernanceSimulation>(actorId,
                WolfAuthAuditAction.PolicyMigrationCompared, authorization.Error, cancellationToken);
            var current = await ReadPackageAsync(cancellationToken);
            if (current.StoreRevision != authorizedRevision) return await FailedAsync<WolfAuthGovernanceSimulation>(actorId,
                WolfAuthAuditAction.PolicyMigrationCompared, "state-conflict", cancellationToken);
            var invalid = await ValidateAsync(package, current, cancellationToken);
            if (invalid is not null) return await FailedAsync<WolfAuthGovernanceSimulation>(actorId,
                WolfAuthAuditAction.PolicyMigrationCompared, invalid, cancellationToken);
            var result = await new WolfAuthGovernanceSimulator(registry, options, policies).CompareAsync(
                await store.ReadLocalStateAsync(cancellationToken), current.State.Services, new()
                {
                    ExpectedPolicyVersion = options.PolicyVersion!, ProposedPolicyVersion = package.PolicyVersion,
                    Proposed = package.State with { Permissions = package.Catalog.Permissions,
                        Roles = package.Catalog.Roles, Policies = package.Catalog.Policies }, Checks = checks
                }, options.PolicyVersion!, cancellationToken);
            await AuditAsync(actorId, WolfAuthAuditAction.PolicyMigrationCompared, result.Succeeded,
                result.Succeeded ? authorization.Reason! : result.Reason, cancellationToken);
            await store.CommitAsync(cancellationToken);
            return result;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { Discard(); throw; }
        catch (Exception) { return await FailedAsync<WolfAuthGovernanceSimulation>(actorId, WolfAuthAuditAction.PolicyMigrationCompared, "provider-error", cancellationToken); }
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthGovernanceResult<WolfAuthPolicyMigrationReceipt>> ImportAsync(WolfAuthSubjectId actorId,
        WolfAuthPolicyMigrationPackage package, string expectedTargetStateStamp, CancellationToken cancellationToken = default)
    {
        try
        {
            cache?.InvalidateAll();
            var authorizedRevision = await store.GetPolicyRevisionAsync(cancellationToken);
            var decisionReason = string.Empty;
            foreach (var permission in new[] { WolfAuthGovernancePermissionRegistryExtensions.Manage, WolfAuthGovernancePermissionRegistryExtensions.Transfer })
            {
                var authorization = await AuthorizeAsync(actorId, permission, cancellationToken);
                if (authorization.Error is not null) return await FailedAsync<WolfAuthPolicyMigrationReceipt>(actorId,
                    WolfAuthAuditAction.PolicyImported, authorization.Error, cancellationToken);
                decisionReason = authorization.Reason!;
            }
            var current = await ReadPackageAsync(cancellationToken);
            if (current.StoreRevision != authorizedRevision || string.IsNullOrWhiteSpace(expectedTargetStateStamp) || expectedTargetStateStamp != current.StateStamp)
                return await FailedAsync<WolfAuthPolicyMigrationReceipt>(actorId, WolfAuthAuditAction.PolicyImported, "state-conflict", cancellationToken);
            var invalid = await ValidateAsync(package, current, cancellationToken);
            if (invalid is not null) return await FailedAsync<WolfAuthPolicyMigrationReceipt>(actorId,
                WolfAuthAuditAction.PolicyImported, invalid, cancellationToken);
            await store.StagePolicyReplacementAsync(package.State, current.StoreRevision, cancellationToken);
            await AuditAsync(actorId, WolfAuthAuditAction.PolicyImported, true, decisionReason, cancellationToken);
            await store.CommitAsync(cancellationToken);
            var applied = package with { StoreRevision = checked(current.StoreRevision + 1), Subjects = current.Subjects,
                State = package.State with { SubjectIds = current.State.SubjectIds }, StateStamp = string.Empty };
            return Success("imported", new WolfAuthPolicyMigrationReceipt { RollbackPackage = current,
                AppliedStateStamp = _serializer.GetStamp(applied) });
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { Discard(); throw; }
        catch (Exception) { return await FailedAsync<WolfAuthPolicyMigrationReceipt>(actorId, WolfAuthAuditAction.PolicyImported, "provider-error", cancellationToken); }
    }

    private async ValueTask<WolfAuthPolicyMigrationPackage> ReadPackageAsync(CancellationToken token)
    {
        var revision = await store.GetPolicyRevisionAsync(token);
        var state = await store.ReadLocalStateAsync(token);
        var contexts = await store.GetContextsAsync(token);
        var services = await store.GetServicesAsync(token);
        if (revision != await store.GetPolicyRevisionAsync(token)) throw new InvalidOperationException("The policy snapshot changed.");
        var package = new WolfAuthPolicyMigrationPackage
        {
            Scope = scope, PolicyVersion = options.PolicyVersion!, StoreRevision = revision, StateStamp = string.Empty,
            Catalog = new() { Scope = scope, PolicyVersion = options.PolicyVersion!, Permissions = registry.Permissions.ToArray(),
                Roles = registry.Roles.ToArray(), Policies = registry.Policies.ToArray() },
            Subjects = state.Subjects.Select(item => new WolfAuthPolicyMigrationSubject
            { SubjectId = item.Subject.SubjectId, IsActive = item.IsActive }).ToArray(),
            State = new() { Contexts = contexts, Services = services, Permissions = state.Permissions, Roles = state.Roles,
                Teams = state.Teams, Memberships = state.TeamMemberships, Ownerships = state.ResourceOwnerships,
                Assignments = state.Assignments, SubjectIds = state.Subjects.Select(item => item.Subject.SubjectId).ToArray() }
        };
        return package with { StateStamp = _serializer.GetStamp(package) };
    }

    private async ValueTask<string?> ValidateAsync(WolfAuthPolicyMigrationPackage package, WolfAuthPolicyMigrationPackage current, CancellationToken token)
    {
        if (package is null || package.FormatVersion != 1 || package.StoreRevision < 0) return "unsupported-format";
        if (package.Scope != scope || package.Catalog?.Scope != scope) return "scope-mismatch";
        if (package.PolicyVersion != options.PolicyVersion || package.Catalog.PolicyVersion != options.PolicyVersion) return "policy-version-mismatch";
        if (package.State is null || package.Subjects is null || package.State.RecentAudit is not { Count: 0 } ||
            package.State.Policies is not { Count: 0 } || package.State.CanManage || package.State.CanTransfer || package.State.CanSimulate)
            return "invalid-state";
        if (package.StateStamp != _serializer.GetStamp(package)) return "state-stamp-mismatch";
        if (_serializer.GetCatalogStamp(package.Catalog) != _serializer.GetCatalogStamp(current.Catalog)) return "catalog-mismatch";
        if (package.Subjects.Any(item => item is null || !current.Subjects.Any(target => target == item)) ||
            package.Subjects.Select(item => item.SubjectId).Distinct().Count() != package.Subjects.Count ||
            !package.State.SubjectIds.ToHashSet().SetEquals(package.Subjects.Select(item => item.SubjectId))) return "subject-mismatch";
        return await new WolfAuthPolicyMigrationValidator(registry).ValidateAsync(package.State, current.Subjects, token);
    }

    private async ValueTask<(string? Reason, string? Error)> AuthorizeAsync(WolfAuthSubjectId actorId, WolfAuthPermissionKey permission, CancellationToken token)
    {
        if (string.IsNullOrWhiteSpace(options.PolicyVersion) || string.IsNullOrWhiteSpace(scope.TenantKey) || string.IsNullOrWhiteSpace(scope.EnvironmentKey))
            return (null, "policy-context-required");
        if (string.IsNullOrWhiteSpace(actorId.Value)) return (null, "unknown-actor");
        var actor = await store.FindSubjectAsync(actorId, token);
        if (actor?.IsActive != true) return (null, "unknown-actor");
        var decision = await evaluator.CanAsync(WolfAuthEvaluationContext.ForPermission(actor.Subject, permission)
            with { PolicyVersion = options.PolicyVersion }, token);
        if (decision is null || !Enum.IsDefined(decision.Reason) || decision.Reason == WolfAuthEvaluationReason.AllowedByDegradedCache ||
            decision.IsAllowed != ((int)decision.Reason < 100) || decision.PermissionKey != permission || decision.PolicyKey is not null || decision.ScopeKey != WolfAuthScopeKey.Global ||
            decision.PolicyVersion is not null && decision.PolicyVersion != options.PolicyVersion) return (null, "policy-error");
        return (decision.Reason.ToString(), decision.IsAllowed ? null : decision.Reason.ToString());
    }

    private ValueTask AuditAsync(WolfAuthSubjectId actor, WolfAuthAuditAction action, bool success, string reason, CancellationToken token) =>
        store.AppendAsync(new() { Action = action, ActorSubjectId = string.IsNullOrWhiteSpace(actor.Value) ? (WolfAuthSubjectId?)null : actor, Succeeded = success,
            Metadata = new Dictionary<string, string> { ["correlationId"] = auditContext.CorrelationId.ToString("n"),
                ["decisionReason"] = reason, ["policyVersion"] = options.PolicyVersion ?? "unavailable" } }, token);

    private async ValueTask<WolfAuthGovernanceResult<T>> FailedAsync<T>(WolfAuthSubjectId actor, WolfAuthAuditAction action, string reason, CancellationToken token)
    {
        Discard();
        try { await AuditAsync(actor, action, false, reason, token); await store.CommitAsync(token); }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { Discard(); throw; }
        catch (Exception) { Discard(); }
        return new() { Succeeded = false, Reason = reason, PolicyVersion = options.PolicyVersion };
    }

    private WolfAuthGovernanceResult<T> Success<T>(string reason, T value) =>
        new() { Succeeded = true, Reason = reason, PolicyVersion = options.PolicyVersion, Value = value };

    private void Discard()
    {
        try { store.DiscardPendingChanges(); }
        catch (Exception) { }
    }
}
