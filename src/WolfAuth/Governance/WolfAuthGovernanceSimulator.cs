namespace WolfAuth;

/// <summary>Compares an explicit proposed policy using isolated stores and read-only host policy handlers.</summary>
internal sealed class WolfAuthGovernanceSimulator
{
    private readonly IWolfAuthPermissionRegistry _registry;
    private readonly WolfAuthOptions _options;
    private readonly IReadOnlyList<IWolfAuthReadOnlyPolicyEvaluator> _policies;

    public WolfAuthGovernanceSimulator(IWolfAuthPermissionRegistry registry, WolfAuthOptions options,
        IEnumerable<IWolfAuthReadOnlyPolicyEvaluator> policies)
    {
        _registry = registry;
        _options = options;
        _policies = policies.ToArray();
    }

    public async ValueTask<WolfAuthGovernanceResult<WolfAuthGovernanceSimulation>> CompareAsync(
        WolfAuthLocalStateSnapshot state, IReadOnlyList<WolfAuthServiceDefinition> currentServices,
        WolfAuthGovernanceSimulationRequest request, string version, CancellationToken token)
    {
        if (request is null || request.ExpectedPolicyVersion != version ||
            string.IsNullOrWhiteSpace(request.ProposedPolicyVersion) || request.Proposed is null ||
            request.Checks is not { Count: > 0 } || request.Checks.Any(item => item is null ||
                string.IsNullOrWhiteSpace(item.CheckId) || !Enum.IsDefined(item.Kind) ||
                !state.Subjects.Any(subject => subject.Subject.SubjectId == item.SubjectId) ||
                item.Kind == WolfAuthEvaluationKind.Permission && (item.PermissionKey is null || item.PolicyKey is not null) ||
                item.Kind == WolfAuthEvaluationKind.Policy && (item.PolicyKey is null || item.PermissionKey is not null)) ||
            request.Checks.Select(item => item.CheckId).Distinct(StringComparer.Ordinal).Count() != request.Checks.Count)
            return Failure(version, "invalid-simulation");

        var proposed = request.Proposed;
        var builder = new WolfAuthPermissionRegistryBuilder();
        foreach (var permission in proposed.Permissions) builder.AddPermission(permission);
        foreach (var role in proposed.Roles)
        {
            if (role.Permissions.Any(grant => !proposed.Permissions.Any(item => item.Key == grant.PermissionKey)))
                return Failure(version, "unknown-permission");
            builder.AddRole(role);
        }
        foreach (var policy in proposed.Policies) builder.AddPolicy(policy);
        var afterRegistry = builder.Build();
        var assignmentValidator = new WolfAuthAssignmentValidator(afterRegistry);
        foreach (var assignment in proposed.Assignments)
            if (!(await assignmentValidator.ValidateAsync(assignment, token)).IsValid)
                return Failure(version, "invalid-assignment");
        if (proposed.Teams.Select(item => item.TeamKey).Distinct(StringComparer.Ordinal).Count() != proposed.Teams.Count ||
            proposed.Ownerships.Select(item => item.ResourceKey).Distinct(StringComparer.Ordinal).Count() != proposed.Ownerships.Count ||
            proposed.Memberships.Any(member => !proposed.Teams.Any(team => team.TeamKey == member.TeamKey) ||
                !state.Subjects.Any(subject => subject.Subject.SubjectId == member.SubjectId)) ||
            proposed.Ownerships.Any(owner => !proposed.Teams.Any(team => team.TeamKey == owner.TeamKey && team.IsActive) ||
                !proposed.Memberships.Any(member => member.TeamKey == owner.TeamKey &&
                    state.Subjects.Any(subject => subject.IsActive && subject.Subject.SubjectId == member.SubjectId))))
            return Failure(version, "invalid-owner");

        var afterState = state with { Teams = proposed.Teams, TeamMemberships = proposed.Memberships,
            ResourceOwnerships = proposed.Ownerships, Assignments = proposed.Assignments };
        var before = CreateEvaluator(_registry, state, version);
        var after = CreateEvaluator(afterRegistry, afterState, request.ProposedPolicyVersion);
        var impacts = new List<WolfAuthGovernanceImpact>();
        foreach (var check in request.Checks)
        {
            var subject = state.Subjects.Single(item => item.Subject.SubjectId == check.SubjectId).Subject;
            var context = new WolfAuthEvaluationContext { Subject = subject, Kind = check.Kind,
                PermissionKey = check.PermissionKey, PolicyKey = check.PolicyKey, ScopeKey = check.ScopeKey,
                Resource = check.Resource, PolicyVersion = version };
            var supported = check.Kind != WolfAuthEvaluationKind.Policy ||
                _policies.Any(policy => policy.PolicyKey == check.PolicyKey!.Value);
            var previous = supported ? await before.CanAsync(context, token) : null;
            var next = supported ? await after.CanAsync(context with { PolicyVersion = request.ProposedPolicyVersion }, token) : null;
            var complete = supported && previous is not null && next is not null;
            impacts.Add(new WolfAuthGovernanceImpact
            {
                CheckId = check.CheckId, SubjectId = check.SubjectId, ResourceKey = check.Resource?.ResourceKey,
                BeforeAllowed = previous?.IsAllowed == true, AfterAllowed = next?.IsAllowed == true,
                BeforeReason = previous?.Reason.ToString() ?? "unsupported-policy",
                AfterReason = next?.Reason.ToString() ?? "unsupported-policy", IsComplete = complete,
                AffectedServiceKeys = currentServices.Concat(proposed.Services).Where(service =>
                    service.ResourceKey == check.Resource?.ResourceKey ||
                    check.PermissionKey is { } key && service.PermissionKeys.Contains(key))
                    .Select(service => service.ServiceKey).Distinct(StringComparer.Ordinal).OrderBy(key => key, StringComparer.Ordinal).ToArray()
            });
        }
        var simulation = new WolfAuthGovernanceSimulation { BeforePolicyVersion = version,
            AfterPolicyVersion = request.ProposedPolicyVersion, Impacts = impacts };
        return new() { Succeeded = simulation.IsComplete, Reason = simulation.IsComplete ? "simulated" : "unsupported-policy",
            PolicyVersion = version, Value = simulation };
    }

    private WolfAuthEvaluator CreateEvaluator(IWolfAuthPermissionRegistry registry, WolfAuthLocalStateSnapshot state, string version)
    {
        var options = new WolfAuthOptions { PolicyVersion = version, RequireKnownSubject = _options.RequireKnownSubject };
        options.DefaultAuthenticatedRoleKeys.AddRange(_options.DefaultAuthenticatedRoleKeys);
        options.BootstrapAdministrators.AddRange(_options.BootstrapAdministrators);
        var store = new WolfAuthGovernanceSimulationStore(state);
        return new(registry, new WolfAuthEffectiveAccessResolver(store, registry, options), options,
            _policies.Select(policy => new WolfAuthGovernanceSimulationPolicy(policy)), store, store);
    }

    private WolfAuthGovernanceResult<WolfAuthGovernanceSimulation> Failure(string version, string reason) =>
        new() { Succeeded = false, Reason = reason, PolicyVersion = version };
}
