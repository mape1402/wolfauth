namespace WolfAuth;

/// <summary>Provides isolated authorization reads; simulation cannot mutate ownership or membership.</summary>
internal sealed class WolfAuthGovernanceSimulationStore : IWolfAuthAuthorizationStore,
    IWolfAuthTeamStore, IWolfAuthResourceOwnershipStore
{
    private readonly WolfAuthLocalStateSnapshot _state;
    private readonly WolfAuthInMemoryPersistenceStore _grants;

    public WolfAuthGovernanceSimulationStore(WolfAuthLocalStateSnapshot state)
    {
        _state = state;
        _grants = new(state.Subjects, state.Assignments);
    }

    public ValueTask<bool> IsKnownSubjectAsync(WolfAuthSubject subject, CancellationToken cancellationToken = default) =>
        _grants.IsKnownSubjectAsync(subject, cancellationToken);

    public ValueTask<IReadOnlyList<WolfAuthAssignment>> GetAssignmentsAsync(WolfAuthSubject subject,
        CancellationToken cancellationToken = default) => _grants.GetAssignmentsAsync(subject, cancellationToken);

    public ValueTask<WolfAuthTeam?> FindTeamAsync(string teamKey, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(_state.Teams.SingleOrDefault(item => item.TeamKey == teamKey));
    }

    public ValueTask<IReadOnlyList<WolfAuthTeamMembership>> GetMembershipsAsync(string teamKey,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult<IReadOnlyList<WolfAuthTeamMembership>>(
            _state.TeamMemberships.Where(item => item.TeamKey == teamKey).ToArray());
    }

    public ValueTask<WolfAuthResourceOwnership?> FindOwnershipAsync(string resourceKey,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(_state.ResourceOwnerships.SingleOrDefault(item => item.ResourceKey == resourceKey));
    }

    public ValueTask UpsertTeamAsync(WolfAuthTeam team, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("Simulation is read-only.");
    public ValueTask AddMembershipAsync(WolfAuthTeamMembership membership, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("Simulation is read-only.");
    public ValueTask<bool> RemoveMembershipAsync(string teamKey, WolfAuthSubjectId subjectId,
        CancellationToken cancellationToken = default) => throw new NotSupportedException("Simulation is read-only.");
    public ValueTask CreateOwnershipAsync(WolfAuthResourceOwnership ownership, WolfAuthSubjectId actorSubjectId,
        string reason, string policyVersion, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("Simulation is read-only.");
    public ValueTask TransferOwnershipAsync(string resourceKey, string expectedTeamKey, string newTeamKey,
        WolfAuthSubjectId actorSubjectId, string reason, string policyVersion, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("Simulation is read-only.");
}
