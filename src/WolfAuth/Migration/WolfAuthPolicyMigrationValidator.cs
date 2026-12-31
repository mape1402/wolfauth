namespace WolfAuth;

/// <summary>Validates complete replacement references before any persistence mutation is staged.</summary>
internal sealed class WolfAuthPolicyMigrationValidator(IWolfAuthPermissionRegistry registry)
{
    public async ValueTask<string?> ValidateAsync(WolfAuthGovernanceSnapshot state,
        IReadOnlyList<WolfAuthPolicyMigrationSubject> subjects, CancellationToken token)
    {
        if (state.Permissions is null || state.Roles is null || state.Teams is null || state.Memberships is null ||
            state.Ownerships is null || state.Assignments is null || state.Contexts is null || state.Services is null) return "invalid-state";
        if (state.Permissions.Any(item => item is null || !Key(item.Key.Value, 300) || item.Version <= 0 || !Enum.IsDefined(item.RiskLevel)) ||
            state.Roles.Any(item => item is null || !Key(item.Key.Value, 200) || item.Permissions is null ||
                item.Permissions.Any(grant => grant is null || !KnownPermission(grant.PermissionKey, state))) ||
            state.Teams.Any(item => item is null || !Key(item.TeamKey, 200) || !Key(item.DisplayName, 300)) ||
            state.Contexts.Any(item => item is null || !Key(item.ContextKey, 200)) ||
            state.Services.Any(item => item is null || !Key(item.ServiceKey, 200) || item.PermissionKeys is null ||
                !state.Contexts.Any(context => context.ContextKey == item.BoundedContextKey && (!item.IsActive || context.IsActive)) ||
                item.PermissionKeys.Any(key => !KnownPermission(key, state)))) return "invalid-catalog";
        if (Duplicate(state.Permissions.Select(item => item.Key.Value)) || Duplicate(state.Roles.Select(item => item.Key.Value)) ||
            Duplicate(state.Teams.Select(item => item.TeamKey)) || Duplicate(state.Contexts.Select(item => item.ContextKey)) ||
            Duplicate(state.Services.Select(item => item.ServiceKey)) || Duplicate(state.Ownerships.Select(item => item.ResourceKey)) ||
            Duplicate(state.Assignments.Select(item => item.AssignmentId)) ||
            state.Memberships.Select(item => (item.TeamKey, item.SubjectId)).Distinct().Count() != state.Memberships.Count) return "duplicate-entry";
        if (state.Memberships.Any(member => member is null || !state.Teams.Any(team => team.TeamKey == member.TeamKey) ||
                !subjects.Any(subject => subject.SubjectId == member.SubjectId)) ||
            state.Ownerships.Any(owner => owner is null || !Key(owner.ResourceKey, 300) ||
                !state.Teams.Any(team => team.TeamKey == owner.TeamKey && team.IsActive) ||
                !state.Memberships.Any(member => member.TeamKey == owner.TeamKey &&
                    subjects.Any(subject => subject.SubjectId == member.SubjectId && subject.IsActive)))) return "invalid-owner";
        foreach (var assignment in state.Assignments)
        {
            if (assignment is null || !Key(assignment.AssignmentId, 200) ||
                !(await new WolfAuthAssignmentValidator(registry).ValidateAsync(assignment, token)).IsValid ||
                assignment.TargetKind == WolfAuthAssignmentTargetKind.Subject &&
                    !subjects.Any(subject => subject.SubjectId == assignment.SubjectId)) return "invalid-assignment";
        }
        if (state.Contexts.Any(context => !state.Ownerships.Any(owner => owner.ResourceKey == context.ResourceKey)) ||
            state.Services.Any(service => !state.Ownerships.Any(owner => owner.ResourceKey == service.ResourceKey))) return "invalid-owner";
        return null;
    }

    private bool KnownPermission(WolfAuthPermissionKey key, WolfAuthGovernanceSnapshot state) =>
        registry.TryGetPermission(key, out _) || state.Permissions.Any(permission => permission.Key == key);
    private bool Key(string? key, int maximum) => !string.IsNullOrWhiteSpace(key) && key.Length <= maximum;
    private bool Duplicate(IEnumerable<string> keys) => keys.Distinct(StringComparer.Ordinal).Count() != keys.Count();
}
