namespace WolfAuth;

/// <summary>Stages validated governance changes in one persistence unit; authorization remains with the service.</summary>
internal sealed class WolfAuthGovernanceMutations
{
    private readonly IWolfAuthGovernanceStore _store;
    private readonly IWolfAuthPermissionRegistry _registry;

    public WolfAuthGovernanceMutations(IWolfAuthGovernanceStore store, IWolfAuthPermissionRegistry registry)
    {
        _store = store;
        _registry = registry;
    }

    public async ValueTask<string?> StageAsync(WolfAuthSubjectId actor,
        WolfAuthGovernanceChange change, string reason, string version, CancellationToken token)
    {
        if (!Enum.IsDefined(change.Operation) ||
            new object?[] { change.Context, change.Service, change.Permission, change.Role,
                change.Team, change.Member, change.Ownership }.Count(item => item is not null) != 1)
            return "invalid-change";
        if (change.ExpectedTeamKey is not null && change.Operation != WolfAuthGovernanceOperation.TransferOwnership ||
            change.InitialOwnerTeamKey is not null && change.Operation is not
                (WolfAuthGovernanceOperation.UpsertContext or WolfAuthGovernanceOperation.UpsertService))
            return "invalid-change";

        var teams = new[] { change.Team?.TeamKey, change.Member?.TeamKey, change.Ownership?.TeamKey,
            change.ExpectedTeamKey, change.InitialOwnerTeamKey };
        foreach (var teamKey in teams.Where(Key).Distinct(StringComparer.Ordinal).OrderBy(key => key, StringComparer.Ordinal))
            await _store.CaptureTeamChangeAsync(teamKey!, token);

        switch (change.Operation)
        {
            case WolfAuthGovernanceOperation.UpsertContext when change.Context is { } context:
                return await ContextAsync(context, change.InitialOwnerTeamKey, actor, reason, version, token);
            case WolfAuthGovernanceOperation.UpsertService when change.Service is { } service:
                return await ServiceAsync(service, change.InitialOwnerTeamKey, actor, reason, version, token);
            case WolfAuthGovernanceOperation.UpsertPermission when change.Permission is { } permission:
                if (!Key(permission.Key.Value) || permission.Version < 1 ||
                    !Enum.IsDefined(permission.RiskLevel)) return "invalid-permission";
                await _store.UpsertPermissionAsync(permission, token);
                return null;
            case WolfAuthGovernanceOperation.UpsertRole when change.Role is { } role:
                if (!Key(role.Key.Value) || role.Permissions is null) return "invalid-role";
                foreach (var grant in role.Permissions)
                {
                    if (grant is null || !await KnownPermissionAsync(grant.PermissionKey, token))
                        return "unknown-permission";
                }
                await _store.UpsertRoleAsync(role, token);
                return null;
            case WolfAuthGovernanceOperation.UpsertTeam when change.Team is { } team:
                if (!Key(team.TeamKey) || string.IsNullOrWhiteSpace(team.DisplayName) ||
                    team.DisplayName.Length > 300) return "invalid-team";
                if (!team.IsActive && (await _store.ReadLocalStateAsync(token)).ResourceOwnerships
                    .Any(owner => owner.TeamKey == team.TeamKey)) return "orphaned-owner";
                await _store.UpsertTeamAsync(team, token);
                return null;
            case WolfAuthGovernanceOperation.AddMember when change.Member is { } member:
                if (!Key(member.TeamKey) || !Key(member.SubjectId.Value) ||
                    (await _store.FindTeamAsync(member.TeamKey, token))?.IsActive != true ||
                    (await _store.FindSubjectAsync(member.SubjectId, token))?.IsActive != true)
                    return "invalid-member";
                if (!(await _store.GetMembershipsAsync(member.TeamKey, token)).Any(item => item.SubjectId == member.SubjectId))
                    await _store.AddMembershipAsync(member, token);
                return null;
            case WolfAuthGovernanceOperation.RemoveMember when change.Member is { } member:
                if (!Key(member.TeamKey) || !Key(member.SubjectId.Value)) return "invalid-member";
                var state = await _store.ReadLocalStateAsync(token);
                if (!state.TeamMemberships.Any(item => item.TeamKey == member.TeamKey && item.SubjectId == member.SubjectId))
                    return "member-not-found";
                if (state.ResourceOwnerships.Any(owner => owner.TeamKey == member.TeamKey) &&
                    !state.TeamMemberships.Any(item => item.TeamKey == member.TeamKey && item.SubjectId != member.SubjectId &&
                        state.Subjects.Any(subject => subject.IsActive && subject.Subject.SubjectId == item.SubjectId)))
                    return "orphaned-owner";
                return await _store.RemoveMembershipAsync(member.TeamKey, member.SubjectId, token)
                    ? null : "membership-conflict";
            case WolfAuthGovernanceOperation.CreateOwnership when change.Ownership is { } ownership:
                if (!ResourceKey(ownership.ResourceKey) || !await ActiveOwnerAsync(ownership.TeamKey, token))
                    return "invalid-owner";
                if (await _store.FindOwnershipAsync(ownership.ResourceKey, token) is not null) return "ownership-exists";
                await _store.CreateOwnershipAsync(ownership, actor, reason, version, token);
                return null;
            case WolfAuthGovernanceOperation.TransferOwnership when change.Ownership is { } ownership:
                if (!ResourceKey(ownership.ResourceKey) || !Key(change.ExpectedTeamKey) ||
                    !await ActiveOwnerAsync(ownership.TeamKey, token)) return "invalid-owner";
                var current = await _store.FindOwnershipAsync(ownership.ResourceKey, token);
                if (current is null || current.TeamKey != change.ExpectedTeamKey) return "ownership-conflict";
                await _store.TransferOwnershipAsync(ownership.ResourceKey, change.ExpectedTeamKey,
                    ownership.TeamKey, actor, reason, version, token);
                return null;
            default:
                return "invalid-change";
        }
    }

    private async ValueTask<string?> ContextAsync(WolfAuthBoundedContext context, string? owner,
        WolfAuthSubjectId actor, string reason, string version, CancellationToken token)
    {
        if (!Key(context.ContextKey) || context.DisplayName?.Length > 300) return "invalid-context";
        await _store.CaptureContextChangeAsync(context.ContextKey, token);
        if (!context.IsActive && (await _store.GetServicesAsync(token))
            .Any(service => service.BoundedContextKey == context.ContextKey && service.IsActive))
            return "active-services";
        var ownershipError = await ValidateCatalogOwnerAsync(context.ResourceKey, owner, token);
        if (ownershipError is not null) return ownershipError;
        var createOwner = await _store.FindOwnershipAsync(context.ResourceKey, token) is null;
        await _store.UpsertContextAsync(context, token);
        if (createOwner) await _store.CreateOwnershipAsync(
            new WolfAuthResourceOwnership { ResourceKey = context.ResourceKey, TeamKey = owner! },
            actor, reason, version, token);
        return null;
    }

    private async ValueTask<string?> ServiceAsync(WolfAuthServiceDefinition service, string? owner,
        WolfAuthSubjectId actor, string reason, string version, CancellationToken token)
    {
        if (!Key(service.ServiceKey) || !Key(service.BoundedContextKey) || service.DisplayName?.Length > 300 ||
            service.PermissionKeys is null) return "invalid-service";
        await _store.CaptureContextChangeAsync(service.BoundedContextKey, token);
        var parent = await _store.FindContextAsync(service.BoundedContextKey, token);
        if (parent is null || service.IsActive && !parent.IsActive) return "invalid-context";
        if (service.PermissionKeys.Distinct().Count() != service.PermissionKeys.Count) return "duplicate-permission";
        foreach (var permission in service.PermissionKeys)
            if (!await KnownPermissionAsync(permission, token)) return "unknown-permission";
        var ownershipError = await ValidateCatalogOwnerAsync(service.ResourceKey, owner, token);
        if (ownershipError is not null) return ownershipError;
        var createOwner = await _store.FindOwnershipAsync(service.ResourceKey, token) is null;
        await _store.UpsertServiceAsync(service, token);
        if (createOwner) await _store.CreateOwnershipAsync(
            new WolfAuthResourceOwnership { ResourceKey = service.ResourceKey, TeamKey = owner! },
            actor, reason, version, token);
        return null;
    }

    private async ValueTask<string?> ValidateCatalogOwnerAsync(string resource, string? requested, CancellationToken token)
    {
        var current = await _store.FindOwnershipAsync(resource, token);
        if (current is not null)
        {
            if (requested is not null && requested != current.TeamKey) return "explicit-transfer-required";
            return await ActiveOwnerAsync(current.TeamKey, token) ? null : "invalid-owner";
        }
        return requested is not null && await ActiveOwnerAsync(requested, token) ? null : "invalid-owner";
    }

    private async ValueTask<bool> ActiveOwnerAsync(string teamKey, CancellationToken token)
    {
        if (!Key(teamKey) || (await _store.FindTeamAsync(teamKey, token))?.IsActive != true) return false;
        var state = await _store.ReadLocalStateAsync(token);
        return state.TeamMemberships.Any(member => member.TeamKey == teamKey &&
            state.Subjects.Any(subject => subject.IsActive && subject.Subject.SubjectId == member.SubjectId));
    }

    private async ValueTask<bool> KnownPermissionAsync(WolfAuthPermissionKey key, CancellationToken token) =>
        Key(key.Value) && (_registry.TryGetPermission(key, out _) || await _store.FindPermissionAsync(key, token) is not null);

    private bool Key(string? value) => !string.IsNullOrWhiteSpace(value) && value.Length <= 200;
    private bool ResourceKey(string? value) => !string.IsNullOrWhiteSpace(value) && value.Length <= 300;
}
