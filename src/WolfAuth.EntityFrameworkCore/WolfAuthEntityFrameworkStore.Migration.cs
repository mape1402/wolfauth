using System.Text.Json;
using Microsoft.EntityFrameworkCore;

namespace WolfAuth.EntityFrameworkCore;

/// <summary>Stages a complete policy replacement without replacing identities or audit history.</summary>
public sealed partial class WolfAuthEntityFrameworkStore
{
    /// <inheritdoc />
    public async ValueTask<long> GetPolicyRevisionAsync(CancellationToken cancellationToken = default) =>
        await _dbContext.PolicyStateRevisions.AsNoTracking().Where(item => item.StateKey == "authorization")
            .Select(item => item.Revision).SingleOrDefaultAsync(cancellationToken);

    /// <inheritdoc />
    public async ValueTask StagePolicyReplacementAsync(WolfAuthGovernanceSnapshot state, long expectedRevision,
        CancellationToken cancellationToken = default)
    {
        var revision = await GetTrackedPolicyRevisionAsync(cancellationToken);
        if (revision.Revision != expectedRevision) throw new DbUpdateConcurrencyException("The policy state changed.");
        _policyReplacementStaged = true;
        await SynchronizeAsync(_dbContext.GovernanceContexts, state.Contexts.Select(item => new WolfAuthBoundedContextEntity
        { ContextKey = item.ContextKey, DisplayName = item.DisplayName, IsActive = item.IsActive }).ToArray(), item => item.ContextKey, cancellationToken);
        await SynchronizeAsync(_dbContext.GovernanceServices, state.Services.Select(item => new WolfAuthServiceDefinitionEntity
        { ServiceKey = item.ServiceKey, BoundedContextKey = item.BoundedContextKey, DisplayName = item.DisplayName,
            IsActive = item.IsActive, PermissionsJson = JsonSerializer.Serialize(item.PermissionKeys.Select(key => key.Value)) }).ToArray(), item => item.ServiceKey, cancellationToken);
        await SynchronizeAsync(_dbContext.Teams, state.Teams.Select(item => new WolfAuthTeamEntity
        { TeamKey = item.TeamKey, DisplayName = item.DisplayName, IsActive = item.IsActive }).ToArray(), item => item.TeamKey, cancellationToken);
        await SynchronizeAsync(_dbContext.TeamMemberships, state.Memberships.Select(item => new WolfAuthTeamMembershipEntity
        { TeamKey = item.TeamKey, SubjectId = item.SubjectId.Value }).ToArray(), item => (item.TeamKey, item.SubjectId), cancellationToken);
        await SynchronizeAsync(_dbContext.ResourceOwnerships, state.Ownerships.Select(item => new WolfAuthResourceOwnershipEntity
        { ResourceKey = item.ResourceKey, TeamKey = item.TeamKey }).ToArray(), item => item.ResourceKey, cancellationToken);
        await SynchronizeAsync(_dbContext.Permissions, state.Permissions.Select(item => new WolfAuthPermissionEntity
        { PermissionKey = item.Key.Value, DefinitionJson = SerializePermission(item) }).ToArray(), item => item.PermissionKey, cancellationToken);
        await SynchronizeAsync(_dbContext.Roles, state.Roles.Select(item => new WolfAuthRoleEntity
        { RoleKey = item.Key.Value, DefinitionJson = SerializeRole(item) }).ToArray(), item => item.RoleKey, cancellationToken);
        await SynchronizeAsync(_dbContext.Assignments, state.Assignments.Select(ToEntity).ToArray(), item => item.AssignmentId, cancellationToken);
    }

    private async ValueTask<WolfAuthPolicyStateRevisionEntity> GetTrackedPolicyRevisionAsync(CancellationToken token)
    {
        var row = await _dbContext.PolicyStateRevisions.FindAsync(["authorization"], token);
        if (row is not null) return row;
        row = new() { StateKey = "authorization" };
        _dbContext.PolicyStateRevisions.Add(row);
        return row;
    }

    private async ValueTask SynchronizeAsync<TEntity, TKey>(DbSet<TEntity> set, IReadOnlyList<TEntity> desired,
        Func<TEntity, TKey> key, CancellationToken token) where TEntity : class where TKey : notnull
    {
        var current = (await set.ToArrayAsync(token)).ToDictionary(key);
        var wanted = desired.Select(key).ToHashSet();
        set.RemoveRange(current.Where(item => !wanted.Contains(item.Key)).Select(item => item.Value));
        foreach (var item in desired)
        {
            if (!current.TryGetValue(key(item), out var existing)) set.Add(item);
            else
            {
                var entry = _dbContext.Entry(existing);
                var revision = entry.Metadata.FindProperty("GovernanceRevision");
                var previous = revision is null ? 0L : (long)entry.Property("GovernanceRevision").CurrentValue!;
                entry.CurrentValues.SetValues(item);
                if (revision is not null) entry.Property("GovernanceRevision").CurrentValue = checked(previous + 1);
            }
        }
    }
}
