using System.Text.Json;
using Microsoft.EntityFrameworkCore;

namespace WolfAuth.EntityFrameworkCore;

/// <summary>
/// Implements WolfAuth persistence contracts with Entity Framework Core.
/// </summary>
public sealed partial class WolfAuthEntityFrameworkStore :
    IWolfAuthPolicyMigrationStore,
    IWolfAuthGovernanceStore,
    IWolfAuthAuthorizationStore,
    IWolfAuthSubjectStore,
    IWolfAuthAssignmentStore,
    IWolfAuthTeamStore,
    IWolfAuthCatalogStore,
    IWolfAuthResourceOwnershipStore,
    IWolfAuthLocalStateReader,
    IWolfAuthAuditStore,
    IWolfAuthUnitOfWork
{
    private readonly WolfAuthDbContext _dbContext;
    private readonly WolfAuthAuditContext _auditContext;
    private bool _policyReplacementStaged;

    /// <summary>Preserves the original store constructor for compiled consumers.</summary>
    public WolfAuthEntityFrameworkStore(WolfAuthDbContext dbContext) : this(dbContext, null) { }

    /// <summary>
    /// Initializes a new instance of the <see cref="WolfAuthEntityFrameworkStore"/> class.
    /// </summary>
    /// <param name="dbContext">The WolfAuth database context.</param>
    /// <param name="auditContext">The correlation shared with the host operation.</param>
    public WolfAuthEntityFrameworkStore(WolfAuthDbContext dbContext, WolfAuthAuditContext? auditContext = null)
    {
        _dbContext = dbContext;
        _auditContext = auditContext ?? new();
    }

    /// <inheritdoc />
    public async ValueTask<bool> IsKnownSubjectAsync(
        WolfAuthSubject subject,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(subject);

        return await _dbContext.Subjects.AnyAsync(
            storedSubject => storedSubject.SubjectId == subject.SubjectId.ToString() &&
                storedSubject.IsActive,
            cancellationToken);
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<WolfAuthAssignment>> GetAssignmentsAsync(
        WolfAuthSubject subject,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(subject);

        var subjectId = subject.SubjectId.ToString();
        var groupKeys = subject.Groups
            .Select(group => group.ExternalGroupId.ToString())
            .ToArray();
        var assignments = await _dbContext.Assignments
            .Where(assignment =>
                (assignment.TargetKind == (int)WolfAuthAssignmentTargetKind.Subject &&
                    assignment.SubjectId == subjectId) ||
                (assignment.TargetKind == (int)WolfAuthAssignmentTargetKind.ExternalGroup &&
                    assignment.ExternalGroupKey != null &&
                    groupKeys.Contains(assignment.ExternalGroupKey)) ||
                assignment.TargetKind == (int)WolfAuthAssignmentTargetKind.DefaultAuthenticatedSubject)
            .ToArrayAsync(cancellationToken);

        return assignments.Select(ToAssignment).ToArray();
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<WolfAuthAssignment>> GetAssignmentsAsync(
        CancellationToken cancellationToken = default)
    {
        var assignments = await _dbContext.Assignments.ToArrayAsync(cancellationToken);
        return assignments.Select(ToAssignment).ToArray();
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthAssignment?> FindAssignmentAsync(
        string assignmentId,
        CancellationToken cancellationToken = default)
    {
        var assignment = await _dbContext.Assignments.FindAsync([assignmentId], cancellationToken);
        return assignment is null ? null : ToAssignment(assignment);
    }

    /// <inheritdoc />
    public async ValueTask UpsertAssignmentAsync(
        WolfAuthAssignment assignment,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(assignment);

        var entity = await _dbContext.Assignments.FindAsync([assignment.AssignmentId], cancellationToken);
        if (entity is null)
        {
            _dbContext.Assignments.Add(ToEntity(assignment));
            return;
        }

        CopyAssignment(assignment, entity);
    }

    /// <inheritdoc />
    public async ValueTask<bool> RemoveAssignmentAsync(
        string assignmentId,
        CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.Assignments.FindAsync([assignmentId], cancellationToken);
        if (entity is null)
        {
            return false;
        }

        _dbContext.Assignments.Remove(entity);
        return true;
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthStoredSubject?> FindSubjectAsync(
        WolfAuthSubjectId subjectId,
        CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.Subjects.FindAsync([subjectId.ToString()], cancellationToken);
        return entity is null ? null : ToStoredSubject(entity);
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthStoredSubject?> FindSubjectByExternalIdAsync(
        WolfAuthProviderKey provider,
        WolfAuthExternalUserId externalUserId,
        CancellationToken cancellationToken = default)
    {
        var providerValue = provider.ToString();
        var externalUserIdValue = externalUserId.ToString();
        var entity = await _dbContext.Subjects.FirstOrDefaultAsync(
            subject => subject.Provider == providerValue &&
                subject.ExternalUserId == externalUserIdValue,
            cancellationToken);

        return entity is null ? null : ToStoredSubject(entity);
    }

    /// <inheritdoc />
    public async ValueTask UpsertSubjectAsync(
        WolfAuthStoredSubject subject,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(subject);

        var entity = await _dbContext.Subjects.FindAsync(
            [subject.Subject.SubjectId.ToString()],
            cancellationToken);
        if (entity is null)
        {
            _dbContext.Subjects.Add(ToEntity(subject));
            return;
        }

        CopySubject(subject, entity);
    }

    /// <inheritdoc />
    public async ValueTask<bool> DeactivateSubjectAsync(
        WolfAuthSubjectId subjectId,
        CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.Subjects.FindAsync([subjectId.ToString()], cancellationToken);
        if (entity is null)
        {
            return false;
        }

        entity.IsActive = false;
        entity.UpdatedAt = DateTimeOffset.UtcNow;
        return true;
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthTeam?> FindTeamAsync(
        string teamKey,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(teamKey);

        var entity = await _dbContext.Teams.FindAsync([teamKey], cancellationToken);
        return entity is null
            ? null
            : new WolfAuthTeam
            {
                TeamKey = entity.TeamKey,
                DisplayName = entity.DisplayName,
                IsActive = entity.IsActive
            };
    }

    /// <inheritdoc />
    public async ValueTask UpsertTeamAsync(
        WolfAuthTeam team,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(team);
        ArgumentException.ThrowIfNullOrWhiteSpace(team.TeamKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(team.DisplayName);

        var entity = await _dbContext.Teams.FindAsync([team.TeamKey], cancellationToken);
        if (entity is null)
        {
            _dbContext.Teams.Add(new WolfAuthTeamEntity
            {
                TeamKey = team.TeamKey,
                DisplayName = team.DisplayName,
                IsActive = team.IsActive
            });
            return;
        }

        entity.DisplayName = team.DisplayName;
        entity.IsActive = team.IsActive;
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<WolfAuthTeamMembership>> GetMembershipsAsync(
        string teamKey,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(teamKey);

        var memberships = await _dbContext.TeamMemberships
            .Where(membership => membership.TeamKey == teamKey)
            .ToArrayAsync(cancellationToken);
        return memberships.Select(membership => new WolfAuthTeamMembership
        {
            TeamKey = membership.TeamKey,
            SubjectId = new WolfAuthSubjectId(membership.SubjectId)
        }).ToArray();
    }

    /// <inheritdoc />
    public async ValueTask AddMembershipAsync(
        WolfAuthTeamMembership membership,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(membership);
        ArgumentException.ThrowIfNullOrWhiteSpace(membership.TeamKey);

        var team = await _dbContext.Teams.FindAsync([membership.TeamKey], cancellationToken);
        if (team is null || !team.IsActive)
        {
            throw new InvalidOperationException("Team membership requires an active team.");
        }

        var subjectId = membership.SubjectId.ToString();
        var subject = await _dbContext.Subjects.FindAsync([subjectId], cancellationToken);
        if (subject is null || !subject.IsActive)
        {
            throw new InvalidOperationException("Team membership requires an active subject.");
        }

        if (await _dbContext.TeamMemberships.FindAsync([membership.TeamKey, subjectId], cancellationToken) is null)
        {
            _dbContext.TeamMemberships.Add(new WolfAuthTeamMembershipEntity
            {
                TeamKey = membership.TeamKey,
                SubjectId = subjectId
            });
        }
    }

    /// <inheritdoc />
    public async ValueTask<bool> RemoveMembershipAsync(
        string teamKey,
        WolfAuthSubjectId subjectId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(teamKey);

        var entity = await _dbContext.TeamMemberships.FindAsync(
            [teamKey, subjectId.ToString()], cancellationToken);
        if (entity is null)
        {
            return false;
        }

        _dbContext.TeamMemberships.Remove(entity);
        return true;
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthPermission?> FindPermissionAsync(
        WolfAuthPermissionKey key,
        CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.Permissions.FindAsync([key.ToString()], cancellationToken);
        return entity is null ? null : ReadPermission(entity);
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<WolfAuthPermission>> GetPermissionsAsync(
        CancellationToken cancellationToken = default)
    {
        var entities = await _dbContext.Permissions
            .OrderBy(permission => permission.PermissionKey)
            .ToArrayAsync(cancellationToken);
        return entities.Select(ReadPermission).ToArray();
    }

    /// <inheritdoc />
    public async ValueTask UpsertPermissionAsync(
        WolfAuthPermission permission,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(permission);
        if (permission.Version < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(permission), "Permission version must be positive.");
        }

        var key = permission.Key.ToString();
        var entity = await _dbContext.Permissions.FindAsync([key], cancellationToken);
        if (entity is null)
        {
            _dbContext.Permissions.Add(new WolfAuthPermissionEntity
            {
                PermissionKey = key,
                DefinitionJson = SerializePermission(permission)
            });
            return;
        }

        entity.DefinitionJson = SerializePermission(permission);
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthRole?> FindRoleAsync(
        WolfAuthRoleKey key,
        CancellationToken cancellationToken = default)
    {
        var entity = await _dbContext.Roles.FindAsync([key.ToString()], cancellationToken);
        return entity is null ? null : ReadRole(entity);
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<WolfAuthRole>> GetRolesAsync(
        CancellationToken cancellationToken = default)
    {
        var entities = await _dbContext.Roles
            .OrderBy(role => role.RoleKey)
            .ToArrayAsync(cancellationToken);
        return entities.Select(ReadRole).ToArray();
    }

    /// <inheritdoc />
    public async ValueTask UpsertRoleAsync(
        WolfAuthRole role,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(role);

        var key = role.Key.ToString();
        var entity = await _dbContext.Roles.FindAsync([key], cancellationToken);
        if (entity is null)
        {
            _dbContext.Roles.Add(new WolfAuthRoleEntity
            {
                RoleKey = key,
                DefinitionJson = SerializeRole(role)
            });
            return;
        }

        entity.DefinitionJson = SerializeRole(role);
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthResourceOwnership?> FindOwnershipAsync(
        string resourceKey,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(resourceKey);
        var entity = await _dbContext.ResourceOwnerships.FindAsync([resourceKey], cancellationToken);
        return entity is null
            ? null
            : new WolfAuthResourceOwnership { ResourceKey = entity.ResourceKey, TeamKey = entity.TeamKey };
    }

    /// <inheritdoc />
    public async ValueTask CreateOwnershipAsync(
        WolfAuthResourceOwnership ownership,
        WolfAuthSubjectId actorSubjectId,
        string reason,
        string policyVersion,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ownership);
        ValidateOwnershipChange(ownership.ResourceKey, ownership.TeamKey, actorSubjectId, reason, policyVersion);
        await RequireActiveTeamAsync(ownership.TeamKey, cancellationToken);

        if (await _dbContext.ResourceOwnerships.FindAsync([ownership.ResourceKey], cancellationToken) is not null)
        {
            throw new InvalidOperationException("The resource already has an owner.");
        }

        _dbContext.ResourceOwnerships.Add(new WolfAuthResourceOwnershipEntity
        {
            ResourceKey = ownership.ResourceKey,
            TeamKey = ownership.TeamKey
        });
        StageOwnershipAudit(WolfAuthAuditAction.ResourceOwnershipCreated, ownership.ResourceKey,
            null, ownership.TeamKey, actorSubjectId, reason, policyVersion);
    }

    /// <inheritdoc />
    public async ValueTask TransferOwnershipAsync(
        string resourceKey,
        string expectedTeamKey,
        string newTeamKey,
        WolfAuthSubjectId actorSubjectId,
        string reason,
        string policyVersion,
        CancellationToken cancellationToken = default)
    {
        ValidateOwnershipChange(resourceKey, newTeamKey, actorSubjectId, reason, policyVersion);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedTeamKey);
        var entity = await _dbContext.ResourceOwnerships.FindAsync([resourceKey], cancellationToken);
        if (entity is null || entity.TeamKey != expectedTeamKey || entity.TeamKey == newTeamKey)
        {
            throw new InvalidOperationException("The resource owner does not match the expected team.");
        }

        await RequireActiveTeamAsync(newTeamKey, cancellationToken);
        entity.TeamKey = newTeamKey;
        StageOwnershipAudit(WolfAuthAuditAction.ResourceOwnershipTransferred, resourceKey,
            expectedTeamKey, newTeamKey, actorSubjectId, reason, policyVersion);
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthLocalStateSnapshot> ReadLocalStateAsync(
        CancellationToken cancellationToken = default)
    {
        var subjects = await _dbContext.Subjects.AsNoTracking()
            .OrderBy(subject => subject.SubjectId).ToArrayAsync(cancellationToken);
        var teams = await _dbContext.Teams.AsNoTracking()
            .OrderBy(team => team.TeamKey).ToArrayAsync(cancellationToken);
        var memberships = await _dbContext.TeamMemberships.AsNoTracking()
            .OrderBy(membership => membership.TeamKey).ThenBy(membership => membership.SubjectId)
            .ToArrayAsync(cancellationToken);
        var permissions = await _dbContext.Permissions.AsNoTracking()
            .OrderBy(permission => permission.PermissionKey).ToArrayAsync(cancellationToken);
        var roles = await _dbContext.Roles.AsNoTracking()
            .OrderBy(role => role.RoleKey).ToArrayAsync(cancellationToken);
        var assignments = await _dbContext.Assignments.AsNoTracking()
            .OrderBy(assignment => assignment.AssignmentId).ToArrayAsync(cancellationToken);
        var owners = await _dbContext.ResourceOwnerships.AsNoTracking()
            .OrderBy(ownership => ownership.ResourceKey).ToArrayAsync(cancellationToken);

        return new WolfAuthLocalStateSnapshot
        {
            Subjects = subjects.Select(ToStoredSubject).ToArray(),
            Teams = teams.Select(team => new WolfAuthTeam
            {
                TeamKey = team.TeamKey,
                DisplayName = team.DisplayName,
                IsActive = team.IsActive
            }).ToArray(),
            TeamMemberships = memberships.Select(membership => new WolfAuthTeamMembership
            {
                TeamKey = membership.TeamKey,
                SubjectId = new WolfAuthSubjectId(membership.SubjectId)
            }).ToArray(),
            Permissions = permissions.Select(ReadPermission).ToArray(),
            Roles = roles.Select(ReadRole).ToArray(),
            Assignments = assignments.Select(ToAssignment).ToArray(),
            ResourceOwnerships = owners.Select(ownership => new WolfAuthResourceOwnership
            {
                ResourceKey = ownership.ResourceKey,
                TeamKey = ownership.TeamKey
            }).ToArray(),
            RecentAudit = await GetRecentAsync(cancellationToken: cancellationToken)
        };
    }

    private async ValueTask RequireActiveTeamAsync(string teamKey, CancellationToken cancellationToken)
    {
        var team = await _dbContext.Teams.FindAsync([teamKey], cancellationToken);
        if (team is null || !team.IsActive)
        {
            throw new InvalidOperationException("Resource ownership requires an active team.");
        }
    }

    private static void ValidateOwnershipChange(
        string resourceKey, string teamKey, WolfAuthSubjectId actorSubjectId,
        string reason, string policyVersion)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(resourceKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(teamKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(actorSubjectId.ToString());
        ArgumentException.ThrowIfNullOrWhiteSpace(reason);
        ArgumentException.ThrowIfNullOrWhiteSpace(policyVersion);
    }

    private void StageOwnershipAudit(
        WolfAuthAuditAction action, string resourceKey, string? previousTeamKey,
        string newTeamKey, WolfAuthSubjectId actorSubjectId, string reason, string policyVersion)
    {
        _dbContext.AuditRecords.Add(ToEntity(new WolfAuthAuditRecord
        {
            Action = action,
            ActorSubjectId = actorSubjectId,
            Message = resourceKey,
            Metadata = new Dictionary<string, string>
            {
                ["resourceKey"] = resourceKey,
                ["correlationId"] = _auditContext.CorrelationId.ToString("n"),
                ["previousTeamKey"] = previousTeamKey ?? string.Empty,
                ["newTeamKey"] = newTeamKey,
                ["reason"] = reason,
                ["policyVersion"] = policyVersion
            }
        }));
    }

    /// <inheritdoc />
    public ValueTask AppendAsync(
        WolfAuthAuditRecord record,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        cancellationToken.ThrowIfCancellationRequested();

        _dbContext.AuditRecords.Add(ToEntity(record));
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<WolfAuthAuditRecord>> GetRecentAsync(
        int take = 100,
        CancellationToken cancellationToken = default)
    {
        var entities = await _dbContext.AuditRecords
            .OrderByDescending(record => record.OccurredAt)
            .Take(Math.Max(0, take))
            .ToArrayAsync(cancellationToken);

        return entities.Select(ToAuditRecord).ToArray();
    }

    /// <inheritdoc />
    public async ValueTask<int> CommitAsync(CancellationToken cancellationToken = default)
    {
        var policyChanged = _policyReplacementStaged || _dbContext.ChangeTracker.Entries().Any(entry =>
            (entry.State is EntityState.Added or EntityState.Modified or EntityState.Deleted) &&
            (entry.Entity is WolfAuthSubjectEntity or WolfAuthAssignmentEntity or WolfAuthTeamEntity or
                WolfAuthTeamMembershipEntity or WolfAuthPermissionEntity or WolfAuthRoleEntity or
                WolfAuthResourceOwnershipEntity or WolfAuthBoundedContextEntity or WolfAuthServiceDefinitionEntity));
        if (policyChanged)
        {
            var revision = await GetTrackedPolicyRevisionAsync(cancellationToken);
            if (revision.Revision != await GetPolicyRevisionAsync(cancellationToken))
                throw new DbUpdateConcurrencyException("The policy state changed.");
            revision.Revision = checked(revision.Revision + 1);
        }
        var count = await _dbContext.SaveChangesAsync(cancellationToken);
        _policyReplacementStaged = false;
        return count - (policyChanged ? 1 : 0);
    }

    /// <summary>
    /// Maps a subject entity into a stored subject.
    /// </summary>
    /// <param name="entity">The subject entity.</param>
    /// <returns>The mapped stored subject.</returns>
    private static WolfAuthStoredSubject ToStoredSubject(WolfAuthSubjectEntity entity)
    {
        return new WolfAuthStoredSubject
        {
            Subject = new WolfAuthSubject
            {
                SubjectId = entity.SubjectId,
                Provider = entity.Provider,
                ExternalUserId = entity.ExternalUserId,
                DisplayName = entity.DisplayName,
                Email = entity.Email,
                UserPrincipalName = entity.UserPrincipalName,
                Claims = Deserialize<WolfAuthClaim>(entity.ClaimsJson),
                Groups = Deserialize<WolfAuthExternalGroup>(entity.GroupsJson)
            },
            IsActive = entity.IsActive,
            CreatedAt = entity.CreatedAt,
            UpdatedAt = entity.UpdatedAt
        };
    }

    /// <summary>
    /// Maps a stored subject into an entity.
    /// </summary>
    /// <param name="subject">The stored subject.</param>
    /// <returns>The mapped subject entity.</returns>
    private static WolfAuthSubjectEntity ToEntity(WolfAuthStoredSubject subject)
    {
        var entity = new WolfAuthSubjectEntity();
        CopySubject(subject, entity);
        return entity;
    }

    /// <summary>
    /// Copies a stored subject into an existing entity.
    /// </summary>
    /// <param name="subject">The stored subject.</param>
    /// <param name="entity">The subject entity.</param>
    private static void CopySubject(WolfAuthStoredSubject subject, WolfAuthSubjectEntity entity)
    {
        entity.SubjectId = subject.Subject.SubjectId.ToString();
        entity.Provider = subject.Subject.Provider.ToString();
        entity.ExternalUserId = subject.Subject.ExternalUserId.ToString();
        entity.DisplayName = subject.Subject.DisplayName;
        entity.Email = subject.Subject.Email;
        entity.UserPrincipalName = subject.Subject.UserPrincipalName;
        entity.ClaimsJson = JsonSerializer.Serialize(subject.Subject.Claims);
        entity.GroupsJson = JsonSerializer.Serialize(subject.Subject.Groups);
        entity.IsActive = subject.IsActive;
        entity.CreatedAt = subject.CreatedAt;
        entity.UpdatedAt = subject.UpdatedAt;
    }

    /// <summary>
    /// Maps an assignment entity into a contract assignment.
    /// </summary>
    /// <param name="entity">The assignment entity.</param>
    /// <returns>The mapped assignment.</returns>
    private static WolfAuthAssignment ToAssignment(WolfAuthAssignmentEntity entity)
    {
        return new WolfAuthAssignment
        {
            AssignmentId = entity.AssignmentId,
            TargetKind = (WolfAuthAssignmentTargetKind)entity.TargetKind,
            SubjectId = string.IsNullOrWhiteSpace(entity.SubjectId)
                ? (WolfAuthSubjectId?)null
                : new WolfAuthSubjectId(entity.SubjectId),
            ExternalGroupKey = string.IsNullOrWhiteSpace(entity.ExternalGroupKey)
                ? (WolfAuthExternalGroupKey?)null
                : new WolfAuthExternalGroupKey(entity.ExternalGroupKey),
            GrantKind = (WolfAuthAssignmentGrantKind)entity.GrantKind,
            PermissionKey = string.IsNullOrWhiteSpace(entity.PermissionKey)
                ? (WolfAuthPermissionKey?)null
                : new WolfAuthPermissionKey(entity.PermissionKey),
            RoleKey = string.IsNullOrWhiteSpace(entity.RoleKey)
                ? (WolfAuthRoleKey?)null
                : new WolfAuthRoleKey(entity.RoleKey),
            ScopeKey = string.IsNullOrWhiteSpace(entity.ScopeKey)
                ? WolfAuthScopeKey.Global
                : new WolfAuthScopeKey(entity.ScopeKey),
            ResourceKey = entity.ResourceKey,
            Source = entity.Source
        };
    }

    /// <summary>
    /// Maps a contract assignment into an entity.
    /// </summary>
    /// <param name="assignment">The assignment to map.</param>
    /// <returns>The mapped assignment entity.</returns>
    private static WolfAuthAssignmentEntity ToEntity(WolfAuthAssignment assignment)
    {
        var entity = new WolfAuthAssignmentEntity();
        CopyAssignment(assignment, entity);
        return entity;
    }

    /// <summary>
    /// Copies a contract assignment into an existing entity.
    /// </summary>
    /// <param name="assignment">The assignment to copy.</param>
    /// <param name="entity">The destination entity.</param>
    private static void CopyAssignment(WolfAuthAssignment assignment, WolfAuthAssignmentEntity entity)
    {
        entity.AssignmentId = assignment.AssignmentId;
        entity.TargetKind = (int)assignment.TargetKind;
        entity.SubjectId = assignment.SubjectId?.ToString();
        entity.ExternalGroupKey = assignment.ExternalGroupKey?.ToString();
        entity.GrantKind = (int)assignment.GrantKind;
        entity.PermissionKey = assignment.PermissionKey?.ToString();
        entity.RoleKey = assignment.RoleKey?.ToString();
        entity.ScopeKey = assignment.ScopeKey.ToString();
        entity.ResourceKey = assignment.ResourceKey;
        entity.Source = assignment.Source;
    }

    /// <summary>
    /// Maps an audit record into an entity.
    /// </summary>
    /// <param name="record">The audit record.</param>
    /// <returns>The mapped audit entity.</returns>
    private static WolfAuthAuditRecordEntity ToEntity(WolfAuthAuditRecord record)
    {
        return new WolfAuthAuditRecordEntity
        {
            AuditId = record.AuditId,
            Action = (int)record.Action,
            SubjectId = record.SubjectId?.ToString(),
            ActorSubjectId = record.ActorSubjectId?.ToString(),
            Succeeded = record.Succeeded,
            Message = record.Message,
            MetadataJson = JsonSerializer.Serialize(record.Metadata),
            OccurredAt = record.OccurredAt
        };
    }

    /// <summary>
    /// Maps an audit entity into an audit record.
    /// </summary>
    /// <param name="entity">The audit entity.</param>
    /// <returns>The mapped audit record.</returns>
    private static WolfAuthAuditRecord ToAuditRecord(WolfAuthAuditRecordEntity entity)
    {
        return new WolfAuthAuditRecord
        {
            AuditId = entity.AuditId,
            Action = (WolfAuthAuditAction)entity.Action,
            SubjectId = string.IsNullOrWhiteSpace(entity.SubjectId)
                ? (WolfAuthSubjectId?)null
                : new WolfAuthSubjectId(entity.SubjectId),
            ActorSubjectId = string.IsNullOrWhiteSpace(entity.ActorSubjectId)
                ? (WolfAuthSubjectId?)null
                : new WolfAuthSubjectId(entity.ActorSubjectId),
            Succeeded = entity.Succeeded,
            Message = entity.Message,
            Metadata = DeserializeDictionary(entity.MetadataJson),
            OccurredAt = entity.OccurredAt
        };
    }

    /// <summary>
    /// Serializes a permission without relying on value-object JSON constructors.
    /// </summary>
    /// <param name="permission">The permission definition.</param>
    /// <returns>The persisted document.</returns>
    private static string SerializePermission(WolfAuthPermission permission)
    {
        return JsonSerializer.Serialize(new PermissionDocument
        {
            Version = permission.Version,
            IsDeprecated = permission.IsDeprecated,
            DisplayName = permission.DisplayName,
            Description = permission.Description,
            Category = permission.Category,
            RiskLevel = permission.RiskLevel,
            Tags = permission.Tags.ToArray()
        });
    }

    /// <summary>
    /// Reads a permission with its stable key from the entity.
    /// </summary>
    /// <param name="entity">The persisted entity.</param>
    /// <returns>The permission definition.</returns>
    private static WolfAuthPermission ReadPermission(WolfAuthPermissionEntity entity)
    {
        var document = JsonSerializer.Deserialize<PermissionDocument>(entity.DefinitionJson)
            ?? throw new InvalidOperationException("The persisted WolfAuth permission is empty.");
        if (document.Version < 0)
        {
            throw new InvalidOperationException("The persisted WolfAuth permission version is invalid.");
        }
        return new WolfAuthPermission
        {
            Key = new WolfAuthPermissionKey(entity.PermissionKey),
            Version = document.Version == 0 ? 1 : document.Version,
            IsDeprecated = document.IsDeprecated,
            DisplayName = document.DisplayName,
            Description = document.Description,
            Category = document.Category,
            RiskLevel = document.RiskLevel,
            Tags = document.Tags
        };
    }

    /// <summary>
    /// Serializes role grants with explicit string keys.
    /// </summary>
    /// <param name="role">The role definition.</param>
    /// <returns>The persisted document.</returns>
    private static string SerializeRole(WolfAuthRole role)
    {
        return JsonSerializer.Serialize(new RoleDocument
        {
            DisplayName = role.DisplayName,
            Description = role.Description,
            IsSystem = role.IsSystem,
            Permissions = role.Permissions.Select(grant => new GrantDocument
            {
                PermissionKey = grant.PermissionKey.ToString(),
                ScopeKey = grant.ScopeKey.ToString(),
                ResourceKey = grant.ResourceKey,
                Source = grant.Source,
                RoleKey = grant.RoleKey?.ToString(),
                ExternalGroupKey = grant.ExternalGroupKey?.ToString()
            }).ToArray()
        });
    }

    /// <summary>
    /// Reads a role and reconstructs its typed grants.
    /// </summary>
    /// <param name="entity">The persisted entity.</param>
    /// <returns>The role definition.</returns>
    private static WolfAuthRole ReadRole(WolfAuthRoleEntity entity)
    {
        var document = JsonSerializer.Deserialize<RoleDocument>(entity.DefinitionJson)
            ?? throw new InvalidOperationException("The persisted WolfAuth role is empty.");
        return new WolfAuthRole
        {
            Key = new WolfAuthRoleKey(entity.RoleKey),
            DisplayName = document.DisplayName,
            Description = document.Description,
            IsSystem = document.IsSystem,
            Permissions = document.Permissions.Select(grant => new WolfAuthPermissionGrant
            {
                PermissionKey = new WolfAuthPermissionKey(grant.PermissionKey),
                ScopeKey = new WolfAuthScopeKey(grant.ScopeKey),
                ResourceKey = grant.ResourceKey,
                Source = grant.Source,
                RoleKey = string.IsNullOrWhiteSpace(grant.RoleKey)
                    ? (WolfAuthRoleKey?)null
                    : new WolfAuthRoleKey(grant.RoleKey),
                ExternalGroupKey = string.IsNullOrWhiteSpace(grant.ExternalGroupKey)
                    ? (WolfAuthExternalGroupKey?)null
                    : new WolfAuthExternalGroupKey(grant.ExternalGroupKey)
            }).ToArray()
        };
    }

    private sealed class PermissionDocument
    {
        public int Version { get; set; }
        public bool IsDeprecated { get; set; }
        public string? DisplayName { get; set; }
        public string? Description { get; set; }
        public string? Category { get; set; }
        public WolfAuthPermissionRiskLevel RiskLevel { get; set; }
        public string[] Tags { get; set; } = [];
    }

    private sealed class RoleDocument
    {
        public string? DisplayName { get; set; }
        public string? Description { get; set; }
        public bool IsSystem { get; set; }
        public GrantDocument[] Permissions { get; set; } = [];
    }

    private sealed class GrantDocument
    {
        public string PermissionKey { get; set; } = string.Empty;
        public string ScopeKey { get; set; } = string.Empty;
        public string? ResourceKey { get; set; }
        public WolfAuthGrantSource Source { get; set; }
        public string? RoleKey { get; set; }
        public string? ExternalGroupKey { get; set; }
    }

    /// <summary>
    /// Deserializes a JSON array.
    /// </summary>
    /// <typeparam name="T">The array item type.</typeparam>
    /// <param name="json">The serialized JSON array.</param>
    /// <returns>The deserialized items.</returns>
    private static IReadOnlyList<T> Deserialize<T>(string json)
    {
        return JsonSerializer.Deserialize<IReadOnlyList<T>>(json) ?? [];
    }

    /// <summary>
    /// Deserializes a JSON dictionary.
    /// </summary>
    /// <param name="json">The serialized JSON dictionary.</param>
    /// <returns>The deserialized dictionary.</returns>
    private static IReadOnlyDictionary<string, string> DeserializeDictionary(string json)
    {
        return JsonSerializer.Deserialize<IReadOnlyDictionary<string, string>>(json) ??
            new Dictionary<string, string>();
    }
}
