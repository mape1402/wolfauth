using Microsoft.EntityFrameworkCore;
using WolfAuth.EntityFrameworkCore;

namespace WolfAuth.Tests.EntityFrameworkCore;

/// <summary>
/// Tests the Entity Framework Core WolfAuth store.
/// </summary>
public sealed class WolfAuthEntityFrameworkStoreTests
{
    /// <summary>
    /// Verifies that a resource-limited administrator role does not override another resource's owner.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_ResourceLimitedAdminCannotOverrideOtherResource()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        var registry = new WolfAuthPermissionRegistryBuilder()
            .AddPermission("projects.edit")
            .AddRole(WolfAuthRoleKey.Administrator, role =>
                role.AddPermission("projects.edit", resourceKey: "project:42"))
            .Build();
        var subject = new WolfAuthSubject
        { SubjectId = "admin", Provider = "test", ExternalUserId = "admin" };
        await store.UpsertSubjectAsync(new WolfAuthStoredSubject { Subject = subject });
        await store.UpsertAssignmentAsync(new WolfAuthAssignment
        {
            AssignmentId = "admin-role",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = subject.SubjectId,
            GrantKind = WolfAuthAssignmentGrantKind.Role,
            RoleKey = WolfAuthRoleKey.Administrator
        });
        await store.UpsertAssignmentAsync(new WolfAuthAssignment
        {
            AssignmentId = "direct-permission",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = subject.SubjectId,
            GrantKind = WolfAuthAssignmentGrantKind.Permission,
            PermissionKey = "projects.edit"
        });
        await store.UpsertTeamAsync(new WolfAuthTeam { TeamKey = "team-a", DisplayName = "Team A" });
        await store.CommitAsync();
        await store.CreateOwnershipAsync(new WolfAuthResourceOwnership
        { ResourceKey = "project:43", TeamKey = "team-a" }, "admin", "Initial owner", "policy-1");
        await store.CommitAsync();
        var evaluator = new WolfAuthEvaluator(registry,
            new WolfAuthEffectiveAccessResolver(store, registry),
            ownershipStore: store, teamStore: store);

        var result = await evaluator.CanAsync(WolfAuthEvaluationContext.ForPermission(
            subject, "projects.edit", resource: new WolfAuthResourceReference { ResourceKey = "project:43" })
            with { PolicyVersion = "policy-1" });

        Assert.Equal(WolfAuthEvaluationReason.DeniedResourceOwnership, result.Reason);
    }

    /// <summary>
    /// Verifies resource decisions require permission and ownership, with an audited administrator override.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_EvaluatesResourceOwnershipAndAuditsDecisions()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        var registry = new WolfAuthPermissionRegistryBuilder()
            .AddPermission("projects.edit")
            .AddRole(WolfAuthRoleKey.Administrator, role => role.AddPermission("projects.edit"))
            .Build();
        var subjects = new[] { "owner", "outsider", "admin", "ungranted" };
        foreach (var subjectId in subjects)
        {
            await store.UpsertSubjectAsync(new WolfAuthStoredSubject
            {
                Subject = new WolfAuthSubject
                { SubjectId = subjectId, Provider = "test", ExternalUserId = subjectId }
            });
        }

        foreach (var subjectId in new[] { "owner", "outsider" })
        {
            await store.UpsertAssignmentAsync(new WolfAuthAssignment
            {
                AssignmentId = $"permission-{subjectId}",
                TargetKind = WolfAuthAssignmentTargetKind.Subject,
                SubjectId = subjectId,
                GrantKind = WolfAuthAssignmentGrantKind.Permission,
                PermissionKey = "projects.edit",
                ResourceKey = subjectId == "owner" ? "project:42" : null
            });
        }

        await store.UpsertAssignmentAsync(new WolfAuthAssignment
        {
            AssignmentId = "role-admin",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = "admin",
            GrantKind = WolfAuthAssignmentGrantKind.Role,
            RoleKey = WolfAuthRoleKey.Administrator
        });
        await store.UpsertTeamAsync(new WolfAuthTeam { TeamKey = "team-a", DisplayName = "Team A" });
        await store.CommitAsync();
        await store.AddMembershipAsync(new WolfAuthTeamMembership
        { TeamKey = "team-a", SubjectId = "owner" });
        await store.CreateOwnershipAsync(new WolfAuthResourceOwnership
        { ResourceKey = "project:42", TeamKey = "team-a" }, "admin", "Initial owner", "policy-1");
        await store.CommitAsync();

        var evaluator = new WolfAuthAuditingEvaluator(
            new WolfAuthEvaluator(registry, new WolfAuthEffectiveAccessResolver(store, registry),
                ownershipStore: store, teamStore: store), store);

        async Task<WolfAuthEvaluationResult> Evaluate(string subjectId) =>
            await evaluator.CanAsync(WolfAuthEvaluationContext.ForPermission(
                new WolfAuthSubject { SubjectId = subjectId, Provider = "test", ExternalUserId = subjectId },
                "projects.edit", resource: new WolfAuthResourceReference { ResourceKey = "project:42" })
                with { PolicyVersion = "policy-1" });

        var owner = await Evaluate("owner");
        var outsider = await Evaluate("outsider");
        var admin = await Evaluate("admin");
        var ungranted = await Evaluate("ungranted");
        await store.CommitAsync();

        Assert.Equal(WolfAuthEvaluationReason.AllowedByResourceOwner, owner.Reason);
        Assert.Equal("project:42", (await store.FindAssignmentAsync("permission-owner"))?.ResourceKey);
        Assert.Equal(WolfAuthEvaluationReason.DeniedResourceOwnership, outsider.Reason);
        Assert.False(outsider.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.AllowedByAdministratorOverride, admin.Reason);
        Assert.Equal(WolfAuthEvaluationReason.DeniedMissingPermission, ungranted.Reason);
        var audit = await store.GetRecentAsync();
        Assert.Contains(audit, record =>
            record.Action == WolfAuthAuditAction.AuthorizationEvaluated &&
            record.ActorSubjectId == (WolfAuthSubjectId)"admin" &&
            record.Metadata["reason"] == nameof(WolfAuthEvaluationReason.AllowedByAdministratorOverride) &&
            record.Metadata["policyVersion"] == "policy-1" &&
            record.Metadata["resourceKey"] == "project:42");
    }

    /// <summary>
    /// Verifies an incomplete resource context or missing ownership never permits access.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_DeniesUnverifiableResource()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        var registry = new WolfAuthPermissionRegistryBuilder()
            .AddPermission("projects.edit")
            .Build();
        await store.UpsertSubjectAsync(new WolfAuthStoredSubject
        {
            Subject = new WolfAuthSubject
            { SubjectId = "owner", Provider = "test", ExternalUserId = "owner" }
        });
        await store.UpsertAssignmentAsync(new WolfAuthAssignment
        {
            AssignmentId = "permission-owner",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = "owner",
            GrantKind = WolfAuthAssignmentGrantKind.Permission,
            PermissionKey = "projects.edit"
        });
        await store.CommitAsync();
        var evaluator = new WolfAuthEvaluator(registry,
            new WolfAuthEffectiveAccessResolver(store, registry),
            ownershipStore: store, teamStore: store);
        var context = WolfAuthEvaluationContext.ForPermission(
            new WolfAuthSubject { SubjectId = "owner", Provider = "test", ExternalUserId = "owner" },
            "projects.edit", resource: new WolfAuthResourceReference { ResourceKey = "project:missing" });

        var missingPolicy = await evaluator.CanAsync(context);
        var missingOwner = await evaluator.CanAsync(context with { PolicyVersion = "policy-1" });

        Assert.False(missingPolicy.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedInvalidRequest, missingPolicy.Reason);
        Assert.False(missingOwner.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedResourceOwnership, missingOwner.Reason);
    }

    /// <summary>
    /// Verifies missing local directory entries are reported without creating memberships.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_ReportsMissingTeamAndMembership()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);

        Assert.Null(await store.FindTeamAsync("missing"));
        Assert.False(await store.RemoveMembershipAsync("missing", "subject-1"));
    }

    /// <summary>
    /// Verifies an existing owner cannot be replaced by another initial assignment.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_RejectsDuplicateInitialOwner()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        await store.UpsertTeamAsync(new WolfAuthTeam { TeamKey = "ops", DisplayName = "Operations" });
        await store.CommitAsync();
        var ownership = new WolfAuthResourceOwnership { ResourceKey = "project:42", TeamKey = "ops" };
        await store.CreateOwnershipAsync(ownership, "actor", "Initial assignment", "policy-1");
        await store.CommitAsync();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await store.CreateOwnershipAsync(ownership, "actor", "Duplicate", "policy-1"));
    }

    /// <summary>
    /// Verifies empty persisted catalog documents fail instead of producing incomplete definitions.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_RejectsNullCatalogDocuments()
    {
        await using var dbContext = CreateContext();
        dbContext.Permissions.Add(new WolfAuthPermissionEntity
        { PermissionKey = "contracts.view", DefinitionJson = "null" });
        dbContext.Roles.Add(new WolfAuthRoleEntity
        { RoleKey = "reader", DefinitionJson = "null" });
        await dbContext.SaveChangesAsync();
        var store = new WolfAuthEntityFrameworkStore(dbContext);

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await store.FindPermissionAsync("contracts.view"));
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await store.FindRoleAsync("reader"));
    }

    /// <summary>
    /// Verifies optional role and external-group grant keys round-trip through the persisted catalog.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_PersistsGrantSourceKeys()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        await store.UpsertRoleAsync(new WolfAuthRole
        {
            Key = "reader",
            Permissions = [new WolfAuthPermissionGrant
            {
                PermissionKey = "contracts.view",
                RoleKey = "reader",
                ExternalGroupKey = "reviewers"
            }]
        });
        await store.CommitAsync();

        var grant = Assert.Single((await store.FindRoleAsync("reader"))!.Permissions);
        Assert.Equal("reader", grant.RoleKey?.ToString());
        Assert.Equal("reviewers", grant.ExternalGroupKey?.ToString());
    }

    /// <summary>
    /// Verifies the local-state reader exposes each persisted collection after commit.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_ReadsPersistedLocalState()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        await store.UpsertSubjectAsync(new WolfAuthStoredSubject
        {
            Subject = new WolfAuthSubject { SubjectId = "subject-1", Provider = "test", ExternalUserId = "user-1" }
        });
        await store.UpsertTeamAsync(new WolfAuthTeam { TeamKey = "ops", DisplayName = "Operations" });
        await store.UpsertPermissionAsync(new WolfAuthPermission { Key = "contracts.view" });
        await store.UpsertRoleAsync(new WolfAuthRole { Key = "reader" });
        await store.UpsertAssignmentAsync(new WolfAuthAssignment
        {
            AssignmentId = "assignment-1",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = "subject-1",
            GrantKind = WolfAuthAssignmentGrantKind.Permission,
            PermissionKey = "contracts.view"
        });
        await store.CommitAsync();
        await store.AddMembershipAsync(new WolfAuthTeamMembership { TeamKey = "ops", SubjectId = "subject-1" });
        await store.CreateOwnershipAsync(new WolfAuthResourceOwnership
        { ResourceKey = "project:42", TeamKey = "ops" }, "subject-1", "Initial assignment", "policy-1");
        await store.CommitAsync();

        var snapshot = await store.ReadLocalStateAsync();

        Assert.Single(snapshot.Subjects);
        Assert.Single(snapshot.Teams);
        Assert.Single(snapshot.TeamMemberships);
        Assert.Single(snapshot.Permissions);
        Assert.Single(snapshot.Roles);
        Assert.Single(snapshot.Assignments);
        Assert.Equal("ops", Assert.Single(snapshot.ResourceOwnerships).TeamKey);
        Assert.Contains(snapshot.RecentAudit, record => record.Action == WolfAuthAuditAction.ResourceOwnershipCreated);
    }

    /// <summary>
    /// Verifies initial ownership and transfer persist with actor and decision audit.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_TransfersResourceOwnershipWithAudit()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        await store.UpsertTeamAsync(new WolfAuthTeam { TeamKey = "alpha", DisplayName = "Alpha" });
        await store.UpsertTeamAsync(new WolfAuthTeam { TeamKey = "beta", DisplayName = "Beta" });
        await store.CommitAsync();

        await store.CreateOwnershipAsync(
            new WolfAuthResourceOwnership { ResourceKey = "project:42", TeamKey = "alpha" },
            "actor-1", "Initial assignment", "policy-1");
        await store.CommitAsync();
        await store.TransferOwnershipAsync("project:42", "alpha", "beta", "actor-2",
            "Team handoff", "policy-2");
        await store.CommitAsync();

        Assert.Equal("beta", (await store.FindOwnershipAsync("project:42"))?.TeamKey);
        var audit = await store.GetRecentAsync();
        var created = Assert.Single(audit, record => record.Action == WolfAuthAuditAction.ResourceOwnershipCreated);
        var transferred = Assert.Single(audit, record => record.Action == WolfAuthAuditAction.ResourceOwnershipTransferred);
        Assert.Equal("actor-1", created.ActorSubjectId?.ToString());
        Assert.Equal("actor-2", transferred.ActorSubjectId?.ToString());
        Assert.Equal("alpha", transferred.Metadata["previousTeamKey"]);
        Assert.Equal("beta", transferred.Metadata["newTeamKey"]);
        Assert.Equal("Team handoff", transferred.Metadata["reason"]);
        Assert.Equal("policy-2", transferred.Metadata["policyVersion"]);
    }

    /// <summary>
    /// Verifies missing or stale teams cannot create or transfer ownership.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_RejectsInvalidOwnershipChanges()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        await store.UpsertTeamAsync(new WolfAuthTeam { TeamKey = "alpha", DisplayName = "Alpha" });
        await store.UpsertTeamAsync(new WolfAuthTeam { TeamKey = "inactive", DisplayName = "Inactive", IsActive = false });
        await store.CommitAsync();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await store.CreateOwnershipAsync(new WolfAuthResourceOwnership
            { ResourceKey = "project:42", TeamKey = "missing" }, "actor", "reason", "policy-1"));
        await store.CreateOwnershipAsync(new WolfAuthResourceOwnership
        { ResourceKey = "project:42", TeamKey = "alpha" }, "actor", "reason", "policy-1");
        await store.CommitAsync();

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await store.TransferOwnershipAsync("project:42", "stale", "inactive", "actor", "reason", "policy-1"));
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await store.TransferOwnershipAsync("project:42", "alpha", "inactive", "actor", "reason", "policy-1"));
        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await store.TransferOwnershipAsync("project:42", "alpha", "inactive", "actor", "", "policy-1"));

        Assert.Equal("alpha", (await store.FindOwnershipAsync("project:42"))?.TeamKey);
        Assert.DoesNotContain(await store.GetRecentAsync(),
            record => record.Action == WolfAuthAuditAction.ResourceOwnershipTransferred);
    }

    /// <summary>
    /// Verifies local teams and their active subject memberships persist together.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_PersistsTeamMemberships()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        var subject = new WolfAuthSubject
        {
            SubjectId = "subject-1",
            Provider = "test",
            ExternalUserId = "external-1"
        };
        await store.UpsertSubjectAsync(new WolfAuthStoredSubject { Subject = subject });
        await store.UpsertTeamAsync(new WolfAuthTeam { TeamKey = "operations", DisplayName = "Operations" });
        await store.CommitAsync();

        await store.AddMembershipAsync(new WolfAuthTeamMembership
        {
            TeamKey = "operations",
            SubjectId = subject.SubjectId
        });
        await store.CommitAsync();

        var team = await store.FindTeamAsync("operations");
        var membership = Assert.Single(await store.GetMembershipsAsync("operations"));
        Assert.Equal("Operations", team?.DisplayName);
        Assert.Equal(subject.SubjectId, membership.SubjectId);
    }

    /// <summary>
    /// Verifies memberships cannot be created for missing teams or subjects.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_RejectsOrphanMemberships()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        var membership = new WolfAuthTeamMembership
        {
            TeamKey = "operations",
            SubjectId = "missing"
        };

        await Assert.ThrowsAsync<InvalidOperationException>(async () => await store.AddMembershipAsync(membership));
        await store.UpsertTeamAsync(new WolfAuthTeam { TeamKey = "operations", DisplayName = "Operations" });
        await store.CommitAsync();
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await store.AddMembershipAsync(membership));
        Assert.Empty(await store.GetMembershipsAsync("operations"));
    }

    /// <summary>
    /// Verifies local team updates and membership removal are persisted.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_UpdatesTeamAndRemovesMembership()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        await store.UpsertSubjectAsync(new WolfAuthStoredSubject
        {
            Subject = new WolfAuthSubject
            {
                SubjectId = "subject-1",
                Provider = "test",
                ExternalUserId = "external-1"
            }
        });
        await store.UpsertTeamAsync(new WolfAuthTeam { TeamKey = "operations", DisplayName = "Operations" });
        await store.CommitAsync();
        await store.AddMembershipAsync(new WolfAuthTeamMembership { TeamKey = "operations", SubjectId = "subject-1" });
        await store.CommitAsync();

        await store.UpsertTeamAsync(new WolfAuthTeam
        {
            TeamKey = "operations",
            DisplayName = "Ops",
            IsActive = false
        });
        var removed = await store.RemoveMembershipAsync("operations", "subject-1");
        await store.CommitAsync();

        Assert.True(removed);
        Assert.False((await store.FindTeamAsync("operations"))?.IsActive);
        Assert.Empty(await store.GetMembershipsAsync("operations"));
    }

    /// <summary>
    /// Verifies generic permission and role definitions survive a store commit.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_PersistsPermissionAndRoleCatalog()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        await store.UpsertPermissionAsync(new WolfAuthPermission
        {
            Key = "contracts.view",
            DisplayName = "View contracts",
            Version = 2,
            IsDeprecated = true
        });
        await store.UpsertRoleAsync(new WolfAuthRole
        {
            Key = "reader",
            DisplayName = "Reader",
            Permissions = [new WolfAuthPermissionGrant { PermissionKey = "contracts.view", ResourceKey = "contract:42" }]
        });
        await store.CommitAsync();

        var permission = await store.FindPermissionAsync("contracts.view");
        var role = await store.FindRoleAsync("reader");

        Assert.Equal("View contracts", permission?.DisplayName);
        Assert.Equal(2, permission?.Version);
        Assert.True(permission?.IsDeprecated);
        Assert.Equal("contracts.view", Assert.Single(role!.Permissions).PermissionKey.ToString());
        Assert.Equal("contract:42", Assert.Single(role.Permissions).ResourceKey);
        Assert.Single(await store.GetPermissionsAsync());
        Assert.Single(await store.GetRolesAsync());
    }

    /// <summary>
    /// Verifies that the persisted permission catalog rejects a nonpositive version.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_RejectsNonPositivePermissionVersion()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await store.UpsertPermissionAsync(new WolfAuthPermission
            {
                Key = "knowl.contracts.view",
                Version = 0
            }));
    }

    /// <summary>
    /// Older unversioned permission documents read as version one, while corrupt negative versions fail.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_ReadsLegacyPermissionVersionAndRejectsNegativeVersion()
    {
        await using var dbContext = CreateContext();
        dbContext.Permissions.AddRange(
            new WolfAuthPermissionEntity
            { PermissionKey = "contracts.legacy", DefinitionJson = "{\"Version\":0}" },
            new WolfAuthPermissionEntity
            { PermissionKey = "contracts.invalid", DefinitionJson = "{\"Version\":-1}" });
        await dbContext.SaveChangesAsync();
        var store = new WolfAuthEntityFrameworkStore(dbContext);

        Assert.Equal(1, (await store.FindPermissionAsync("contracts.legacy"))?.Version);
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await store.FindPermissionAsync("contracts.invalid"));
    }

    /// <summary>
    /// Verifies catalog updates retain keys and replace definitions.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_UpdatesPermissionAndRoleCatalog()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        await store.UpsertPermissionAsync(new WolfAuthPermission { Key = "contracts.view", DisplayName = "View" });
        await store.UpsertRoleAsync(new WolfAuthRole { Key = "reader", DisplayName = "Reader" });
        await store.CommitAsync();

        await store.UpsertPermissionAsync(new WolfAuthPermission { Key = "contracts.view", DisplayName = "Read" });
        await store.UpsertRoleAsync(new WolfAuthRole { Key = "reader", DisplayName = "Contract Reader" });
        await store.CommitAsync();

        Assert.Equal("Read", (await store.FindPermissionAsync("contracts.view"))?.DisplayName);
        Assert.Equal("Contract Reader", (await store.FindRoleAsync("reader"))?.DisplayName);
        Assert.Null(await store.FindPermissionAsync("missing"));
        Assert.Null(await store.FindRoleAsync("missing"));
    }

    /// <summary>
    /// Verifies that the EF Core store persists subjects, assignments, and audit records.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_PersistsWolfAuthData()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        var subject = new WolfAuthSubject
        {
            SubjectId = "subject-1",
            Provider = "test",
            ExternalUserId = "external-1",
            Groups =
            [
                new WolfAuthExternalGroup
                {
                    Provider = "test",
                    ExternalGroupId = "reviewers"
                }
            ]
        };

        await store.UpsertSubjectAsync(new WolfAuthStoredSubject { Subject = subject });
        await store.UpsertAssignmentAsync(new WolfAuthAssignment
        {
            AssignmentId = "assignment-1",
            TargetKind = WolfAuthAssignmentTargetKind.ExternalGroup,
            ExternalGroupKey = "reviewers",
            GrantKind = WolfAuthAssignmentGrantKind.Permission,
            PermissionKey = "contracts.events.view"
        });
        await store.AppendAsync(new WolfAuthAuditRecord
        {
            Action = WolfAuthAuditAction.AssignmentUpserted,
            SubjectId = subject.SubjectId,
            ActorSubjectId = "actor-1",
            Metadata = new Dictionary<string, string>
            {
                ["assignmentId"] = "assignment-1"
            }
        });
        await store.AppendAsync(new WolfAuthAuditRecord
        {
            Action = WolfAuthAuditAction.AuthorizationEvaluated,
            Message = "anonymous decision"
        });
        await store.CommitAsync();

        var storedSubject = await store.FindSubjectAsync(subject.SubjectId);
        var isKnown = await store.IsKnownSubjectAsync(subject);
        var assignments = await store.GetAssignmentsAsync(subject);
        var auditRecords = await store.GetRecentAsync();

        Assert.NotNull(storedSubject);
        Assert.True(isKnown);
        Assert.Contains(assignments, assignment => assignment.AssignmentId == "assignment-1");
        Assert.Contains(auditRecords, record => record.Action == WolfAuthAuditAction.AssignmentUpserted);
        Assert.Contains(auditRecords, record => record.ActorSubjectId?.ToString() == "actor-1");
    }

    /// <summary>
    /// Verifies EF Core store update and not-found paths.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_UpdatesAndHandlesMissingValues()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        var subject = new WolfAuthSubject
        {
            SubjectId = "subject-1",
            Provider = "test",
            ExternalUserId = "external-1",
            Claims =
            [
                new WolfAuthClaim
                {
                    Type = "department",
                    Value = "security",
                    Issuer = "issuer"
                }
            ]
        };
        var assignment = new WolfAuthAssignment
        {
            AssignmentId = "assignment-1",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = subject.SubjectId,
            GrantKind = WolfAuthAssignmentGrantKind.Role,
            RoleKey = "reader",
            ScopeKey = "environment:qa",
            Source = "test"
        };

        await store.UpsertSubjectAsync(new WolfAuthStoredSubject { Subject = subject });
        await store.UpsertAssignmentAsync(assignment);
        await store.CommitAsync();

        await store.UpsertSubjectAsync(new WolfAuthStoredSubject
        {
            Subject = subject with { DisplayName = "Updated" },
            IsActive = true
        });
        await store.UpsertAssignmentAsync(assignment with { RoleKey = "operator" });
        await store.CommitAsync();

        var byExternalId = await store.FindSubjectByExternalIdAsync("test", "external-1");
        var missingExternalId = await store.FindSubjectByExternalIdAsync("test", "missing");
        var missingSubject = await store.FindSubjectAsync("missing");
        var foundAssignment = await store.FindAssignmentAsync("assignment-1");
        var missingAssignment = await store.FindAssignmentAsync("missing");
        var removedMissing = await store.RemoveAssignmentAsync("missing");
        var deactivatedMissing = await store.DeactivateSubjectAsync("missing");
        var deactivated = await store.DeactivateSubjectAsync(subject.SubjectId);
        await store.CommitAsync();
        var isKnown = await store.IsKnownSubjectAsync(subject);

        Assert.NotNull(byExternalId);
        Assert.Equal("Updated", byExternalId.Subject.DisplayName);
        Assert.Single(byExternalId.Subject.Claims);
        Assert.Null(missingExternalId);
        Assert.Null(missingSubject);
        Assert.NotNull(foundAssignment);
        Assert.Equal("operator", foundAssignment.RoleKey?.ToString());
        Assert.Null(missingAssignment);
        Assert.False(removedMissing);
        Assert.False(deactivatedMissing);
        Assert.True(deactivated);
        Assert.False(isKnown);
    }

    /// <summary>
    /// Verifies EF Core store removes existing assignments.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_RemovesExistingAssignment()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);
        await store.UpsertAssignmentAsync(new WolfAuthAssignment
        {
            AssignmentId = "assignment-1",
            TargetKind = WolfAuthAssignmentTargetKind.DefaultAuthenticatedSubject,
            GrantKind = WolfAuthAssignmentGrantKind.Permission,
            PermissionKey = "contracts.view"
        });
        await store.CommitAsync();

        var removed = await store.RemoveAssignmentAsync("assignment-1");
        await store.CommitAsync();
        var assignment = await store.FindAssignmentAsync("assignment-1");

        Assert.True(removed);
        Assert.Null(assignment);
    }

    /// <summary>
    /// Verifies EF Core store mapping for null serialized payloads and optional assignment values.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_MapsNullPayloadsAndOptionalValues()
    {
        await using var dbContext = CreateContext();
        dbContext.Subjects.Add(new WolfAuthSubjectEntity
        {
            SubjectId = "subject-1",
            Provider = "test",
            ExternalUserId = "external-1",
            ClaimsJson = "null",
            GroupsJson = "null"
        });
        dbContext.Assignments.Add(new WolfAuthAssignmentEntity
        {
            AssignmentId = "assignment-1",
            TargetKind = (int)WolfAuthAssignmentTargetKind.DefaultAuthenticatedSubject,
            GrantKind = (int)WolfAuthAssignmentGrantKind.Permission,
            ScopeKey = " "
        });
        dbContext.AuditRecords.Add(new WolfAuthAuditRecordEntity
        {
            AuditId = "audit-1",
            Action = (int)WolfAuthAuditAction.AuthorizationEvaluated,
            MetadataJson = "null",
            OccurredAt = DateTimeOffset.UtcNow
        });
        await dbContext.SaveChangesAsync();
        var store = new WolfAuthEntityFrameworkStore(dbContext);

        var subject = await store.FindSubjectAsync("subject-1");
        var assignments = await store.GetAssignmentsAsync();
        var auditRecords = await store.GetRecentAsync();

        Assert.NotNull(subject);
        Assert.Empty(subject.Subject.Claims);
        Assert.Empty(subject.Subject.Groups);
        var assignment = Assert.Single(assignments);
        Assert.Null(assignment.SubjectId);
        Assert.Null(assignment.ExternalGroupKey);
        Assert.Null(assignment.PermissionKey);
        Assert.Null(assignment.RoleKey);
        Assert.Equal(WolfAuthScopeKey.Global, assignment.ScopeKey);
        var auditRecord = Assert.Single(auditRecords);
        Assert.Null(auditRecord.SubjectId);
        Assert.Null(auditRecord.ActorSubjectId);
        Assert.Empty(auditRecord.Metadata);
    }

    /// <summary>
    /// Verifies EF Core store guards null inputs.
    /// </summary>
    [Fact]
    public async Task EntityFrameworkStore_GuardsNullInputs()
    {
        await using var dbContext = CreateContext();
        var store = new WolfAuthEntityFrameworkStore(dbContext);

        await Assert.ThrowsAsync<ArgumentNullException>(async () => await store.IsKnownSubjectAsync(null!));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await store.GetAssignmentsAsync(null!));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await store.UpsertSubjectAsync(null!));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await store.UpsertAssignmentAsync(null!));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await store.AppendAsync(null!));
    }

    /// <summary>
    /// Creates an in-memory EF Core context.
    /// </summary>
    /// <returns>The created context.</returns>
    private static WolfAuthDbContext CreateContext()
    {
        var options = new DbContextOptionsBuilder<WolfAuthDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString("n"))
            .Options;

        return new WolfAuthDbContext(options);
    }
}
