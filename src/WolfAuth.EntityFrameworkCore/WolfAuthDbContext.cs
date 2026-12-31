using Microsoft.EntityFrameworkCore;

namespace WolfAuth.EntityFrameworkCore;

/// <summary>
/// Provides the Entity Framework Core model for WolfAuth persistence.
/// </summary>
public sealed class WolfAuthDbContext : DbContext
{
    /// <summary>
    /// Initializes a new instance of the <see cref="WolfAuthDbContext"/> class.
    /// </summary>
    /// <param name="options">The context options.</param>
    public WolfAuthDbContext(DbContextOptions<WolfAuthDbContext> options)
        : base(options)
    {
        if (options.Extensions.Count(extension => extension.Info.IsDatabaseProvider) != 1)
        {
            throw new InvalidOperationException("The host must configure exactly one database provider for WolfAuthDbContext.");
        }
    }

    /// <summary>
    /// Gets persisted subjects.
    /// </summary>
    public DbSet<WolfAuthSubjectEntity> Subjects => Set<WolfAuthSubjectEntity>();

    /// <summary>
    /// Gets persisted teams.
    /// </summary>
    public DbSet<WolfAuthTeamEntity> Teams => Set<WolfAuthTeamEntity>();

    /// <summary>
    /// Gets persisted team memberships.
    /// </summary>
    public DbSet<WolfAuthTeamMembershipEntity> TeamMemberships => Set<WolfAuthTeamMembershipEntity>();

    /// <summary>
    /// Gets persisted permission definitions.
    /// </summary>
    public DbSet<WolfAuthPermissionEntity> Permissions => Set<WolfAuthPermissionEntity>();

    /// <summary>
    /// Gets persisted role definitions.
    /// </summary>
    public DbSet<WolfAuthRoleEntity> Roles => Set<WolfAuthRoleEntity>();

    /// <summary>
    /// Gets persisted resource ownership.
    /// </summary>
    public DbSet<WolfAuthResourceOwnershipEntity> ResourceOwnerships => Set<WolfAuthResourceOwnershipEntity>();

    /// <summary>
    /// Gets persisted assignments.
    /// </summary>
    public DbSet<WolfAuthAssignmentEntity> Assignments => Set<WolfAuthAssignmentEntity>();

    /// <summary>
    /// Gets persisted audit records.
    /// </summary>
    public DbSet<WolfAuthAuditRecordEntity> AuditRecords => Set<WolfAuthAuditRecordEntity>();

    /// <summary>Gets persisted governance context definitions.</summary>
    public DbSet<WolfAuthBoundedContextEntity> GovernanceContexts => Set<WolfAuthBoundedContextEntity>();

    /// <summary>Gets persisted governance service definitions.</summary>
    public DbSet<WolfAuthServiceDefinitionEntity> GovernanceServices => Set<WolfAuthServiceDefinitionEntity>();

    /// <summary>Gets the optimistic revision guarding complete policy import and rollback.</summary>
    public DbSet<WolfAuthPolicyStateRevisionEntity> PolicyStateRevisions => Set<WolfAuthPolicyStateRevisionEntity>();

    /// <inheritdoc />
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);

        modelBuilder.Entity<WolfAuthPolicyStateRevisionEntity>(entity =>
        {
            entity.HasKey(item => item.StateKey);
            entity.Property(item => item.StateKey).HasMaxLength(100);
            entity.Property(item => item.Revision).IsConcurrencyToken();
        });

        modelBuilder.Entity<WolfAuthBoundedContextEntity>(entity =>
        {
            entity.HasKey(item => item.ContextKey);
            entity.Property(item => item.GovernanceRevision).IsConcurrencyToken();
            entity.Property(item => item.ContextKey).HasMaxLength(200);
            entity.Property(item => item.DisplayName).HasMaxLength(300);
        });
        modelBuilder.Entity<WolfAuthServiceDefinitionEntity>(entity =>
        {
            entity.HasKey(item => item.ServiceKey);
            entity.Property(item => item.ServiceKey).HasMaxLength(200);
            entity.Property(item => item.BoundedContextKey).HasMaxLength(200);
            entity.Property(item => item.DisplayName).HasMaxLength(300);
            entity.HasIndex(item => item.BoundedContextKey);
            entity.HasOne<WolfAuthBoundedContextEntity>().WithMany()
                .HasForeignKey(item => item.BoundedContextKey).OnDelete(DeleteBehavior.Restrict);
        });

        modelBuilder.Entity<WolfAuthSubjectEntity>(entity =>
        {
            entity.HasKey(subject => subject.SubjectId);
            entity.HasIndex(subject => new { subject.Provider, subject.ExternalUserId }).IsUnique();
            entity.Property(subject => subject.SubjectId).HasMaxLength(200);
            entity.Property(subject => subject.Provider).HasMaxLength(120);
            entity.Property(subject => subject.ExternalUserId).HasMaxLength(300);
            entity.Property(subject => subject.DisplayName).HasMaxLength(300);
            entity.Property(subject => subject.Email).HasMaxLength(320);
            entity.Property(subject => subject.UserPrincipalName).HasMaxLength(320);
        });

        modelBuilder.Entity<WolfAuthAssignmentEntity>(entity =>
        {
            entity.HasKey(assignment => assignment.AssignmentId);
            entity.Property(assignment => assignment.AssignmentId).HasMaxLength(200);
            entity.Property(assignment => assignment.SubjectId).HasMaxLength(200);
            entity.Property(assignment => assignment.ExternalGroupKey).HasMaxLength(300);
            entity.Property(assignment => assignment.PermissionKey).HasMaxLength(300);
            entity.Property(assignment => assignment.RoleKey).HasMaxLength(200);
            entity.Property(assignment => assignment.ScopeKey).HasMaxLength(300);
            entity.Property(assignment => assignment.ResourceKey).HasMaxLength(300);
            entity.HasIndex(assignment => assignment.SubjectId);
            entity.HasIndex(assignment => assignment.ExternalGroupKey);
        });

        modelBuilder.Entity<WolfAuthTeamEntity>(entity =>
        {
            entity.Property(team => team.GovernanceRevision).IsConcurrencyToken();
            entity.HasKey(team => team.TeamKey);
            entity.Property(team => team.TeamKey).HasMaxLength(200);
            entity.Property(team => team.DisplayName).HasMaxLength(300);
        });

        modelBuilder.Entity<WolfAuthTeamMembershipEntity>(entity =>
        {
            entity.HasKey(membership => new { membership.TeamKey, membership.SubjectId });
            entity.Property(membership => membership.TeamKey).HasMaxLength(200);
            entity.Property(membership => membership.SubjectId).HasMaxLength(200);
            entity.HasIndex(membership => membership.SubjectId);
        });

        modelBuilder.Entity<WolfAuthPermissionEntity>(entity =>
        {
            entity.HasKey(permission => permission.PermissionKey);
            entity.Property(permission => permission.PermissionKey).HasMaxLength(300);
            entity.Property(permission => permission.DefinitionJson).IsRequired();
        });

        modelBuilder.Entity<WolfAuthRoleEntity>(entity =>
        {
            entity.HasKey(role => role.RoleKey);
            entity.Property(role => role.RoleKey).HasMaxLength(200);
            entity.Property(role => role.DefinitionJson).IsRequired();
        });

        modelBuilder.Entity<WolfAuthResourceOwnershipEntity>(entity =>
        {
            entity.HasKey(ownership => ownership.ResourceKey);
            entity.Property(ownership => ownership.ResourceKey).HasMaxLength(300);
            entity.Property(ownership => ownership.TeamKey).HasMaxLength(200);
            entity.Property(ownership => ownership.TeamKey).IsConcurrencyToken();
            entity.HasIndex(ownership => ownership.TeamKey);
        });

        modelBuilder.Entity<WolfAuthAuditRecordEntity>(entity =>
        {
            entity.HasKey(record => record.AuditId);
            entity.Property(record => record.AuditId).HasMaxLength(64);
            entity.Property(record => record.SubjectId).HasMaxLength(200);
            entity.Property(record => record.ActorSubjectId).HasMaxLength(200);
            entity.HasIndex(record => record.OccurredAt);
            entity.HasIndex(record => record.SubjectId);
        });
    }
}
