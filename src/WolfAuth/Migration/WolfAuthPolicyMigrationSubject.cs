namespace WolfAuth;

/// <summary>Identifies a required host-provisioned subject without exporting identity profiles or credentials.</summary>
public sealed record WolfAuthPolicyMigrationSubject
{
    /// <summary>Gets the stable subject identifier.</summary>
    public required WolfAuthSubjectId SubjectId { get; init; }
    /// <summary>Gets the source activation state that the target must already match.</summary>
    public bool IsActive { get; init; }
}
