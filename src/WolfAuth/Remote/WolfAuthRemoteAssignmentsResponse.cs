namespace WolfAuth;

/// <summary>Returns direct subject assignments from the scoped remote administration store.</summary>
public sealed record WolfAuthRemoteAssignmentsResponse
{
    /// <summary>Gets the tenant and environment that supplied the assignments.</summary>
    public required WolfAuthRemoteScope Scope { get; init; }

    /// <summary>Gets the subject whose direct assignments are returned.</summary>
    public required WolfAuthSubjectId SubjectId { get; init; }

    /// <summary>Gets direct assignments, excluding group, default and bootstrap grants.</summary>
    public required IReadOnlyList<WolfAuthAssignment> Assignments { get; init; }

    /// <summary>Checks that the entire response belongs to the requested scope and subject.</summary>
    public bool Matches(WolfAuthRemoteScope scope, WolfAuthSubjectId subjectId) =>
        Scope == scope && SubjectId == subjectId && Assignments is not null &&
        Assignments.All(assignment => assignment is not null &&
            assignment.TargetKind == WolfAuthAssignmentTargetKind.Subject && assignment.SubjectId == subjectId);
}
