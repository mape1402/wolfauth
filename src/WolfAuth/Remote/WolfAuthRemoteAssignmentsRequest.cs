namespace WolfAuth;

/// <summary>Requests a subject's direct assignments within one remote tenant and environment.</summary>
public sealed record WolfAuthRemoteAssignmentsRequest
{
    /// <summary>Gets the configured tenant and environment scope.</summary>
    public required WolfAuthRemoteScope Scope { get; init; }

    /// <summary>Gets the subject whose direct assignments are requested.</summary>
    public required WolfAuthSubjectId SubjectId { get; init; }
}
