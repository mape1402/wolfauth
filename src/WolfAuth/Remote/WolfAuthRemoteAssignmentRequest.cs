namespace WolfAuth;

/// <summary>
/// Requests an assignment change from a versioned remote administration API.
/// </summary>
public sealed record WolfAuthRemoteAssignmentRequest
{
    /// <summary>
    /// Gets the tenant and environment scope.
    /// </summary>
    public required WolfAuthRemoteScope Scope { get; init; }

    /// <summary>
    /// Gets the acting subject identifier.
    /// </summary>
    public required WolfAuthSubjectId ActorSubjectId { get; init; }

    /// <summary>
    /// Gets the assignment to store.
    /// </summary>
    public required WolfAuthAssignment Assignment { get; init; }
}
