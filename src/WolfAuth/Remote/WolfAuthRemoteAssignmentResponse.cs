namespace WolfAuth;

/// <summary>
/// Reports a scoped remote assignment operation.
/// </summary>
public sealed record WolfAuthRemoteAssignmentResponse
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
    /// Gets the assignment operation result.
    /// </summary>
    public required WolfAuthAssignmentOperationResult Result { get; init; }
}
