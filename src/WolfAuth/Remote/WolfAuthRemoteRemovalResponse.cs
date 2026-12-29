namespace WolfAuth;

/// <summary>
/// Reports a scoped remote assignment removal.
/// </summary>
public sealed record WolfAuthRemoteRemovalResponse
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
    /// Gets the removed assignment identifier.
    /// </summary>
    public required string AssignmentId { get; init; }

    /// <summary>
    /// Gets whether an assignment was removed.
    /// </summary>
    public required bool Removed { get; init; }
}
