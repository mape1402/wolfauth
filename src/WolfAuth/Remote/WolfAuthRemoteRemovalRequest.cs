namespace WolfAuth;

/// <summary>
/// Requests an audited assignment removal from a remote administration API.
/// </summary>
public sealed record WolfAuthRemoteRemovalRequest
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
    /// Gets the assignment identifier to remove.
    /// </summary>
    public required string AssignmentId { get; init; }
}
