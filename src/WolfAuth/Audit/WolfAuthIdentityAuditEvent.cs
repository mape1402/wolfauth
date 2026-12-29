namespace WolfAuth;

/// <summary>
/// Describes an identity event without carrying credentials or tokens.
/// </summary>
public sealed record WolfAuthIdentityAuditEvent
{
    /// <summary>
    /// Gets the sign-in, sign-out, or session action.
    /// </summary>
    public required WolfAuthAuditAction Action { get; init; }

    /// <summary>
    /// Gets the affected WolfAuth subject when known.
    /// </summary>
    public WolfAuthSubjectId? SubjectId { get; init; }

    /// <summary>
    /// Gets the actor when known; the subject is used for successful self-service events.
    /// </summary>
    public WolfAuthSubjectId? ActorSubjectId { get; init; }

    /// <summary>
    /// Gets the host-generated correlation identifier.
    /// </summary>
    public required Guid CorrelationId { get; init; }
}
