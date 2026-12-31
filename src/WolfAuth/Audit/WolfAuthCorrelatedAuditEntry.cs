namespace WolfAuth;

/// <summary>Exposes audit evidence without arbitrary messages, source labels, profile data or metadata.</summary>
public sealed record WolfAuthCorrelatedAuditEntry
{
    /// <summary>Gets the original audit identifier.</summary>
    public required string AuditId { get; init; }
    /// <summary>Gets the correlated operation.</summary>
    public required Guid CorrelationId { get; init; }
    /// <summary>Gets the recorded action.</summary>
    public required WolfAuthAuditAction Action { get; init; }
    /// <summary>Gets the recorded actor, or null for an unknown or system actor.</summary>
    public WolfAuthSubjectId? ActorSubjectId { get; init; }
    /// <summary>Gets the affected subject when known.</summary>
    public WolfAuthSubjectId? SubjectId { get; init; }
    /// <summary>Gets whether the recorded action succeeded.</summary>
    public bool Succeeded { get; init; }
    /// <summary>Gets the recorded decision or operation reason.</summary>
    public required string Reason { get; init; }
    /// <summary>Gets the recorded policy version, or null for a legacy or identity-only event.</summary>
    public string? PolicyVersion { get; init; }
    /// <summary>Gets the recorded timestamp.</summary>
    public DateTimeOffset OccurredAt { get; init; }
}
