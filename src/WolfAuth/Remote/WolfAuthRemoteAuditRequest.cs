namespace WolfAuth;

/// <summary>Delegates an actor only inside an authenticated, fixed remote authority scope.</summary>
public sealed record WolfAuthRemoteAuditRequest
{
    /// <summary>Gets the host-configured tenant and environment.</summary>
    public required WolfAuthRemoteScope Scope { get; init; }
    /// <summary>Gets the authenticated actor delegated by the trusted host.</summary>
    public required WolfAuthSubjectId ActorSubjectId { get; init; }
    /// <summary>Gets the expected active policy version.</summary>
    public required string ExpectedPolicyVersion { get; init; }
    /// <summary>Gets the bounded correlation query.</summary>
    public required WolfAuthAuditQuery Query { get; init; }
}
