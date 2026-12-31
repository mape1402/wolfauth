namespace WolfAuth;

/// <summary>Binds migration evidence to the exact scope, actor, operation and host correlation.</summary>
/// <typeparam name="T">The typed migration result.</typeparam>
public sealed record WolfAuthRemotePolicyMigrationResponse<T>
{
    /// <summary>Gets the authoritative scope.</summary>
    public required WolfAuthRemoteScope Scope { get; init; }
    /// <summary>Gets the delegated actor.</summary>
    public required WolfAuthSubjectId ActorSubjectId { get; init; }
    /// <summary>Gets the operation that produced this result.</summary>
    public required string Operation { get; init; }
    /// <summary>Gets the request's audit correlation.</summary>
    public required Guid CorrelationId { get; init; }
    /// <summary>Gets the protected typed result.</summary>
    public required WolfAuthGovernanceResult<T> Result { get; init; }
}
