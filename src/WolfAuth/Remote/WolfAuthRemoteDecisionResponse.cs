namespace WolfAuth;

/// <summary>
/// Binds a remote decision to its subject, scope and policy version.
/// </summary>
public sealed record WolfAuthRemoteDecisionResponse
{
    /// <summary>
    /// Gets the tenant and environment that produced the decision.
    /// </summary>
    public required WolfAuthRemoteScope Scope { get; init; }

    /// <summary>
    /// Gets the evaluated subject identifier.
    /// </summary>
    public required WolfAuthSubjectId SubjectId { get; init; }

    /// <summary>
    /// Gets the policy version used for the decision.
    /// </summary>
    public required string PolicyVersion { get; init; }

    /// <summary>
    /// Gets the authorization result.
    /// </summary>
    public required WolfAuthEvaluationResult Result { get; init; }
}
