namespace WolfAuth;

/// <summary>
/// Requests effective access within one remote tenant and environment.
/// </summary>
public sealed record WolfAuthRemoteAccessRequest
{
    /// <summary>
    /// Gets the tenant and environment scope.
    /// </summary>
    public required WolfAuthRemoteScope Scope { get; init; }

    /// <summary>
    /// Gets the subject whose effective access is requested.
    /// </summary>
    public required WolfAuthSubject Subject { get; init; }
}
