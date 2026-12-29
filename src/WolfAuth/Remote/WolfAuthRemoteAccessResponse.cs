namespace WolfAuth;

/// <summary>
/// Binds an effective-access snapshot to its remote tenant and environment.
/// </summary>
public sealed record WolfAuthRemoteAccessResponse
{
    /// <summary>
    /// Gets the tenant and environment that produced the snapshot.
    /// </summary>
    public required WolfAuthRemoteScope Scope { get; init; }

    /// <summary>
    /// Gets the subject's effective access.
    /// </summary>
    public required WolfAuthEffectiveAccess Access { get; init; }
}
