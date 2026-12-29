namespace WolfAuth;

/// <summary>
/// Selects the explicit response to an unavailable remote decision service.
/// </summary>
public enum WolfAuthRemoteDegradedPolicy
{
    /// <summary>
    /// Denies the request when the remote decision service is unavailable.
    /// </summary>
    Deny = 0,

    /// <summary>
    /// Allows a matching, unexpired, versioned cached decision to be used explicitly.
    /// </summary>
    UseCachedDecision = 1
}
