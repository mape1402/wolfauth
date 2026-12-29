namespace WolfAuth.AspNetCore;

/// <summary>
/// Configures the tenant and environment used by a remote WolfAuth client.
/// </summary>
public sealed record WolfAuthRemoteClientOptions
{
    /// <summary>
    /// Gets the tenant and environment scope of this service.
    /// </summary>
    public required WolfAuthRemoteScope Scope { get; init; }

    /// <summary>
    /// Gets the optional lifetime for versioned remote decision caching.
    /// </summary>
    public TimeSpan? DecisionCacheTimeToLive { get; init; }

    /// <summary>
    /// Gets the maximum time allowed for one remote decision request.
    /// </summary>
    public TimeSpan DecisionTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Gets the number of consecutive remote failures that opens the decision circuit.
    /// </summary>
    public int CircuitFailureThreshold { get; init; } = 3;

    /// <summary>
    /// Gets how long the decision circuit remains open before one recovery probe.
    /// </summary>
    public TimeSpan CircuitOpenDuration { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Gets the explicit fallback for permission decisions.
    /// </summary>
    public WolfAuthRemoteDegradedPolicy PermissionDegradedPolicy { get; init; } =
        WolfAuthRemoteDegradedPolicy.Deny;

    /// <summary>
    /// Gets the explicit fallback for policy decisions.
    /// </summary>
    public WolfAuthRemoteDegradedPolicy PolicyDegradedPolicy { get; init; } =
        WolfAuthRemoteDegradedPolicy.Deny;
}
