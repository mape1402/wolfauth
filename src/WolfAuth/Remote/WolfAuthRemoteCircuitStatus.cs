namespace WolfAuth;

/// <summary>
/// Reports a remote decision circuit's state and recovery time.
/// </summary>
public sealed record WolfAuthRemoteCircuitStatus
{
    /// <summary>
    /// Gets closed, open or half-open.
    /// </summary>
    public required string State { get; init; }

    /// <summary>
    /// Gets consecutive remote decision failures in the current circuit.
    /// </summary>
    public int ConsecutiveFailures { get; init; }

    /// <summary>
    /// Gets when the circuit next permits a recovery probe.
    /// </summary>
    public DateTimeOffset? OpenUntil { get; init; }
}
