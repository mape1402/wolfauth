namespace WolfAuth;

/// <summary>
/// Stops remote decision calls after repeated failures and permits one recovery probe.
/// </summary>
public sealed class WolfAuthRemoteCircuitBreaker
{
    private readonly object _gate = new();
    private readonly int _threshold;
    private readonly TimeSpan _openDuration;
    private readonly TimeProvider _clock;
    private int _failures;
    private long _generation;
    private DateTimeOffset? _openUntil;
    private bool _probeInFlight;

    /// <summary>
    /// Initializes the circuit with an explicit threshold, duration and time source.
    /// </summary>
    /// <param name="threshold">Failures required to open the circuit.</param>
    /// <param name="openDuration">Time before a recovery probe is permitted.</param>
    /// <param name="clock">The time source, or the system clock when omitted.</param>
    public WolfAuthRemoteCircuitBreaker(int threshold, TimeSpan openDuration,
        TimeProvider? clock = null)
    {
        if (threshold <= 0) throw new ArgumentOutOfRangeException(nameof(threshold));
        if (openDuration <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(openDuration));
        _threshold = threshold;
        _openDuration = openDuration;
        _clock = clock ?? TimeProvider.System;
    }

    /// <summary>
    /// Reserves a decision call and returns its generation for the completion callback.
    /// </summary>
    /// <param name="generation">The generation to complete if the call is admitted.</param>
    /// <returns>True when a remote call may proceed.</returns>
    public bool TryEnter(out long generation)
    {
        var now = _clock.GetUtcNow();
        lock (_gate)
        {
            generation = _generation;
            if (_openUntil is not { } until) return true;
            if (now < until || _probeInFlight) return false;
            _probeInFlight = true;
            return true;
        }
    }

    /// <summary>
    /// Closes the current circuit generation after a valid remote response.
    /// </summary>
    /// <param name="generation">The generation returned by TryEnter.</param>
    public void Succeed(long generation)
    {
        lock (_gate)
        {
            if (generation != _generation) return;
            _failures = 0;
            _openUntil = null;
            _probeInFlight = false;
            _generation++;
        }
    }

    /// <summary>
    /// Records a remote failure and opens or reopens the circuit at its threshold.
    /// </summary>
    /// <param name="generation">The generation returned by TryEnter.</param>
    public void Fail(long generation)
    {
        var now = _clock.GetUtcNow();
        lock (_gate)
        {
            if (generation != _generation) return;
            _failures++;
            if (_probeInFlight || _failures >= _threshold)
            {
                _openUntil = now.Add(_openDuration);
                _probeInFlight = false;
                _generation++;
            }
        }
    }

    /// <summary>
    /// Releases an unfinished recovery probe without changing its failure count.
    /// </summary>
    /// <param name="generation">The generation returned by TryEnter.</param>
    public void Abandon(long generation)
    {
        lock (_gate)
        {
            if (generation == _generation) _probeInFlight = false;
        }
    }

    /// <summary>
    /// Gets the state visible to a protected operator endpoint.
    /// </summary>
    /// <returns>The current circuit state and next recovery time.</returns>
    public WolfAuthRemoteCircuitStatus GetStatus()
    {
        var now = _clock.GetUtcNow();
        lock (_gate)
        {
            string state;
            if (_openUntil is null) state = "closed";
            else if (now >= _openUntil.Value) state = "half-open";
            else state = "open";
            return new WolfAuthRemoteCircuitStatus
            {
                State = state,
                ConsecutiveFailures = _failures,
                OpenUntil = _openUntil
            };
        }
    }
}
