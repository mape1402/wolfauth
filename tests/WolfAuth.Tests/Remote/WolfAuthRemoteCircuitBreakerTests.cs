namespace WolfAuth.Tests.Remote;

/// <summary>
/// Verifies remote decision circuit admission and recovery without waiting for wall time.
/// </summary>
public sealed class WolfAuthRemoteCircuitBreakerTests
{
    /// <summary>
    /// A circuit requires a positive threshold and recovery duration.
    /// </summary>
    [Fact]
    public void Constructor_RejectsInvalidConfiguration()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new WolfAuthRemoteCircuitBreaker(0, TimeSpan.FromSeconds(1)));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new WolfAuthRemoteCircuitBreaker(1, TimeSpan.Zero));
    }

    /// <summary>
    /// The circuit opens only after its configured number of consecutive failures.
    /// </summary>
    [Fact]
    public void Fail_OpensAtThreshold()
    {
        var clock = new TestClock();
        var circuit = new WolfAuthRemoteCircuitBreaker(2, TimeSpan.FromSeconds(30), clock);
        Assert.True(circuit.TryEnter(out var first));
        circuit.Fail(first);
        Assert.Equal("closed", circuit.GetStatus().State);

        Assert.True(circuit.TryEnter(out var second));
        circuit.Fail(second);

        Assert.False(circuit.TryEnter(out _));
        Assert.Equal("open", circuit.GetStatus().State);
        Assert.Equal(2, circuit.GetStatus().ConsecutiveFailures);
        Assert.Equal(clock.GetUtcNow().AddSeconds(30), circuit.GetStatus().OpenUntil);
    }

    /// <summary>
    /// One successful response resets failures and leaves the circuit closed.
    /// </summary>
    [Fact]
    public void Succeed_ResetsConsecutiveFailures()
    {
        var circuit = new WolfAuthRemoteCircuitBreaker(2, TimeSpan.FromSeconds(30));
        Assert.True(circuit.TryEnter(out var first));
        circuit.Fail(first);
        Assert.True(circuit.TryEnter(out var second));

        circuit.Succeed(second);

        Assert.Equal(0, circuit.GetStatus().ConsecutiveFailures);
        Assert.Equal("closed", circuit.GetStatus().State);
    }

    /// <summary>
    /// After the open duration, exactly one recovery probe is admitted.
    /// </summary>
    [Fact]
    public void TryEnter_AdmitsOneRecoveryProbe()
    {
        var clock = new TestClock();
        var circuit = new WolfAuthRemoteCircuitBreaker(1, TimeSpan.FromSeconds(30), clock);
        Assert.True(circuit.TryEnter(out var first));
        circuit.Fail(first);
        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal("half-open", circuit.GetStatus().State);

        Assert.True(circuit.TryEnter(out var probe));
        Assert.False(circuit.TryEnter(out _));
        circuit.Succeed(probe);

        Assert.Equal("closed", circuit.GetStatus().State);
        Assert.True(circuit.TryEnter(out _));
    }

    /// <summary>
    /// A failed recovery probe reopens the circuit for the full duration.
    /// </summary>
    [Fact]
    public void Fail_ReopensAfterProbeFailure()
    {
        var clock = new TestClock();
        var circuit = new WolfAuthRemoteCircuitBreaker(1, TimeSpan.FromSeconds(30), clock);
        Assert.True(circuit.TryEnter(out var first));
        circuit.Fail(first);
        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.True(circuit.TryEnter(out var probe));

        circuit.Fail(probe);

        Assert.False(circuit.TryEnter(out _));
        Assert.Equal(clock.GetUtcNow().AddSeconds(30), circuit.GetStatus().OpenUntil);
    }

    /// <summary>
    /// Abandoning a cancelled recovery probe permits a new probe without resetting failures.
    /// </summary>
    [Fact]
    public void Abandon_ReleasesRecoveryProbe()
    {
        var clock = new TestClock();
        var circuit = new WolfAuthRemoteCircuitBreaker(1, TimeSpan.FromSeconds(30), clock);
        Assert.True(circuit.TryEnter(out var first));
        circuit.Fail(first);
        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.True(circuit.TryEnter(out var probe));
        Assert.False(circuit.TryEnter(out _));

        circuit.Abandon(probe);

        Assert.Equal(1, circuit.GetStatus().ConsecutiveFailures);
        Assert.True(circuit.TryEnter(out var retry));
        circuit.Succeed(retry);
        Assert.Equal("closed", circuit.GetStatus().State);
    }

    /// <summary>
    /// A late completion from before an outage cannot close a newer open circuit.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Completion_IgnoresEarlierGeneration(bool success)
    {
        var circuit = new WolfAuthRemoteCircuitBreaker(1, TimeSpan.FromSeconds(30));
        Assert.True(circuit.TryEnter(out var old));
        Assert.True(circuit.TryEnter(out var failing));
        circuit.Fail(failing);

        if (success) circuit.Succeed(old);
        else circuit.Fail(old);

        Assert.Equal("open", circuit.GetStatus().State);
        Assert.Equal(1, circuit.GetStatus().ConsecutiveFailures);
    }

    private sealed class TestClock : TimeProvider
    {
        private DateTimeOffset _now = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan amount) => _now = _now.Add(amount);
    }
}
