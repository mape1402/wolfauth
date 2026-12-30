namespace WolfAuth.Tests.Governance;

/// <summary>Prevents provider errors, degraded decisions and inconsistent handler results becoming definitive impact claims.</summary>
public sealed class WolfAuthGovernanceReturnedPolicyTests
{
    /// <summary>Returned failures and malformed outcomes fail closed without an allow, gain/loss or successful audit claim.</summary>
    [Theory]
    [InlineData("remote-unavailable")]
    [InlineData("remote-invalid")]
    [InlineData("degraded-cache")]
    [InlineData("invalid-request")]
    [InlineData("inconsistent-allow")]
    [InlineData("inconsistent-deny")]
    [InlineData("unknown-reason")]
    [InlineData("wrong-policy")]
    [InlineData("missing-policy")]
    [InlineData("wrong-scope")]
    [InlineData("wrong-version")]
    [InlineData("unexpected-permission")]
    [InlineData("null-result")]
    public async Task ReturnedPolicyErrorsCannotQualifySimulation(string behavior)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var candidate = new WolfAuthGovernanceReturnedPolicyFixture(host, behavior);
        var result = await candidate.Service.SimulateAsync("admin", await candidate.RequestAsync());
        Assert.False(result.Succeeded);
        Assert.Null(result.Value);
        Assert.Equal("policy-error", result.Reason);
        var audit = Assert.Single((await host.Store.ReadLocalStateAsync()).RecentAudit);
        Assert.Equal(WolfAuthAuditAction.PolicySimulated, audit.Action);
        Assert.False(audit.Succeeded);
        Assert.Equal("policy-error", audit.Metadata["decisionReason"]);
        Assert.Equal("v1", audit.Metadata["policyVersion"]);
        Assert.Equal("v1", host.Policy.PolicyVersion);
    }

    /// <summary>A failure on just one side cannot be reported as an authoritative access gain or loss.</summary>
    [Theory]
    [InlineData("remote-unavailable", "v1")]
    [InlineData("remote-unavailable", "v2")]
    [InlineData("remote-invalid", "v1")]
    [InlineData("remote-invalid", "v2")]
    [InlineData("degraded-cache", "v1")]
    [InlineData("degraded-cache", "v2")]
    public async Task OneSidedPolicyFailureDoesNotProduceImpacts(string behavior, string version)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var candidate = new WolfAuthGovernanceReturnedPolicyFixture(host, behavior, version);
        var result = await candidate.Service.SimulateAsync("admin", await candidate.RequestAsync());
        Assert.False(result.Succeeded);
        Assert.Null(result.Value);
        Assert.False(Assert.Single((await host.Store.ReadLocalStateAsync()).RecentAudit).Succeeded);
    }

    /// <summary>Valid explicit allows and ordinary denials remain complete decisions, including a real proposed access loss.</summary>
    [Theory]
    [InlineData("allow", true, true)]
    [InlineData("deny", false, false)]
    [InlineData("versioned-deny", true, false)]
    public async Task ValidExplicitDecisionsRemainComplete(string behavior, bool before, bool after)
    {
        await using var host = new WolfAuthGovernanceFixture();
        await host.SeedAsync();
        var candidate = new WolfAuthGovernanceReturnedPolicyFixture(host, behavior);
        var result = await candidate.Service.SimulateAsync("admin", await candidate.RequestAsync());
        Assert.True(result.Succeeded);
        var impact = Assert.Single(result.Value!.Impacts);
        Assert.True(impact.IsComplete);
        Assert.Equal(before, impact.BeforeAllowed);
        Assert.Equal(after, impact.AfterAllowed);
        Assert.True(Assert.Single((await host.Store.ReadLocalStateAsync()).RecentAudit).Succeeded);
    }
}
