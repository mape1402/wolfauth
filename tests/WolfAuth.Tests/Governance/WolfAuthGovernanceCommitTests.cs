using Microsoft.EntityFrameworkCore.Diagnostics;

namespace WolfAuth.Tests.Governance;

/// <summary>Injects persistence faults at SaveChanges to verify rollback of staged governance and its audit.</summary>
public sealed class WolfAuthGovernanceCommitTests
{
    /// <summary>A failed atomic save discards a staged change and successful verdict before writing failure evidence.</summary>
    [Fact]
    public async Task FailedCommitDoesNotLeaveTeamOrSuccessfulAudit()
    {
        var failure = new Fault();
        await using var host = new WolfAuthGovernanceFixture(failure);
        await host.SeedAsync();
        failure.Armed = true;
        var result = await host.Service.ApplyAsync("admin", new() { Operation = WolfAuthGovernanceOperation.UpsertTeam,
            Team = new() { TeamKey = "must-not-persist", DisplayName = "Rejected" } });
        Assert.False(result.Succeeded);
        Assert.Equal("provider-error", result.Reason);
        Assert.Null(await host.Store.FindTeamAsync("must-not-persist"));
        var audit = Assert.Single((await host.Store.ReadLocalStateAsync()).RecentAudit);
        Assert.False(audit.Succeeded);
        Assert.Equal("provider-error", audit.Metadata["decisionReason"]);
    }

    /// <summary>Cancellation while recording a denied operation propagates without committing its pending audit.</summary>
    [Fact]
    public async Task CancellationDuringDeniedAuditDoesNotCommit()
    {
        using var cancellation = new CancellationTokenSource();
        var failure = new Fault { Cancel = cancellation };
        await using var host = new WolfAuthGovernanceFixture(failure);
        await host.SeedAsync();
        failure.Armed = true;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => host.Service.ApplyAsync("alice", new()
            { Operation = WolfAuthGovernanceOperation.UpsertTeam, Team = new() { TeamKey = "x", DisplayName = "X" } }, cancellation.Token).AsTask());
        Assert.Empty(host.Context.ChangeTracker.Entries());
        Assert.Empty((await host.Store.ReadLocalStateAsync()).RecentAudit);
    }

    private sealed class Fault : SaveChangesInterceptor
    {
        public bool Armed { get; set; }
        public CancellationTokenSource? Cancel { get; init; }
        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(DbContextEventData eventData,
            InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            if (Armed)
            {
                Armed = false;
                if (Cancel is not null)
                {
                    Cancel.Cancel();
                    throw new OperationCanceledException(Cancel.Token);
                }
                throw new InvalidOperationException("Controlled failure before an atomic save.");
            }
            return ValueTask.FromResult(result);
        }
    }
}
