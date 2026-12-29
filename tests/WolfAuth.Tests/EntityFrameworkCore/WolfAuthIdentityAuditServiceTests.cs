using Microsoft.EntityFrameworkCore;
using WolfAuth.EntityFrameworkCore;

namespace WolfAuth.Tests.EntityFrameworkCore;

/// <summary>
/// Tests durable WolfAuth identity audit recording across database scopes.
/// </summary>
public sealed class WolfAuthIdentityAuditServiceTests
{
    /// <summary>
    /// Verifies sign-in outcomes and correlation identifiers survive a fresh EF scope.
    /// </summary>
    [Fact]
    public async Task RecordAsync_PersistsSuccessAndFailureWithoutSecrets()
    {
        var options = CreateOptions();
        var successId = Guid.NewGuid();
        var failureId = Guid.NewGuid();
        await using (var context = new WolfAuthDbContext(options))
        {
            var store = new WolfAuthEntityFrameworkStore(context);
            var service = new WolfAuthIdentityAuditService(store, store);
            await service.RecordAsync(new WolfAuthIdentityAuditEvent
            {
                Action = WolfAuthAuditAction.SignInSucceeded,
                SubjectId = "subject-1",
                CorrelationId = successId
            });
            await service.RecordAsync(new WolfAuthIdentityAuditEvent
            {
                Action = WolfAuthAuditAction.SignInFailed,
                CorrelationId = failureId
            });
        }

        await using (var context = new WolfAuthDbContext(options))
        {
            var store = new WolfAuthEntityFrameworkStore(context);
            var records = await new WolfAuthIdentityAuditService(store, store).GetRecentAsync();
            var success = Assert.Single(records, item => item.Action == WolfAuthAuditAction.SignInSucceeded);
            var failure = Assert.Single(records, item => item.Action == WolfAuthAuditAction.SignInFailed);
            Assert.True(success.Succeeded);
            Assert.Equal((WolfAuthSubjectId)"subject-1", success.ActorSubjectId);
            Assert.Equal(successId.ToString("n"), success.CorrelationId);
            Assert.False(failure.Succeeded);
            Assert.Null(failure.SubjectId);
            Assert.Null(failure.ActorSubjectId);
            Assert.Equal(failureId.ToString("n"), failure.CorrelationId);
            Assert.All(records, record =>
            {
                Assert.NotEqual(default, record.OccurredAt);
                Assert.DoesNotContain(record.Metadata.Keys, key =>
                    key.Contains("token", StringComparison.OrdinalIgnoreCase) ||
                    key.Contains("password", StringComparison.OrdinalIgnoreCase) ||
                    key.Contains("secret", StringComparison.OrdinalIgnoreCase));
            });
        }
    }

    /// <summary>
    /// Verifies unsupported actions and empty correlations never produce audit records.
    /// </summary>
    [Fact]
    public async Task RecordAsync_RejectsInvalidIdentityEvents()
    {
        await using var context = new WolfAuthDbContext(CreateOptions());
        var store = new WolfAuthEntityFrameworkStore(context);
        var service = new WolfAuthIdentityAuditService(store, store);

        await Assert.ThrowsAsync<ArgumentException>(async () => await service.RecordAsync(
            new WolfAuthIdentityAuditEvent
            { Action = WolfAuthAuditAction.AssignmentUpserted, CorrelationId = Guid.NewGuid() }));
        await Assert.ThrowsAsync<ArgumentException>(async () => await service.RecordAsync(
            new WolfAuthIdentityAuditEvent
            { Action = WolfAuthAuditAction.SignInSucceeded, CorrelationId = Guid.Empty }));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () => await service.GetRecentAsync(101));
        Assert.Empty(await store.GetRecentAsync());
    }

    /// <summary>
    /// Verifies sign-out and session-end events keep their actor and result.
    /// </summary>
    [Fact]
    public async Task RecordAsync_PersistsSignOutAndSessionEnd()
    {
        var options = CreateOptions();
        await using (var context = new WolfAuthDbContext(options))
        {
            var store = new WolfAuthEntityFrameworkStore(context);
            var service = new WolfAuthIdentityAuditService(store, store);
            await service.RecordAsync(new WolfAuthIdentityAuditEvent
            {
                Action = WolfAuthAuditAction.SignedOut,
                SubjectId = "subject-1",
                CorrelationId = Guid.NewGuid()
            });
            await service.RecordAsync(new WolfAuthIdentityAuditEvent
            {
                Action = WolfAuthAuditAction.SessionEnded,
                SubjectId = "subject-1",
                CorrelationId = Guid.NewGuid()
            });
        }

        await using (var context = new WolfAuthDbContext(options))
        {
            var store = new WolfAuthEntityFrameworkStore(context);
            var records = await new WolfAuthIdentityAuditService(store, store).GetRecentAsync();
            Assert.Equal(2, records.Count);
            Assert.Contains(records, record => record.Action == WolfAuthAuditAction.SignedOut &&
                record.Succeeded && record.ActorSubjectId == (WolfAuthSubjectId)"subject-1");
            Assert.Contains(records, record => record.Action == WolfAuthAuditAction.SessionEnded &&
                record.Succeeded && record.ActorSubjectId == (WolfAuthSubjectId)"subject-1");
        }
    }

    /// <summary>
    /// Identity audit retains an explicit actor and excludes unrelated authorization records.
    /// </summary>
    [Fact]
    public async Task GetRecentAsync_FiltersNonIdentityActionsAndKeepsExplicitActor()
    {
        var store = new WolfAuthInMemoryPersistenceStore();
        var service = new WolfAuthIdentityAuditService(store, store);
        await store.AppendAsync(new WolfAuthAuditRecord
        { Action = WolfAuthAuditAction.AuthorizationEvaluated, Message = "decision" });
        await service.RecordAsync(new WolfAuthIdentityAuditEvent
        {
            Action = WolfAuthAuditAction.SignedOut,
            SubjectId = "subject-1",
            ActorSubjectId = "admin-1",
            CorrelationId = Guid.NewGuid()
        });

        var record = Assert.Single(await service.GetRecentAsync(1));
        Assert.Equal(WolfAuthAuditAction.SignedOut, record.Action);
        Assert.Equal((WolfAuthSubjectId)"admin-1", record.ActorSubjectId);
    }

    /// <summary>
    /// Verifies subject provisioning and deactivation audits persist with their mutations.
    /// </summary>
    [Fact]
    public async Task Provisioning_PersistsIdentityAuditAcrossScopes()
    {
        var options = CreateOptions();
        await using (var context = new WolfAuthDbContext(options))
        {
            var store = new WolfAuthEntityFrameworkStore(context);
            var service = new WolfAuthProvisioningService(store, store, store);
            var result = await service.UpsertSubjectAsync(new WolfAuthProvisioningRequest
            {
                SubjectId = "subject-1",
                Provider = "test",
                ExternalUserId = "subject-1"
            });
            Assert.True(await service.DeactivateSubjectAsync(result.Subject.SubjectId));
        }

        await using (var context = new WolfAuthDbContext(options))
        {
            var store = new WolfAuthEntityFrameworkStore(context);
            var records = await new WolfAuthIdentityAuditService(store, store).GetRecentAsync();
            Assert.Contains(records, record => record.Action == WolfAuthAuditAction.SubjectProvisioned &&
                record.CorrelationId is not null);
            Assert.Contains(records, record => record.Action == WolfAuthAuditAction.SubjectDeactivated &&
                record.CorrelationId is not null);
            Assert.False((await store.FindSubjectAsync("subject-1"))?.IsActive);
        }
    }

    private static DbContextOptions<WolfAuthDbContext> CreateOptions() =>
        new DbContextOptionsBuilder<WolfAuthDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString("n"))
            .Options;
}
