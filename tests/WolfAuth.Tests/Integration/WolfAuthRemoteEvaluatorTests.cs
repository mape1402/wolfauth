using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using WolfAuth.AspNetCore;

namespace WolfAuth.Tests.Integration;

/// <summary>
/// Tests the remote WolfAuth evaluator through its HTTP contract.
/// </summary>
public sealed class WolfAuthRemoteEvaluatorTests
{
    private static readonly WolfAuthRemoteScope Scope = new()
    { TenantKey = "tenant-a", EnvironmentKey = "qa" };

    private const string AllowedDecision = """
        {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"subjectId":"subject-1", "policyVersion":"policy-7", "result":{"isAllowed":true,"reason":1,"scopeKey":"global","permissionKey":"projects.edit"}}
        """;

    /// <summary>
    /// Verifies the client sends a scoped, authenticated version-one decision request.
    /// </summary>
    [Fact]
    public async Task CanAsync_SendsAuthenticatedScopedDecision()
    {
        var handler = new StubHandler(async request =>
        {
            Assert.Equal("/v1/decisions", request.RequestUri?.AbsolutePath);
            Assert.Equal("Bearer", request.Headers.Authorization?.Scheme);
            Assert.Equal("test-service-token", request.Headers.Authorization?.Parameter);
            using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync());
            Assert.Equal("tenant-a", body.RootElement.GetProperty("scope").GetProperty("tenantKey").GetString());
            Assert.Equal("qa", body.RootElement.GetProperty("scope").GetProperty("environmentKey").GetString());
            Assert.Equal("projects.edit", body.RootElement.GetProperty("permissionKey").GetString());
            Assert.Equal("project:42", body.RootElement.GetProperty("resourceKey").GetString());
            Assert.Equal("policy-6", body.RootElement.GetProperty("requestedPolicyVersion").GetString());
            return JsonResponse(AllowedDecision);
        });
        var evaluator = CreateEvaluator(handler);

        var result = await evaluator.CanAsync(Context());

        Assert.True(result.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.AllowedByDirectPermission, result.Reason);
        Assert.Equal("policy-7", result.PolicyVersion);
        Assert.Equal(1, handler.CallCount);
    }

    /// <summary>
    /// Verifies an unavailable service credential denies before any HTTP request.
    /// </summary>
    [Fact]
    public async Task CanAsync_DeniesWhenServiceCredentialIsMissing()
    {
        var handler = new StubHandler(_ => throw new InvalidOperationException("No request expected."));
        var evaluator = CreateEvaluator(handler, token: null);

        var result = await evaluator.CanAsync(Context());

        Assert.False(result.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
        Assert.Equal(0, handler.CallCount);
    }

    /// <summary>
    /// Invalid local context and incomplete service scope deny before transport.
    /// </summary>
    [Theory]
    [InlineData("tenant")]
    [InlineData("environment")]
    [InlineData("resource")]
    [InlineData("permission")]
    [InlineData("policy")]
    [InlineData("kind")]
    public async Task CanAsync_DeniesInvalidInputWithoutTransport(string variant)
    {
        var handler = new StubHandler(_ => throw new InvalidOperationException("No request expected."));
        var scope = variant switch
        {
            "tenant" => Scope with { TenantKey = "" },
            "environment" => Scope with { EnvironmentKey = "" },
            _ => Scope
        };
        var context = variant switch
        {
            "resource" => Context() with { Resource = new object() },
            "permission" => Context() with { PermissionKey = null },
            "policy" => WolfAuthEvaluationContext.ForPolicy(Subject(), "projects.policy")
                with { PolicyKey = null },
            "kind" => Context() with { Kind = (WolfAuthEvaluationKind)999 },
            _ => Context()
        };

        var result = await CreateEvaluator(handler, scope: scope).CanAsync(context);

        Assert.Equal(WolfAuthEvaluationReason.DeniedInvalidRequest, result.Reason);
        Assert.Equal(0, handler.CallCount);
    }

    /// <summary>
    /// A malformed or mismatched server decision never authorizes the caller.
    /// </summary>
    [Theory]
    [InlineData("null")]
    [InlineData("subject")]
    [InlineData("version")]
    [InlineData("result")]
    [InlineData("reason")]
    [InlineData("scope-key")]
    [InlineData("permission-key")]
    [InlineData("policy-key")]
    [InlineData("null-scope")]
    public async Task CanAsync_DeniesInvalidDecisionContract(string variant)
    {
        var body = variant switch
        {
            "null" => "null",
            "subject" => AllowedDecision.Replace("subject-1", "subject-2", StringComparison.Ordinal),
            "version" => AllowedDecision.Replace("policy-7", "", StringComparison.Ordinal),
            "result" => AllowedDecision.Replace(
                "\"result\":{\"isAllowed\":true,\"reason\":1,\"scopeKey\":\"global\",\"permissionKey\":\"projects.edit\"}",
                "\"result\":null", StringComparison.Ordinal),
            "reason" => AllowedDecision.Replace("\"reason\":1", "\"reason\":999",
                StringComparison.Ordinal),
            "scope-key" => AllowedDecision.Replace("\"scopeKey\":\"global\"",
                "\"scopeKey\":\"project:other\"", StringComparison.Ordinal),
            "permission-key" => AllowedDecision.Replace("\"permissionKey\":\"projects.edit\"",
                "\"permissionKey\":\"other.permission\"", StringComparison.Ordinal),
            "null-scope" => AllowedDecision.Replace(
                "\"scope\":{\"tenantKey\":\"tenant-a\",\"environmentKey\":\"qa\"}",
                "\"scope\":null", StringComparison.Ordinal),
            _ => AllowedDecision.Replace("\"permissionKey\":\"projects.edit\"",
                "\"permissionKey\":\"projects.edit\",\"policyKey\":\"other.policy\"",
                StringComparison.Ordinal)
        };
        var evaluator = CreateEvaluator(new StubHandler(_ => Task.FromResult(JsonResponse(body))));

        var result = await evaluator.CanAsync(Context());

        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteInvalidResponse, result.Reason);
    }

    /// <summary>
    /// Verifies a response for a different tenant cannot authorize the caller.
    /// </summary>
    [Fact]
    public async Task CanAsync_DeniesCrossTenantDecision()
    {
        var handler = new StubHandler(_ => Task.FromResult(JsonResponse(
            AllowedDecision.Replace("tenant-a", "tenant-b", StringComparison.Ordinal))));
        var evaluator = CreateEvaluator(handler);

        var result = await evaluator.CanAsync(Context());

        Assert.False(result.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteInvalidResponse, result.Reason);
    }

    /// <summary>
    /// Verifies policy denials retain the server's deterministic reason and version.
    /// </summary>
    [Fact]
    public async Task CanAsync_ReportsScopedPolicyDenial()
    {
        const string body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"subjectId":"subject-1", "policyVersion":"policy-7", "result":{"isAllowed":false,"reason":105,"scopeKey":"global","policyKey":"projects.policy"}}
            """;
        var evaluator = CreateEvaluator(new StubHandler(_ => Task.FromResult(JsonResponse(body))));

        var result = await evaluator.CanAsync(WolfAuthEvaluationContext.ForPolicy(
            Subject(), "projects.policy"));

        Assert.False(result.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedPolicyFailed, result.Reason);
        Assert.Equal("policy-7", result.PolicyVersion);
    }

    /// <summary>
    /// Verifies an inconsistent allow flag and denial reason cannot grant access.
    /// </summary>
    [Fact]
    public async Task CanAsync_DeniesInconsistentRemoteOutcome()
    {
        var body = AllowedDecision.Replace("\"reason\":1", "\"reason\":101", StringComparison.Ordinal);
        var evaluator = CreateEvaluator(new StubHandler(_ => Task.FromResult(JsonResponse(body))));

        var result = await evaluator.CanAsync(Context());

        Assert.False(result.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteInvalidResponse, result.Reason);
    }

    /// <summary>
    /// A response with contradictory policy versions cannot seed an allow for degraded mode.
    /// </summary>
    [Fact]
    public async Task CanAsync_RejectsConflictingNestedVersionWithoutCachingAllow()
    {
        var calls = 0;
        var inconsistent = AllowedDecision.Replace(
            "\"result\":{", "\"result\":{\"policyVersion\":\"policy-other\",", StringComparison.Ordinal);
        var handler = new StubHandler(_ => Task.FromResult(++calls == 1
            ? JsonResponse(inconsistent)
            : new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)));
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        var evaluator = CreateEvaluator(handler, cache: cache, options: new WolfAuthRemoteClientOptions
        {
            Scope = Scope, DecisionCacheTimeToLive = TimeSpan.FromMinutes(1),
            PermissionDegradedPolicy = WolfAuthRemoteDegradedPolicy.UseCachedDecision
        });

        var invalid = await evaluator.CanAsync(Context());
        var outage = await evaluator.CanAsync(Context());

        Assert.False(invalid.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteInvalidResponse, invalid.Reason);
        Assert.False(outage.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, outage.Reason);
        Assert.Null(cache.GetStatus(Scope).PolicyVersion);
        Assert.Equal(2, handler.CallCount);
    }

    /// <summary>A matching nested policy version is accepted by the remote client.</summary>
    [Fact]
    public async Task CanAsync_AcceptsMatchingNestedVersion()
    {
        var consistent = AllowedDecision.Replace(
            "\"result\":{", "\"result\":{\"policyVersion\":\"policy-7\",", StringComparison.Ordinal);
        var evaluator = CreateEvaluator(new StubHandler(_ => Task.FromResult(JsonResponse(consistent))));

        var result = await evaluator.CanAsync(Context());

        Assert.True(result.IsAllowed);
        Assert.Equal("policy-7", result.PolicyVersion);
    }

    /// <summary>
    /// Verifies remote transport failure cannot grant access.
    /// </summary>
    [Fact]
    public async Task CanAsync_DeniesRemoteServiceFailure()
    {
        var handler = new StubHandler(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)));
        var evaluator = CreateEvaluator(handler);

        var result = await evaluator.CanAsync(Context());

        Assert.False(result.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
    }

    /// <summary>
    /// Verifies remote policy version and actor are retained in local decision audit.
    /// </summary>
    [Fact]
    public async Task CanAsync_AuditsRemoteDecisionVersion()
    {
        var handler = new StubHandler(_ => Task.FromResult(JsonResponse(AllowedDecision)));
        var audit = new WolfAuthInMemoryPersistenceStore();
        var evaluator = new WolfAuthAuditingEvaluator(CreateEvaluator(handler), audit);

        await evaluator.CanAsync(Context());

        var record = Assert.Single(await audit.GetRecentAsync());
        Assert.Equal((WolfAuthSubjectId)"subject-1", record.ActorSubjectId);
        Assert.Equal("policy-7", record.Metadata["policyVersion"]);
        Assert.Equal("AllowedByDirectPermission", record.Metadata["reason"]);
    }

    /// <summary>
    /// Verifies effective access is returned only from the matching version-one scope.
    /// </summary>
    [Fact]
    public async Task GetEffectiveAccessAsync_RequiresMatchingScopeAndSubject()
    {
        const string body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"access":{"subject":{"subjectId":"subject-1","provider":"test","externalUserId":"subject-1"},"isKnownSubject":true}}
            """;
        var handler = new StubHandler(request =>
        {
            Assert.Equal("/v1/effective-access", request.RequestUri?.AbsolutePath);
            return Task.FromResult(JsonResponse(body));
        });
        var evaluator = CreateEvaluator(handler);

        var access = await evaluator.GetEffectiveAccessAsync(Subject());

        Assert.True(access.IsKnownSubject);
        Assert.Equal((WolfAuthSubjectId)"subject-1", access.Subject.SubjectId);
    }

    /// <summary>
    /// Verifies a cross-tenant effective-access snapshot is not returned.
    /// </summary>
    [Fact]
    public async Task GetEffectiveAccessAsync_RejectsCrossTenantSnapshot()
    {
        const string body = """
            {"scope":{"tenantKey":"tenant-b","environmentKey":"qa"},"access":{"subject":{"subjectId":"subject-1","provider":"test","externalUserId":"subject-1"},"isKnownSubject":true}}
            """;
        var evaluator = CreateEvaluator(new StubHandler(_ => Task.FromResult(JsonResponse(body))));

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await evaluator.GetEffectiveAccessAsync(Subject()));
    }

    /// <summary>
    /// Missing service configuration, failed transport and invalid access receipts fail closed.
    /// </summary>
    [Theory]
    [InlineData("scope")]
    [InlineData("credential")]
    [InlineData("status")]
    [InlineData("null")]
    [InlineData("subject")]
    [InlineData("transport")]
    [InlineData("malformed")]
    [InlineData("timeout")]
    [InlineData("access")]
    public async Task GetEffectiveAccessAsync_RejectsUnavailableOrInvalidService(string variant)
    {
        const string body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"access":{"subject":{"subjectId":"subject-1","provider":"test","externalUserId":"subject-1"},"isKnownSubject":true}}
            """;
        var handler = new StubHandler(_ => variant switch
        {
            "status" => Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)),
            "transport" => throw new HttpRequestException("test transport failure"),
            "timeout" => throw new TaskCanceledException("test service timeout"),
            "null" => Task.FromResult(JsonResponse("null")),
            "access" => Task.FromResult(JsonResponse(body.Replace(
                "\"access\":{\"subject\":{\"subjectId\":\"subject-1\",\"provider\":\"test\",\"externalUserId\":\"subject-1\"},\"isKnownSubject\":true}",
                "\"access\":null", StringComparison.Ordinal))),
            "malformed" => Task.FromResult(JsonResponse("{")),
            "subject" => Task.FromResult(JsonResponse(
                body.Replace("subject-1", "subject-2", StringComparison.Ordinal))),
            _ => throw new InvalidOperationException("No request expected.")
        });
        var scope = variant == "scope" ? Scope with { EnvironmentKey = "" } : Scope;
        var token = variant == "credential" ? null : "test-service-token";
        var evaluator = CreateEvaluator(handler, token, scope);

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await evaluator.GetEffectiveAccessAsync(Subject()));

        Assert.Equal(variant is "scope" or "credential" ? 0 : 1, handler.CallCount);
    }

    /// <summary>
    /// Verifies remote assignment changes carry actor and scope through the versioned admin API.
    /// </summary>
    [Fact]
    public async Task UpsertAssignmentAsync_SendsAuthenticatedScopedChange()
    {
        const string body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"actorSubjectId":"admin", "result":{"assignment":{"assignmentId":"grant-1","targetKind":0,"subjectId":"subject-1","grantKind":1,"permissionKey":"projects.edit","scopeKey":"global"}}}
            """;
        var handler = new StubHandler(async request =>
        {
            Assert.Equal("/v1/admin/assignments", request.RequestUri?.AbsolutePath);
            Assert.Equal("test-service-token", request.Headers.Authorization?.Parameter);
            using var sent = JsonDocument.Parse(await request.Content!.ReadAsStringAsync());
            Assert.Equal("admin", sent.RootElement.GetProperty("actorSubjectId").GetString());
            Assert.Equal("qa", sent.RootElement.GetProperty("scope").GetProperty("environmentKey").GetString());
            return JsonResponse(body);
        });
        var evaluator = CreateEvaluator(handler);
        var request = new WolfAuthAssignmentRequest
        {
            ActorSubjectId = "admin",
            Assignment = new WolfAuthAssignment
            {
                AssignmentId = "grant-1",
                TargetKind = WolfAuthAssignmentTargetKind.Subject,
                SubjectId = "subject-1",
                GrantKind = WolfAuthAssignmentGrantKind.Permission,
                PermissionKey = "projects.edit"
            }
        };

        var result = await evaluator.UpsertAssignmentAsync(request);

        Assert.True(result.Succeeded);
        Assert.Equal("grant-1", result.Assignment?.AssignmentId);
    }

    /// <summary>
    /// Verifies a remote assignment response from another tenant is rejected.
    /// </summary>
    [Fact]
    public async Task UpsertAssignmentAsync_RejectsCrossTenantResponse()
    {
        const string body = """
            {"scope":{"tenantKey":"tenant-b","environmentKey":"qa"},"actorSubjectId":"admin", "result":{"assignment":{"assignmentId":"grant-1","targetKind":0,"subjectId":"subject-1","grantKind":1,"permissionKey":"projects.edit","scopeKey":"global"}}}
            """;
        var evaluator = CreateEvaluator(new StubHandler(_ => Task.FromResult(JsonResponse(body))));

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await evaluator.UpsertAssignmentAsync(new WolfAuthAssignmentRequest
            {
                ActorSubjectId = "admin",
                Assignment = new WolfAuthAssignment
                {
                    AssignmentId = "grant-1",
                    TargetKind = WolfAuthAssignmentTargetKind.Subject,
                    SubjectId = "subject-1",
                    GrantKind = WolfAuthAssignmentGrantKind.Permission,
                    PermissionKey = "projects.edit"
                }
            }));
    }

    /// <summary>
    /// Invalid administration input and unavailable transport cannot write an assignment.
    /// </summary>
    [Theory]
    [InlineData("scope")]
    [InlineData("actor")]
    [InlineData("assignment")]
    [InlineData("credential")]
    [InlineData("status")]
    public async Task UpsertAssignmentAsync_RejectsInvalidOrUnavailableService(string variant)
    {
        var handler = new StubHandler(_ => variant == "status"
            ? Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable))
            : throw new InvalidOperationException("No request expected."));
        var scope = variant == "scope" ? Scope with { TenantKey = "" } : Scope;
        var token = variant == "credential" ? null : "test-service-token";
        var request = AssignmentRequest() with
        {
            ActorSubjectId = variant == "actor" ? (WolfAuthSubjectId?)null : "admin",
            Assignment = variant == "assignment" ? null! : AssignmentRequest().Assignment
        };

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await CreateEvaluator(handler, token, scope).UpsertAssignmentAsync(request));

        Assert.Equal(variant == "status" ? 1 : 0, handler.CallCount);
    }

    /// <summary>
    /// A remote assignment receipt must retain the scope, actor and requested assignment.
    /// </summary>
    [Theory]
    [InlineData("null")]
    [InlineData("actor")]
    [InlineData("result")]
    [InlineData("assignment")]
    [InlineData("missing-assignment")]
    public async Task UpsertAssignmentAsync_RejectsInvalidReceipt(string variant)
    {
        const string valid = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"actorSubjectId":"admin","result":{"assignment":{"assignmentId":"grant-1","targetKind":0,"subjectId":"subject-1","grantKind":1,"permissionKey":"projects.edit","scopeKey":"global"}}}
            """;
        var body = variant switch
        {
            "null" => "null",
            "actor" => valid.Replace("\"actorSubjectId\":\"admin\"",
                "\"actorSubjectId\":\"other-admin\"", StringComparison.Ordinal),
            "result" => valid.Replace(
                "\"result\":{\"assignment\":{\"assignmentId\":\"grant-1\",\"targetKind\":0,\"subjectId\":\"subject-1\",\"grantKind\":1,\"permissionKey\":\"projects.edit\",\"scopeKey\":\"global\"}}",
                "\"result\":null", StringComparison.Ordinal),
            "missing-assignment" => valid.Replace(
                "\"result\":{\"assignment\":{\"assignmentId\":\"grant-1\",\"targetKind\":0,\"subjectId\":\"subject-1\",\"grantKind\":1,\"permissionKey\":\"projects.edit\",\"scopeKey\":\"global\"}}",
                "\"result\":{}", StringComparison.Ordinal),
            _ => valid.Replace("\"assignmentId\":\"grant-1\"",
                "\"assignmentId\":\"other-grant\"", StringComparison.Ordinal)
        };
        var evaluator = CreateEvaluator(new StubHandler(_ => Task.FromResult(JsonResponse(body))));

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await evaluator.UpsertAssignmentAsync(AssignmentRequest()));
    }

    /// <summary>
    /// A remote validation denial remains a failed result for the caller.
    /// </summary>
    [Fact]
    public async Task UpsertAssignmentAsync_ReturnsValidationFailure()
    {
        const string body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"actorSubjectId":"admin","result":{"validation":{"errors":["Invalid grant."]}}}
            """;
        var evaluator = CreateEvaluator(new StubHandler(_ => Task.FromResult(JsonResponse(body))));

        var result = await evaluator.UpsertAssignmentAsync(AssignmentRequest());

        Assert.False(result.Succeeded);
        Assert.Contains("Invalid grant.", result.Validation?.Errors ?? []);
    }

    /// <summary>
    /// Verifies remote removal rejects an absent actor before sending a request.
    /// </summary>
    [Fact]
    public async Task RemoveAssignmentAsync_RequiresActor()
    {
        var handler = new StubHandler(_ => throw new InvalidOperationException("No request expected."));
        var evaluator = CreateEvaluator(handler);

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await evaluator.RemoveAssignmentAsync("grant-1"));

        Assert.Equal(0, handler.CallCount);
    }

    /// <summary>
    /// Verifies remote assignment removal returns only a matching scoped receipt.
    /// </summary>
    [Fact]
    public async Task RemoveAssignmentAsync_RequiresMatchingScopedReceipt()
    {
        const string body = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"actorSubjectId":"admin","assignmentId":"grant-1","removed":true}
            """;
        var handler = new StubHandler(request =>
        {
            Assert.Equal("/v1/admin/assignments/remove", request.RequestUri?.AbsolutePath);
            return Task.FromResult(JsonResponse(body));
        });
        var evaluator = CreateEvaluator(handler);

        var removed = await evaluator.RemoveAssignmentAsync("grant-1", "admin");

        Assert.True(removed);
        Assert.Equal(1, handler.CallCount);
    }

    /// <summary>
    /// Invalid scope, missing credential and service failure cannot remove an assignment.
    /// </summary>
    [Theory]
    [InlineData("scope")]
    [InlineData("credential")]
    [InlineData("status")]
    public async Task RemoveAssignmentAsync_RejectsUnavailableService(string variant)
    {
        var handler = new StubHandler(_ => variant == "status"
            ? Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable))
            : throw new InvalidOperationException("No request expected."));
        var scope = variant == "scope" ? Scope with { EnvironmentKey = "" } : Scope;
        var token = variant == "credential" ? null : "test-service-token";

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await CreateEvaluator(handler, token, scope).RemoveAssignmentAsync("grant-1", "admin"));

        Assert.Equal(variant == "status" ? 1 : 0, handler.CallCount);
    }

    /// <summary>
    /// A remote removal receipt must match the requested actor and assignment.
    /// </summary>
    [Theory]
    [InlineData("null")]
    [InlineData("scope")]
    [InlineData("actor")]
    [InlineData("assignment")]
    public async Task RemoveAssignmentAsync_RejectsInvalidReceipt(string variant)
    {
        const string valid = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"actorSubjectId":"admin","assignmentId":"grant-1","removed":true}
            """;
        var body = variant switch
        {
            "null" => "null",
            "scope" => valid.Replace("tenant-a", "tenant-b", StringComparison.Ordinal),
            "actor" => valid.Replace("\"actorSubjectId\":\"admin\"",
                "\"actorSubjectId\":\"other-admin\"", StringComparison.Ordinal),
            _ => valid.Replace("\"assignmentId\":\"grant-1\"",
                "\"assignmentId\":\"other-grant\"", StringComparison.Ordinal)
        };
        var evaluator = CreateEvaluator(new StubHandler(_ => Task.FromResult(JsonResponse(body))));

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await evaluator.RemoveAssignmentAsync("grant-1", "admin"));
    }

    private static WolfAuthAssignmentRequest AssignmentRequest() => new()
    {
        ActorSubjectId = "admin",
        Assignment = new WolfAuthAssignment
        {
            AssignmentId = "grant-1", TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = "subject-1", GrantKind = WolfAuthAssignmentGrantKind.Permission,
            PermissionKey = "projects.edit"
        }
    };

    /// <summary>
    /// Verifies remote mode replaces the shared evaluator and administration abstractions.
    /// </summary>
    [Fact]
    public async Task AddWolfAuthRemote_SelectsRemoteAbstractions()
    {
        var services = new ServiceCollection();
        services.AddWolfAuth(wolf => wolf.Registry.AddPermission("projects.edit"));
        services.AddSingleton<IWolfAuthRemoteServiceTokenProvider>(new StubTokenProvider(null));
        services.AddWolfAuthRemote(new WolfAuthRemoteClientOptions { Scope = Scope });
        await using var provider = services.BuildServiceProvider();
        await using var scope = provider.CreateAsyncScope();

        var evaluator = scope.ServiceProvider.GetRequiredService<IWolfAuthEvaluator>();
        var administration = scope.ServiceProvider.GetRequiredService<IWolfAuthAdministrationService>();
        var result = await evaluator.CanAsync(Context());

        Assert.IsType<WolfAuthAuditingEvaluator>(evaluator);
        Assert.IsType<WolfAuthRemoteEvaluator>(administration);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
    }

    /// <summary>
    /// An explicit degraded permission policy marks a cached allow during a remote outage.
    /// </summary>
    [Fact]
    public async Task CanAsync_UsesExplicitVersionedDecisionDuringOutage()
    {
        var calls = 0;
        var handler = new StubHandler(_ => Task.FromResult(++calls == 1
            ? JsonResponse(AllowedDecision)
            : new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)));
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        var evaluator = CreateEvaluator(handler, cache: cache, options: new WolfAuthRemoteClientOptions
        {
            Scope = Scope, DecisionCacheTimeToLive = TimeSpan.FromMinutes(1),
            PermissionDegradedPolicy = WolfAuthRemoteDegradedPolicy.UseCachedDecision
        });

        var first = await evaluator.CanAsync(Context());
        var second = await evaluator.CanAsync(Context());

        Assert.True(first.IsAllowed);
        Assert.True(second.IsAllowed);
        Assert.Equal(WolfAuthEvaluationReason.AllowedByDegradedCache, second.Reason);
        Assert.Equal(2, handler.CallCount);
        Assert.Equal("policy-7", cache.GetStatus(Scope).PolicyVersion);
    }

    /// <summary>
    /// A configured cache does not silently permit an outage when degraded use is disabled.
    /// </summary>
    [Fact]
    public async Task CanAsync_DefaultPolicyDeniesOutageDespiteCachedAllow()
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        cache.Set(Scope, Context(), WolfAuthEvaluationResult.Allow(
            WolfAuthEvaluationReason.AllowedByDirectPermission,
            permissionKey: "projects.edit") with { PolicyVersion = "policy-7" });
        var handler = new StubHandler(_ => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)));
        var evaluator = CreateEvaluator(handler, cache: cache);

        var result = await evaluator.CanAsync(Context());

        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
        Assert.Equal(1, handler.CallCount);
    }

    /// <summary>
    /// Permission fallback does not authorize a policy operation during an outage.
    /// </summary>
    [Fact]
    public async Task CanAsync_DegradedPolicyIsSelectedPerOperation()
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        var context = WolfAuthEvaluationContext.ForPolicy(Subject(), "projects.policy");
        cache.Set(Scope, context, WolfAuthEvaluationResult.Allow(
            WolfAuthEvaluationReason.AllowedByRole, policyKey: "projects.policy")
            with { PolicyVersion = "policy-7" });
        var handler = new StubHandler(_ => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)));
        var evaluator = CreateEvaluator(handler, cache: cache, options: new WolfAuthRemoteClientOptions
        {
            Scope = Scope, DecisionCacheTimeToLive = TimeSpan.FromMinutes(1),
            PermissionDegradedPolicy = WolfAuthRemoteDegradedPolicy.UseCachedDecision
        });

        var result = await evaluator.CanAsync(context);

        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
    }

    /// <summary>
    /// Even an explicitly configured fallback cannot allow without a matching cache entry.
    /// </summary>
    [Fact]
    public async Task CanAsync_DegradedPolicyWithoutMatchingCacheDenies()
    {
        var handler = new StubHandler(_ => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)));
        var evaluator = CreateEvaluator(handler, options: new WolfAuthRemoteClientOptions
        {
            Scope = Scope,
            PermissionDegradedPolicy = WolfAuthRemoteDegradedPolicy.UseCachedDecision
        });

        var result = await evaluator.CanAsync(Context());

        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
    }

    /// <summary>
    /// Authentication failures never reuse a cached allow as a degraded decision.
    /// </summary>
    [Fact]
    public async Task CanAsync_RemoteAuthenticationFailureDoesNotUseCache()
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        cache.Set(Scope, Context(), WolfAuthEvaluationResult.Allow(
            WolfAuthEvaluationReason.AllowedByDirectPermission,
            permissionKey: "projects.edit") with { PolicyVersion = "policy-7" });
        var handler = new StubHandler(_ => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.Forbidden)));
        var evaluator = CreateEvaluator(handler, cache: cache, options: new WolfAuthRemoteClientOptions
        {
            Scope = Scope, DecisionCacheTimeToLive = TimeSpan.FromMinutes(1),
            PermissionDegradedPolicy = WolfAuthRemoteDegradedPolicy.UseCachedDecision
        });

        var result = await evaluator.CanAsync(Context());

        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
    }

    /// <summary>
    /// Missing service credentials cannot use the cached degraded path even when the circuit is open.
    /// </summary>
    [Fact]
    public async Task CanAsync_MissingCredentialDeniesBeforeOpenCircuitFallback()
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        cache.Set(Scope, Context(), WolfAuthEvaluationResult.Allow(
            WolfAuthEvaluationReason.AllowedByDirectPermission,
            permissionKey: "projects.edit") with { PolicyVersion = "policy-7" });
        var circuit = new WolfAuthRemoteCircuitBreaker(1, TimeSpan.FromMinutes(1));
        Assert.True(circuit.TryEnter(out var generation));
        circuit.Fail(generation);
        var handler = new StubHandler(_ => throw new InvalidOperationException("No request expected."));
        var evaluator = CreateEvaluator(handler, token: null, cache: cache, circuit: circuit,
            options: new WolfAuthRemoteClientOptions
            {
                Scope = Scope, DecisionCacheTimeToLive = TimeSpan.FromMinutes(1),
                PermissionDegradedPolicy = WolfAuthRemoteDegradedPolicy.UseCachedDecision
            });

        var result = await evaluator.CanAsync(Context());

        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
        Assert.Equal(0, handler.CallCount);
    }

    /// <summary>
    /// A policy host's invalid-store response never activates cached fallback.
    /// </summary>
    [Fact]
    public async Task CanAsync_BadGatewayDoesNotUseDegradedCache()
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        cache.Set(Scope, Context(), WolfAuthEvaluationResult.Allow(
            WolfAuthEvaluationReason.AllowedByDirectPermission,
            permissionKey: "projects.edit") with { PolicyVersion = "policy-7" });
        var handler = new StubHandler(_ => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.BadGateway)));
        var circuit = new WolfAuthRemoteCircuitBreaker(1, TimeSpan.FromMinutes(1));
        var evaluator = CreateEvaluator(handler, cache: cache, circuit: circuit,
            options: new WolfAuthRemoteClientOptions
            {
                Scope = Scope, DecisionCacheTimeToLive = TimeSpan.FromMinutes(1),
                PermissionDegradedPolicy = WolfAuthRemoteDegradedPolicy.UseCachedDecision
            });

        var result = await evaluator.CanAsync(Context());

        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
        Assert.Equal("closed", circuit.GetStatus().State);
    }

    /// <summary>
    /// Malformed decision JSON denies without opening a cache-eligible outage circuit.
    /// </summary>
    [Fact]
    public async Task CanAsync_MalformedDecisionJsonFailsClosed()
    {
        var circuit = new WolfAuthRemoteCircuitBreaker(1, TimeSpan.FromMinutes(1));
        var evaluator = CreateEvaluator(new StubHandler(_ => Task.FromResult(
            JsonResponse("{invalid"))), circuit: circuit);

        var result = await evaluator.CanAsync(Context());

        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteInvalidResponse, result.Reason);
        Assert.Equal("closed", circuit.GetStatus().State);
    }

    /// <summary>
    /// A credential-provider parsing error denies before entering the circuit.
    /// </summary>
    [Fact]
    public async Task CanAsync_CredentialProviderJsonErrorFailsClosed()
    {
        var circuit = new WolfAuthRemoteCircuitBreaker(1, TimeSpan.FromMinutes(1));
        var evaluator = CreateEvaluator(new StubHandler(_ => throw new InvalidOperationException()),
            circuit: circuit, tokenProvider: new ThrowingTokenProvider(new JsonException()));

        var result = await evaluator.CanAsync(Context());

        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteInvalidResponse, result.Reason);
        Assert.Equal("closed", circuit.GetStatus().State);
    }

    /// <summary>
    /// A credential-provider transport error denies before entering the circuit.
    /// </summary>
    [Fact]
    public async Task CanAsync_CredentialProviderTransportErrorFailsClosed()
    {
        var circuit = new WolfAuthRemoteCircuitBreaker(1, TimeSpan.FromMinutes(1));
        var evaluator = CreateEvaluator(new StubHandler(_ => throw new InvalidOperationException()),
            circuit: circuit, tokenProvider: new ThrowingTokenProvider(new HttpRequestException()));

        var result = await evaluator.CanAsync(Context());

        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
        Assert.Equal("closed", circuit.GetStatus().State);
    }

    /// <summary>
    /// A malformed remote decision cannot be replaced with a cached allow.
    /// </summary>
    [Fact]
    public async Task CanAsync_InvalidRemoteResponseDoesNotUseDegradedCache()
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        cache.Set(Scope, Context(), WolfAuthEvaluationResult.Allow(
            WolfAuthEvaluationReason.AllowedByDirectPermission,
            permissionKey: "projects.edit") with { PolicyVersion = "policy-7" });
        var handler = new StubHandler(_ => Task.FromResult(JsonResponse(
            AllowedDecision.Replace("tenant-a", "tenant-b", StringComparison.Ordinal))));
        var evaluator = CreateEvaluator(handler, cache: cache, options: new WolfAuthRemoteClientOptions
        {
            Scope = Scope, DecisionCacheTimeToLive = TimeSpan.FromMinutes(1),
            PermissionDegradedPolicy = WolfAuthRemoteDegradedPolicy.UseCachedDecision
        });

        var result = await evaluator.CanAsync(Context());

        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteInvalidResponse, result.Reason);
    }

    /// <summary>
    /// A decision overtaken by assignment invalidation cannot authorize or repopulate the cache.
    /// </summary>
    [Fact]
    public async Task CanAsync_DeniesDecisionOvertakenByInvalidation()
    {
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        var handler = new StubHandler(_ =>
        {
            cache.Clear(Scope);
            return Task.FromResult(JsonResponse(AllowedDecision));
        });
        var evaluator = CreateEvaluator(handler, cache: cache);

        var result = await evaluator.CanAsync(Context());

        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteInvalidResponse, result.Reason);
        Assert.Equal(0, cache.GetStatus(Scope).EntryCount);
    }

    /// <summary>
    /// An open circuit denies without another transport call under the default policy.
    /// </summary>
    [Fact]
    public async Task CanAsync_OpenCircuitSkipsRemoteCall()
    {
        var handler = new StubHandler(_ => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)));
        var circuit = new WolfAuthRemoteCircuitBreaker(1, TimeSpan.FromMinutes(1));
        var evaluator = CreateEvaluator(handler, circuit: circuit);

        var first = await evaluator.CanAsync(Context());
        var second = await evaluator.CanAsync(Context());

        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, first.Reason);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, second.Reason);
        Assert.Equal(1, handler.CallCount);
        Assert.Equal("open", circuit.GetStatus().State);
    }

    /// <summary>
    /// A bounded decision timeout denies and contributes to the circuit threshold.
    /// </summary>
    [Fact]
    public async Task CanAsync_TimeoutFailsClosed()
    {
        var circuit = new WolfAuthRemoteCircuitBreaker(1, TimeSpan.FromMinutes(1));
        var evaluator = CreateEvaluator(new TimeoutHandler(), circuit: circuit,
            options: new WolfAuthRemoteClientOptions
            { Scope = Scope, DecisionTimeout = TimeSpan.FromMilliseconds(20) });

        var result = await evaluator.CanAsync(Context());

        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable, result.Reason);
        Assert.Equal("open", circuit.GetStatus().State);
    }

    /// <summary>
    /// A caller cancellation is propagated rather than treated as a degraded decision.
    /// </summary>
    [Fact]
    public async Task CanAsync_PropagatesCallerCancellation()
    {
        var evaluator = CreateEvaluator(new TimeoutHandler());
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await evaluator.CanAsync(Context(), cancellation.Token));
    }

    /// <summary>
    /// Cancelling an admitted recovery probe propagates cancellation and permits the next call.
    /// </summary>
    [Fact]
    public async Task CanAsync_CancelledRecoveryProbeDoesNotStrandCircuit()
    {
        var clock = new TestClock();
        var circuit = new WolfAuthRemoteCircuitBreaker(1, TimeSpan.FromSeconds(30), clock);
        var handler = new RecoveryProbeHandler();
        var evaluator = CreateEvaluator(handler, circuit: circuit);
        Assert.Equal(WolfAuthEvaluationReason.DeniedRemoteUnavailable,
            (await evaluator.CanAsync(Context())).Reason);
        clock.Advance(TimeSpan.FromSeconds(30));
        using var cancellation = new CancellationTokenSource();
        var probe = evaluator.CanAsync(Context(), cancellation.Token).AsTask();
        await handler.ProbeStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => probe);
        var recovered = await evaluator.CanAsync(Context());

        Assert.True(recovered.IsAllowed);
        Assert.Equal(3, handler.CallCount);
        Assert.Equal("closed", circuit.GetStatus().State);
    }

    /// <summary>
    /// An unexpected transport exception also releases an admitted recovery probe.
    /// </summary>
    [Fact]
    public async Task CanAsync_ExceptionalRecoveryProbeDoesNotStrandCircuit()
    {
        var clock = new TestClock();
        var circuit = new WolfAuthRemoteCircuitBreaker(1, TimeSpan.FromSeconds(30), clock);
        var calls = 0;
        var handler = new StubHandler(_ => Task.FromResult(++calls switch
        {
            1 => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable),
            2 => throw new InvalidOperationException("Unexpected transport failure."),
            _ => JsonResponse(AllowedDecision)
        }));
        var evaluator = CreateEvaluator(handler, circuit: circuit);
        await evaluator.CanAsync(Context());
        clock.Advance(TimeSpan.FromSeconds(30));

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await evaluator.CanAsync(Context()));
        var recovered = await evaluator.CanAsync(Context());

        Assert.True(recovered.IsAllowed);
        Assert.Equal(3, handler.CallCount);
        Assert.Equal("closed", circuit.GetStatus().State);
    }

    /// <summary>
    /// Invalid resilience settings cannot be installed in the shared evaluator.
    /// </summary>
    [Theory]
    [InlineData("timeout")]
    [InlineData("threshold")]
    [InlineData("duration")]
    [InlineData("missing-cache")]
    [InlineData("invalid-policy")]
    [InlineData("invalid-policy-operation")]
    [InlineData("missing-policy-cache")]
    public void AddWolfAuthRemote_RejectsInvalidResilienceOptions(string variant)
    {
        var options = new WolfAuthRemoteClientOptions
        {
            Scope = Scope,
            DecisionTimeout = variant == "timeout" ? TimeSpan.Zero : TimeSpan.FromSeconds(1),
            CircuitFailureThreshold = variant == "threshold" ? 0 : 3,
            CircuitOpenDuration = variant == "duration" ? TimeSpan.Zero : TimeSpan.FromSeconds(30),
            PermissionDegradedPolicy = variant == "invalid-policy"
                ? (WolfAuthRemoteDegradedPolicy)99
                : variant == "missing-cache" ? WolfAuthRemoteDegradedPolicy.UseCachedDecision
                : WolfAuthRemoteDegradedPolicy.Deny,
            PolicyDegradedPolicy = variant == "invalid-policy-operation"
                ? (WolfAuthRemoteDegradedPolicy)99
                : variant == "missing-policy-cache" ? WolfAuthRemoteDegradedPolicy.UseCachedDecision
                : WolfAuthRemoteDegradedPolicy.Deny
        };

        var services = new ServiceCollection();
        services.AddWolfAuth();

        Assert.ThrowsAny<ArgumentException>(() => services.AddWolfAuthRemote(options));
    }

    /// <summary>
    /// A successful assignment change clears decisions before the next authorization.
    /// </summary>
    [Fact]
    public async Task UpsertAssignmentAsync_InvalidatesCachedDecision()
    {
        const string assignment = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"actorSubjectId":"admin","result":{"assignment":{"assignmentId":"grant-1","targetKind":0,"subjectId":"subject-1","grantKind":1,"permissionKey":"projects.edit","scopeKey":"global"}}}
            """;
        var handler = new StubHandler(request => Task.FromResult(JsonResponse(
            request.RequestUri?.AbsolutePath == "/v1/decisions" ? AllowedDecision : assignment)));
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        var evaluator = CreateEvaluator(handler, cache: cache);
        await evaluator.CanAsync(Context());

        var result = await evaluator.UpsertAssignmentAsync(AssignmentRequest());
        await evaluator.CanAsync(Context());

        Assert.True(result.Succeeded);
        Assert.Equal(3, handler.CallCount);
    }

    /// <summary>
    /// A successful removal clears cached decisions before the next authorization.
    /// </summary>
    [Fact]
    public async Task RemoveAssignmentAsync_InvalidatesCachedDecision()
    {
        const string removal = """
            {"scope":{"tenantKey":"tenant-a","environmentKey":"qa"},"actorSubjectId":"admin","assignmentId":"grant-1","removed":true}
            """;
        var handler = new StubHandler(request => Task.FromResult(JsonResponse(
            request.RequestUri?.AbsolutePath == "/v1/decisions" ? AllowedDecision : removal)));
        var cache = new WolfAuthRemoteDecisionCache(TimeSpan.FromMinutes(1));
        var evaluator = CreateEvaluator(handler, cache: cache);
        await evaluator.CanAsync(Context());

        var removed = await evaluator.RemoveAssignmentAsync("grant-1", "admin");
        await evaluator.CanAsync(Context());

        Assert.True(removed);
        Assert.Equal(3, handler.CallCount);
    }

    /// <summary>
    /// The optional cache is registered only when the host configures a positive TTL.
    /// </summary>
    [Fact]
    public void AddWolfAuthRemote_RegistersOptInCache()
    {
        var services = new ServiceCollection();
        services.AddWolfAuth();
        services.AddWolfAuthRemote(new WolfAuthRemoteClientOptions
        { Scope = Scope, DecisionCacheTimeToLive = TimeSpan.FromMinutes(1) });
        using var provider = services.BuildServiceProvider();

        Assert.NotNull(provider.GetRequiredService<WolfAuthRemoteDecisionCache>());
    }

    /// <summary>
    /// Cached remote decisions still write an actor, reason and version before returning.
    /// </summary>
    [Fact]
    public async Task AddWolfAuthRemote_AuditsEveryCachedDecisionDurably()
    {
        var calls = 0;
        var handler = new StubHandler(_ => Task.FromResult(++calls == 1
            ? JsonResponse(AllowedDecision)
            : new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)));
        var audit = new RecordingDecisionAuditStore();
        var services = new ServiceCollection();
        services.AddWolfAuth(wolf => wolf.Registry.AddPermission("projects.edit"));
        services.AddSingleton<IWolfAuthDecisionAuditStore>(audit);
        services.AddSingleton<IWolfAuthRemoteServiceTokenProvider>(
            new StubTokenProvider("test-service-token"));
        services.AddWolfAuthRemote(new WolfAuthRemoteClientOptions
        {
            Scope = Scope, DecisionCacheTimeToLive = TimeSpan.FromMinutes(1),
            PermissionDegradedPolicy = WolfAuthRemoteDegradedPolicy.UseCachedDecision
        });
        services.AddHttpClient<WolfAuthRemoteEvaluator>(client =>
                client.BaseAddress = new Uri("https://policy.example.test/"))
            .ConfigurePrimaryHttpMessageHandler(() => handler);
        await using var provider = services.BuildServiceProvider();
        await using var scope = provider.CreateAsyncScope();
        var evaluator = scope.ServiceProvider.GetRequiredService<IWolfAuthEvaluator>();

        await evaluator.CanAsync(Context());
        await evaluator.CanAsync(Context());

        Assert.Equal(2, handler.CallCount);
        Assert.Equal(2, audit.Records.Count);
        Assert.All(audit.Records, record =>
        {
            Assert.Equal((WolfAuthSubjectId)"subject-1", record.ActorSubjectId);
            Assert.Equal("policy-7", record.Metadata["policyVersion"]);
        });
        Assert.Equal("AllowedByDirectPermission", audit.Records[0].Metadata["reason"]);
        Assert.Equal("AllowedByDegradedCache", audit.Records[1].Metadata["reason"]);
    }

    private static WolfAuthRemoteEvaluator CreateEvaluator(HttpMessageHandler handler,
        string? token = "test-service-token", WolfAuthRemoteScope? scope = null,
        WolfAuthRemoteDecisionCache? cache = null, WolfAuthRemoteClientOptions? options = null,
        WolfAuthRemoteCircuitBreaker? circuit = null,
        IWolfAuthRemoteServiceTokenProvider? tokenProvider = null) =>
        new(new HttpClient(handler) { BaseAddress = new Uri("https://policy.example.test/") },
            options ?? new WolfAuthRemoteClientOptions { Scope = scope ?? Scope },
            tokenProvider ?? new StubTokenProvider(token), cache, circuit);

    private static WolfAuthSubject Subject() => new()
    { SubjectId = "subject-1", Provider = "test", ExternalUserId = "subject-1" };

    private static WolfAuthEvaluationContext Context() =>
        WolfAuthEvaluationContext.ForPermission(Subject(), "projects.edit",
            resource: new WolfAuthResourceReference { ResourceKey = "project:42" })
            with { PolicyVersion = "policy-6" };

    private static HttpResponseMessage JsonResponse(string body) => new(HttpStatusCode.OK)
    { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    /// <summary>
    /// Supplies a fixed service token without reading process credentials.
    /// </summary>
    private sealed class StubTokenProvider(string? token) : IWolfAuthRemoteServiceTokenProvider
    {
        /// <inheritdoc />
        public ValueTask<string?> GetBearerTokenAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(token);
    }

    private sealed class ThrowingTokenProvider(Exception exception) : IWolfAuthRemoteServiceTokenProvider
    {
        public ValueTask<string?> GetBearerTokenAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromException<string?>(exception);
    }

    private sealed class RecordingDecisionAuditStore : IWolfAuthDecisionAuditStore
    {
        public List<WolfAuthAuditRecord> Records { get; } = [];

        public ValueTask AppendDecisionAsync(WolfAuthAuditRecord record,
            CancellationToken cancellationToken = default)
        {
            Records.Add(record);
            return ValueTask.CompletedTask;
        }
    }

    /// <summary>
    /// Handles one in-process HTTP request for contract tests.
    /// </summary>
    private sealed class StubHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> reply)
        : HttpMessageHandler
    {
        /// <summary>
        /// Gets the number of requests received.
        /// </summary>
        public int CallCount { get; private set; }

        /// <inheritdoc />
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            return reply(request);
        }
    }

    private sealed class TimeoutHandler : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("The timeout handler must be cancelled.");
        }
    }

    private sealed class RecoveryProbeHandler : HttpMessageHandler
    {
        public TaskCompletionSource ProbeStarted { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int CallCount { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            if (CallCount == 1) return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            if (CallCount == 2)
            {
                ProbeStarted.SetResult();
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }

            return JsonResponse(AllowedDecision);
        }
    }

    private sealed class TestClock : TimeProvider
    {
        private DateTimeOffset _now = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan amount) => _now = _now.Add(amount);
    }
}
