using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace WolfAuth.AspNetCore;

/// <summary>Uses the same migration contract over a scoped, authenticated transport without mutation retries or fallback.</summary>
public sealed class WolfAuthRemotePolicyMigrationService : IWolfAuthPolicyMigrationService
{
    private readonly HttpClient _client;
    private readonly WolfAuthRemoteClientOptions _remote;
    private readonly WolfAuthOptions _options;
    private readonly IWolfAuthRemoteServiceTokenProvider _tokens;
    private readonly WolfAuthAuditContext _context;
    private readonly JsonSerializerOptions _json = new(JsonSerializerDefaults.Web);
    private readonly WolfAuthPolicyStateSerializer _serializer = new();

    /// <summary>Initializes explicit host transport, policy version, credential and correlation dependencies.</summary>
    public WolfAuthRemotePolicyMigrationService(HttpClient client, WolfAuthRemoteClientOptions remote,
        WolfAuthOptions options, IWolfAuthRemoteServiceTokenProvider tokens, WolfAuthAuditContext context)
    {
        _client = client; _remote = remote; _options = options; _tokens = tokens; _context = context;
        _json.Converters.Add(new WolfAuthJsonStringKeyConverterFactory());
    }

    /// <inheritdoc />
    public ValueTask<WolfAuthGovernanceResult<WolfAuthPolicyMigrationPackage>> ExportAsync(WolfAuthSubjectId actorId,
        CancellationToken cancellationToken = default) => SendAsync<WolfAuthPolicyMigrationPackage>("export", actorId, null, [], null, cancellationToken);

    /// <inheritdoc />
    public ValueTask<WolfAuthGovernanceResult<WolfAuthGovernanceSimulation>> CompareAsync(WolfAuthSubjectId actorId,
        WolfAuthPolicyMigrationPackage package, IReadOnlyList<WolfAuthGovernanceSimulationCheck> checks, CancellationToken cancellationToken = default) =>
        SendAsync<WolfAuthGovernanceSimulation>("compare", actorId, package, checks, null, cancellationToken);

    /// <inheritdoc />
    public ValueTask<WolfAuthGovernanceResult<WolfAuthPolicyMigrationReceipt>> ImportAsync(WolfAuthSubjectId actorId,
        WolfAuthPolicyMigrationPackage package, string expectedTargetStateStamp, CancellationToken cancellationToken = default) =>
        SendAsync<WolfAuthPolicyMigrationReceipt>("import", actorId, package, [], expectedTargetStateStamp, cancellationToken);

    private async ValueTask<WolfAuthGovernanceResult<T>> SendAsync<T>(string operation, WolfAuthSubjectId actor,
        WolfAuthPolicyMigrationPackage? package, IReadOnlyList<WolfAuthGovernanceSimulationCheck> checks,
        string? expectedState, CancellationToken cancellationToken)
    {
        var version = _options.PolicyVersion;
        try
        {
            if (string.IsNullOrWhiteSpace(actor.Value) || string.IsNullOrWhiteSpace(version) ||
                string.IsNullOrWhiteSpace(_remote.Scope.TenantKey) || string.IsNullOrWhiteSpace(_remote.Scope.EnvironmentKey) ||
                operation != "export" && !ValidPackage(package) || operation == "compare" && checks is not { Count: > 0 } ||
                operation == "import" && string.IsNullOrWhiteSpace(expectedState)) return Failure<T>("invalid-request", version);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_remote.DecisionTimeout);
            var token = await _tokens.GetBearerTokenAsync(timeout.Token);
            if (string.IsNullOrWhiteSpace(token)) return Failure<T>("service-credential-unavailable", version);
            using var message = new HttpRequestMessage(HttpMethod.Post, "wolfauth/v1/migration/" + operation)
            {
                Headers = { Authorization = new AuthenticationHeaderValue("Bearer", token) },
                Content = JsonContent.Create(new WolfAuthRemotePolicyMigrationRequest { Scope = _remote.Scope,
                    ActorSubjectId = actor, ExpectedPolicyVersion = version, Package = package, Checks = checks,
                    ExpectedTargetStateStamp = expectedState }, options: _json)
            };
            message.Headers.Add(WolfAuthHttpAuditContextFactory.HeaderName, _context.CorrelationId.ToString("n"));
            using var response = await _client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (!response.IsSuccessStatusCode) return Failure<T>("provider-error", version);
            var body = await response.Content.ReadFromJsonAsync<WolfAuthRemotePolicyMigrationResponse<T>>(_json, timeout.Token);
            var result = body?.Result;
            if (body?.Scope != _remote.Scope || body.ActorSubjectId != actor || body.Operation != operation ||
                body.CorrelationId != _context.CorrelationId || result is null || result.PolicyVersion != version ||
                string.IsNullOrWhiteSpace(result.Reason) || result.Succeeded &&
                    (result.Reason != (operation == "export" ? "exported" : operation == "import" ? "imported" : "simulated") ||
                    !ValidValue(result.Value, checks, package, expectedState)))
                return Failure<T>("invalid-response", version);
            return result.Succeeded ? result : Failure<T>(result.Reason, version);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception) { return Failure<T>("provider-error", version); }
    }

    private bool ValidPackage(WolfAuthPolicyMigrationPackage? package) => package is not null && package.FormatVersion == 1 &&
        package.Scope == _remote.Scope && package.PolicyVersion == _options.PolicyVersion && package.Catalog is not null &&
        package.Catalog.Scope == _remote.Scope && package.Catalog.PolicyVersion == _options.PolicyVersion &&
        package.State is not null && package.Subjects is not null && package.StateStamp == _serializer.GetStamp(package);

    private bool ValidValue<T>(T? value, IReadOnlyList<WolfAuthGovernanceSimulationCheck> checks,
        WolfAuthPolicyMigrationPackage? input, string? expectedState) => value switch
    {
        WolfAuthPolicyMigrationPackage package => ValidPackage(package),
        WolfAuthPolicyMigrationReceipt receipt => ValidPackage(receipt.RollbackPackage) && input is not null &&
            receipt.RollbackPackage.StateStamp == expectedState &&
            _serializer.GetCatalogStamp(receipt.RollbackPackage.Catalog) == _serializer.GetCatalogStamp(input.Catalog) &&
            receipt.AppliedStateStamp == _serializer.GetStamp(input with
            { StoreRevision = checked(receipt.RollbackPackage.StoreRevision + 1), Subjects = receipt.RollbackPackage.Subjects,
                State = input.State with { SubjectIds = receipt.RollbackPackage.State.SubjectIds }, StateStamp = string.Empty }),
        WolfAuthGovernanceSimulation simulation => simulation.BeforePolicyVersion == _options.PolicyVersion &&
            simulation.AfterPolicyVersion == _options.PolicyVersion && simulation.Impacts is not null &&
            simulation.Impacts.Count == checks.Count && simulation.Impacts.Select(item => item.CheckId).Distinct(StringComparer.Ordinal).Count() == checks.Count &&
            simulation.Impacts.All(item => item.IsComplete && checks.Any(check => check.CheckId == item.CheckId &&
                check.SubjectId == item.SubjectId && check.Resource?.ResourceKey == item.ResourceKey) &&
                ValidReason(item.BeforeReason, item.BeforeAllowed) && ValidReason(item.AfterReason, item.AfterAllowed)),
        _ => false
    };

    private bool ValidReason(string reason, bool allowed) => Enum.TryParse<WolfAuthEvaluationReason>(reason, out var parsed) &&
        Enum.IsDefined(parsed) && allowed == ((int)parsed < 100) && parsed is not
            (WolfAuthEvaluationReason.AllowedByDegradedCache or WolfAuthEvaluationReason.DeniedRemoteUnavailable or
            WolfAuthEvaluationReason.DeniedRemoteInvalidResponse or WolfAuthEvaluationReason.DeniedInvalidRequest);
    private WolfAuthGovernanceResult<T> Failure<T>(string reason, string? version) =>
        new() { Succeeded = false, Reason = reason, PolicyVersion = version };
}
