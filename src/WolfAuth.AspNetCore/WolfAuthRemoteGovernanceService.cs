using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace WolfAuth.AspNetCore;

/// <summary>Fails closed on remote governance errors without caching or retrying mutations.</summary>
public sealed class WolfAuthRemoteGovernanceService : IWolfAuthGovernanceService
{
    private readonly HttpClient _client;
    private readonly WolfAuthRemoteClientOptions _remote;
    private readonly WolfAuthOptions _options;
    private readonly IWolfAuthRemoteServiceTokenProvider _tokens;
    private readonly WolfAuthAuditContext _auditContext;
    private readonly JsonSerializerOptions _json = new(JsonSerializerDefaults.Web);

    /// <summary>Preserves the original remote governance constructor for compiled consumers.</summary>
    public WolfAuthRemoteGovernanceService(HttpClient client, WolfAuthRemoteClientOptions remote,
        WolfAuthOptions options, IWolfAuthRemoteServiceTokenProvider tokens) : this(client, remote, options, tokens, null) { }

    /// <summary>Initializes explicit host-owned HTTP, scope, version and service credential dependencies.</summary>
    [global::Microsoft.Extensions.DependencyInjection.ActivatorUtilitiesConstructor]
    public WolfAuthRemoteGovernanceService(HttpClient client, WolfAuthRemoteClientOptions remote,
        WolfAuthOptions options, IWolfAuthRemoteServiceTokenProvider tokens, WolfAuthAuditContext? auditContext = null)
    {
        _client = client; _remote = remote; _options = options; _tokens = tokens;
        _auditContext = auditContext ?? new();
        _json.Converters.Add(new WolfAuthJsonStringKeyConverterFactory());
    }

    /// <inheritdoc />
    public ValueTask<WolfAuthGovernanceResult<WolfAuthGovernanceSnapshot>> GetSnapshotAsync(
        WolfAuthSubjectId actorId, CancellationToken cancellationToken = default) =>
        SendAsync<WolfAuthGovernanceSnapshot>("snapshot", actorId, null, null, cancellationToken);

    /// <inheritdoc />
    public ValueTask<WolfAuthGovernanceResult<bool>> ApplyAsync(WolfAuthSubjectId actorId,
        WolfAuthGovernanceChange change, CancellationToken cancellationToken = default) =>
        SendAsync<bool>("change", actorId, change, null, cancellationToken);

    /// <inheritdoc />
    public ValueTask<WolfAuthGovernanceResult<WolfAuthGovernanceSimulation>> SimulateAsync(
        WolfAuthSubjectId actorId, WolfAuthGovernanceSimulationRequest request, CancellationToken cancellationToken = default) =>
        SendAsync<WolfAuthGovernanceSimulation>("simulate", actorId, null, request, cancellationToken);

    private async ValueTask<WolfAuthGovernanceResult<T>> SendAsync<T>(string operation, WolfAuthSubjectId actor,
        WolfAuthGovernanceChange? change, WolfAuthGovernanceSimulationRequest? simulation, CancellationToken cancellationToken)
    {
        var version = _options.PolicyVersion;
        try
        {
            if (string.IsNullOrWhiteSpace(actor.Value) || string.IsNullOrWhiteSpace(version) ||
                string.IsNullOrWhiteSpace(_remote.Scope.TenantKey) || string.IsNullOrWhiteSpace(_remote.Scope.EnvironmentKey) ||
                operation == "change" && change is null || operation == "simulate" && simulation is null)
                return Failure<T>("invalid-request", version);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_remote.DecisionTimeout);
            var token = await _tokens.GetBearerTokenAsync(timeout.Token);
            if (string.IsNullOrWhiteSpace(token)) return Failure<T>("service-credential-unavailable", version);
            using var message = new HttpRequestMessage(HttpMethod.Post, "wolfauth/v1/governance/" + operation)
            {
                Headers = { Authorization = new AuthenticationHeaderValue("Bearer", token) },
                Content = JsonContent.Create(new WolfAuthRemoteGovernanceRequest
                { Scope = _remote.Scope, ActorSubjectId = actor, ExpectedPolicyVersion = version,
                    Change = change, Simulation = simulation }, options: _json)
            };
            message.Headers.Add(WolfAuthHttpAuditContextFactory.HeaderName, _auditContext.CorrelationId.ToString("n"));
            using var response = await _client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (!response.IsSuccessStatusCode) return Failure<T>("provider-error", version);
            var body = await response.Content.ReadFromJsonAsync<WolfAuthRemoteGovernanceResponse<T>>(_json, timeout.Token);
            if (body?.Scope != _remote.Scope || body.ActorSubjectId != actor || body.Operation != operation ||
                body.Result is null || body.Result.PolicyVersion != version || string.IsNullOrWhiteSpace(body.Result.Reason) ||
                body.Result.Succeeded && (body.Result.Value is null ||
                    body.Result.Value is bool applied && !applied ||
                    body.Result.Value is WolfAuthGovernanceSimulation analysis &&
                        !MatchesSimulation(analysis, simulation!, version)))
                return Failure<T>("invalid-response", version);
            return body.Result.Succeeded ? body.Result : Failure<T>(body.Result.Reason, version);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception) { return Failure<T>("provider-error", version); }
    }

    private WolfAuthGovernanceResult<T> Failure<T>(string reason, string? version) =>
        new() { Succeeded = false, Reason = reason, PolicyVersion = version };

    private bool MatchesSimulation(WolfAuthGovernanceSimulation result, WolfAuthGovernanceSimulationRequest request, string version) =>
        result.BeforePolicyVersion == version && result.AfterPolicyVersion == request.ProposedPolicyVersion &&
        result.Impacts is not null && request.Checks is { Count: > 0 } && result.Impacts.Count == request.Checks.Count &&
        result.Impacts.Select(item => item.CheckId).Distinct(StringComparer.Ordinal).Count() == result.Impacts.Count &&
        result.Impacts.All(item => item.IsComplete && request.Checks.Any(check => check.CheckId == item.CheckId &&
            check.SubjectId == item.SubjectId && check.Resource?.ResourceKey == item.ResourceKey));
}
