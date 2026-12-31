using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace WolfAuth.AspNetCore;

/// <summary>Queries the remote authority without public fallback, cache or mutation retry.</summary>
public sealed class WolfAuthRemoteCorrelatedAuditService : IWolfAuthCorrelatedAuditService
{
    private readonly HttpClient _client;
    private readonly WolfAuthRemoteClientOptions _remote;
    private readonly WolfAuthOptions _options;
    private readonly IWolfAuthRemoteServiceTokenProvider _tokens;
    private readonly WolfAuthAuditContext _context;
    private readonly JsonSerializerOptions _json = new(JsonSerializerDefaults.Web);

    /// <summary>Initializes explicit host-owned transport, version, credential and correlation dependencies.</summary>
    public WolfAuthRemoteCorrelatedAuditService(HttpClient client, WolfAuthRemoteClientOptions remote,
        WolfAuthOptions options, IWolfAuthRemoteServiceTokenProvider tokens, WolfAuthAuditContext context)
    {
        _client = client; _remote = remote; _options = options; _tokens = tokens; _context = context;
        _json.Converters.Add(new WolfAuthJsonStringKeyConverterFactory());
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthGovernanceResult<IReadOnlyList<WolfAuthCorrelatedAuditEntry>>> ReadAsync(
        WolfAuthSubjectId actorId, WolfAuthAuditQuery query, CancellationToken cancellationToken = default)
    {
        var version = _options.PolicyVersion;
        try
        {
            if (query is null || query.CorrelationId == Guid.Empty || query.Take is < 1 or > 100 ||
                string.IsNullOrWhiteSpace(actorId.Value) || string.IsNullOrWhiteSpace(version) ||
                string.IsNullOrWhiteSpace(_remote.Scope.TenantKey) || string.IsNullOrWhiteSpace(_remote.Scope.EnvironmentKey))
                return Failure("invalid-query", version);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_remote.DecisionTimeout);
            var token = await _tokens.GetBearerTokenAsync(timeout.Token);
            if (string.IsNullOrWhiteSpace(token)) return Failure("service-credential-unavailable", version);
            using var message = new HttpRequestMessage(HttpMethod.Post, "wolfauth/v1/audit/query")
            {
                Headers = { Authorization = new AuthenticationHeaderValue("Bearer", token) },
                Content = JsonContent.Create(new WolfAuthRemoteAuditRequest
                { Scope = _remote.Scope, ActorSubjectId = actorId, ExpectedPolicyVersion = version, Query = query }, options: _json)
            };
            message.Headers.Add(WolfAuthHttpAuditContextFactory.HeaderName, _context.CorrelationId.ToString("n"));
            using var response = await _client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (!response.IsSuccessStatusCode) return Failure("provider-error", version);
            var body = await response.Content.ReadFromJsonAsync<WolfAuthRemoteAuditResponse>(_json, timeout.Token);
            var result = body?.Result;
            if (body?.Scope != _remote.Scope || body.ActorSubjectId != actorId || body.CorrelationId != query.CorrelationId ||
                result is null || result.PolicyVersion != version || string.IsNullOrWhiteSpace(result.Reason) ||
                result.Succeeded && (!Enum.TryParse<WolfAuthEvaluationReason>(result.Reason, out var reason) ||
                    !Enum.IsDefined(reason) || (int)reason >= 100 || reason == WolfAuthEvaluationReason.AllowedByDegradedCache ||
                    result.Value is null || result.Value.Count > query.Take ||
                    result.Value.Any(entry => entry is null || entry.CorrelationId != query.CorrelationId ||
                        !Enum.IsDefined(entry.Action) || string.IsNullOrWhiteSpace(entry.AuditId) ||
                        string.IsNullOrWhiteSpace(entry.Reason))))
                return Failure("invalid-response", version);
            return result.Succeeded ? result : Failure(result.Reason, version);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception) { return Failure("provider-error", version); }
    }

    private WolfAuthGovernanceResult<IReadOnlyList<WolfAuthCorrelatedAuditEntry>> Failure(string reason, string? version) =>
        new() { Succeeded = false, Reason = reason, PolicyVersion = version };
}
