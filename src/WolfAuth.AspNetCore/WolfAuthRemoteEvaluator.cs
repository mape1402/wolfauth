using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace WolfAuth.AspNetCore;

/// <summary>
/// Evaluates WolfAuth decisions through an authenticated, versioned remote service.
/// </summary>
public sealed class WolfAuthRemoteEvaluator : IWolfAuthEvaluator, IWolfAuthAdministrationService
{
    private static readonly JsonSerializerOptions JsonOptions = CreateJsonOptions();
    private readonly HttpClient _client;
    private readonly WolfAuthRemoteClientOptions _options;
    private readonly IWolfAuthRemoteServiceTokenProvider _tokens;
    private readonly WolfAuthRemoteDecisionCache? _cache;
    private readonly WolfAuthRemoteCircuitBreaker _circuit;
    private readonly WolfAuthAuditContext _auditContext;

    /// <summary>Preserves the original remote evaluator constructor for compiled consumers.</summary>
    public WolfAuthRemoteEvaluator(HttpClient client, WolfAuthRemoteClientOptions options, IWolfAuthRemoteServiceTokenProvider tokens,
        WolfAuthRemoteDecisionCache? cache, WolfAuthRemoteCircuitBreaker? circuit) : this(client, options, tokens, cache, circuit, null) { }

    /// <summary>
    /// Initializes the remote evaluator with host-owned HTTP and credential dependencies.
    /// </summary>
    /// <param name="client">The service HTTP client.</param>
    /// <param name="options">The fixed tenant and environment scope.</param>
    /// <param name="tokens">The service credential provider.</param>
    /// <param name="cache">The optional versioned decision cache.</param>
    /// <param name="circuit">The decision circuit shared by the hosting service.</param>
    /// <param name="auditContext">The correlation forwarded to the authority as audit metadata.</param>
    [global::Microsoft.Extensions.DependencyInjection.ActivatorUtilitiesConstructor]
    public WolfAuthRemoteEvaluator(
        HttpClient client,
        WolfAuthRemoteClientOptions options,
        IWolfAuthRemoteServiceTokenProvider tokens,
        WolfAuthRemoteDecisionCache? cache = null,
        WolfAuthRemoteCircuitBreaker? circuit = null,
        WolfAuthAuditContext? auditContext = null)
    {
        _client = client;
        _options = options;
        _tokens = tokens;
        _cache = cache;
        _auditContext = auditContext ?? new();
        _circuit = circuit ?? new WolfAuthRemoteCircuitBreaker(
            options.CircuitFailureThreshold, options.CircuitOpenDuration);
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthEvaluationResult> CanAsync(
        WolfAuthEvaluationContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!HasValidScope() ||
            context.Resource is not null and not WolfAuthResourceReference ||
            context.Kind == WolfAuthEvaluationKind.Permission && context.PermissionKey is null ||
            context.Kind == WolfAuthEvaluationKind.Policy && context.PolicyKey is null ||
            !Enum.IsDefined(context.Kind))
        {
            return Deny(context, WolfAuthEvaluationReason.DeniedInvalidRequest);
        }

        var cacheGeneration = _cache?.GetGeneration(_options.Scope);
        var circuitGeneration = 0L;
        var admitted = false;

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_options.DecisionTimeout);
            using var request = await CreateRequestAsync("v1/decisions", new WolfAuthRemoteDecisionRequest
            {
                Scope = _options.Scope,
                Subject = context.Subject,
                Kind = context.Kind,
                PermissionKey = context.PermissionKey,
                PolicyKey = context.PolicyKey,
                ScopeKey = context.ScopeKey,
                ResourceKey = (context.Resource as WolfAuthResourceReference)?.ResourceKey,
                RequestedPolicyVersion = context.PolicyVersion
            }, timeout.Token);
            if (request is null)
                return Deny(context, WolfAuthEvaluationReason.DeniedRemoteUnavailable);
            if (!_circuit.TryEnter(out circuitGeneration))
                return DegradedOrDeny(context);
            admitted = true;

            using var response = await _client.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (!response.IsSuccessStatusCode)
            {
                if (response.StatusCode is HttpStatusCode.ServiceUnavailable or
                    HttpStatusCode.GatewayTimeout)
                {
                    _circuit.Fail(circuitGeneration);
                    return DegradedOrDeny(context);
                }

                _circuit.Succeed(circuitGeneration);
                return Deny(context, WolfAuthEvaluationReason.DeniedRemoteUnavailable);
            }

            var decision = await response.Content.ReadFromJsonAsync<WolfAuthRemoteDecisionResponse>(
                JsonOptions, timeout.Token);
            if (!IsValidResponse(context, decision))
            {
                _circuit.Succeed(circuitGeneration);
                return Deny(context, WolfAuthEvaluationReason.DeniedRemoteInvalidResponse);
            }

            if (cacheGeneration is { } captured &&
                _cache!.GetGeneration(_options.Scope) != captured)
            {
                _circuit.Succeed(circuitGeneration);
                return Deny(context, WolfAuthEvaluationReason.DeniedRemoteInvalidResponse);
            }

            _circuit.Succeed(circuitGeneration);
            var result = decision!.Result with { PolicyVersion = decision.PolicyVersion };
            _cache?.Set(_options.Scope, context, result, cacheGeneration);
            return result;
        }
        catch (JsonException)
        {
            if (admitted) _circuit.Succeed(circuitGeneration);
            return Deny(context, WolfAuthEvaluationReason.DeniedRemoteInvalidResponse);
        }
        catch (Exception exception) when (
            !cancellationToken.IsCancellationRequested &&
            exception is HttpRequestException or OperationCanceledException)
        {
            if (!admitted) return Deny(context, WolfAuthEvaluationReason.DeniedRemoteUnavailable);
            _circuit.Fail(circuitGeneration);
            return DegradedOrDeny(context);
        }
        finally
        {
            if (admitted) _circuit.Abandon(circuitGeneration);
        }
    }

    private WolfAuthEvaluationResult DegradedOrDeny(WolfAuthEvaluationContext context)
    {
        var policy = context.Kind == WolfAuthEvaluationKind.Permission
            ? _options.PermissionDegradedPolicy : _options.PolicyDegradedPolicy;
        if (policy == WolfAuthRemoteDegradedPolicy.UseCachedDecision &&
            _cache?.TryGet(_options.Scope, context, out var cached) == true && cached.IsAllowed)
        {
            return cached with
            {
                Reason = WolfAuthEvaluationReason.AllowedByDegradedCache,
                Diagnostics = ["Remote decision unavailable; an explicitly configured cached decision was used."]
            };
        }

        return Deny(context, WolfAuthEvaluationReason.DeniedRemoteUnavailable);
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthEffectiveAccess> GetEffectiveAccessAsync(
        WolfAuthSubject subject,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(subject);
        if (!HasValidScope())
        {
            throw new InvalidOperationException("The remote WolfAuth scope is not configured.");
        }

        try
        {
            using var request = await CreateRequestAsync("v1/effective-access",
                new WolfAuthRemoteAccessRequest { Scope = _options.Scope, Subject = subject },
                cancellationToken);
            if (request is null)
            {
                throw new InvalidOperationException("The remote WolfAuth service credential is unavailable.");
            }

            using var response = await _client.SendAsync(
                request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                throw new InvalidOperationException("The remote WolfAuth effective-access request failed.");
            }

            var access = await response.Content.ReadFromJsonAsync<WolfAuthRemoteAccessResponse>(
                JsonOptions, cancellationToken);
            if (access?.Scope != _options.Scope || access.Access?.Subject.SubjectId != subject.SubjectId)
            {
                throw new InvalidOperationException("The remote WolfAuth effective-access response is invalid.");
            }

            return access.Access;
        }
        catch (Exception exception) when (
            !cancellationToken.IsCancellationRequested &&
            exception is HttpRequestException or JsonException or TaskCanceledException)
        {
            throw new InvalidOperationException("The remote WolfAuth effective-access request failed.", exception);
        }
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<WolfAuthAssignment>> GetSubjectAssignmentsAsync(
        WolfAuthSubjectId subjectId, CancellationToken cancellationToken = default)
    {
        if (!HasValidScope() || string.IsNullOrWhiteSpace(subjectId.Value))
            throw new InvalidOperationException("Remote assignment queries require scope and subject.");
        var request = new WolfAuthRemoteAssignmentsRequest { Scope = _options.Scope, SubjectId = subjectId };
        using var response = await SendAdministrationAsync("v1/admin/assignments/query", request, cancellationToken);
        var result = await response.Content.ReadFromJsonAsync<WolfAuthRemoteAssignmentsResponse>(
            JsonOptions, cancellationToken);
        if (result is null || !result.Matches(_options.Scope, subjectId))
            throw new InvalidOperationException("The remote subject-assignment response is invalid.");
        return result.Assignments;
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthAssignmentOperationResult> UpsertAssignmentAsync(
        WolfAuthAssignmentRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!HasValidScope() || request.ActorSubjectId is not { } actor ||
            request.Assignment is null)
        {
            throw new InvalidOperationException("Remote assignment administration requires scope and actor.");
        }

        var body = new WolfAuthRemoteAssignmentRequest
        { Scope = _options.Scope, ActorSubjectId = actor, Assignment = request.Assignment };
        using var response = await SendAdministrationAsync("v1/admin/assignments", body, cancellationToken);
        var result = await response.Content.ReadFromJsonAsync<WolfAuthRemoteAssignmentResponse>(
            JsonOptions, cancellationToken);
        if (result?.Scope != _options.Scope || result.ActorSubjectId != actor ||
            result.Result is null ||
            result.Result.Succeeded && result.Result.Assignment?.AssignmentId != request.Assignment.AssignmentId)
        {
            throw new InvalidOperationException("The remote assignment response is invalid.");
        }

        if (result.Result.Succeeded) _cache?.Clear(_options.Scope);
        return result.Result;
    }

    /// <inheritdoc />
    public async ValueTask<bool> RemoveAssignmentAsync(
        string assignmentId,
        WolfAuthSubjectId? actorSubjectId = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(assignmentId);
        if (!HasValidScope() || actorSubjectId is not { } actor)
        {
            throw new InvalidOperationException("Remote assignment removal requires scope and actor.");
        }

        var body = new WolfAuthRemoteRemovalRequest
        { Scope = _options.Scope, ActorSubjectId = actor, AssignmentId = assignmentId };
        using var response = await SendAdministrationAsync("v1/admin/assignments/remove", body,
            cancellationToken);
        var result = await response.Content.ReadFromJsonAsync<WolfAuthRemoteRemovalResponse>(
            JsonOptions, cancellationToken);
        if (result?.Scope != _options.Scope || result.ActorSubjectId != actor ||
            result.AssignmentId != assignmentId)
        {
            throw new InvalidOperationException("The remote removal response is invalid.");
        }

        if (result.Removed) _cache?.Clear(_options.Scope);
        return result.Removed;
    }

    private async ValueTask<HttpResponseMessage> SendAdministrationAsync<T>(
        string path, T body, CancellationToken cancellationToken)
    {
        using var request = await CreateRequestAsync(path, body, cancellationToken)
            ?? throw new InvalidOperationException("The remote WolfAuth service credential is unavailable.");
        var response = await _client.SendAsync(
            request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            response.Dispose();
            throw new InvalidOperationException("The remote WolfAuth administration request failed.");
        }

        return response;
    }

    private bool HasValidScope() =>
        !string.IsNullOrWhiteSpace(_options.Scope.TenantKey) &&
        !string.IsNullOrWhiteSpace(_options.Scope.EnvironmentKey);

    private async ValueTask<HttpRequestMessage?> CreateRequestAsync<T>(
        string path, T body, CancellationToken cancellationToken)
    {
        var token = await _tokens.GetBearerTokenAsync(cancellationToken);
        if (string.IsNullOrWhiteSpace(token))
        {
            return null;
        }

        var message = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Headers = { Authorization = new AuthenticationHeaderValue("Bearer", token) },
            Content = JsonContent.Create(body, options: JsonOptions)
        };
        message.Headers.Add(WolfAuthHttpAuditContextFactory.HeaderName, _auditContext.CorrelationId.ToString("n"));
        return message;
    }

    private bool IsValidResponse(
        WolfAuthEvaluationContext context, WolfAuthRemoteDecisionResponse? response)
    {
        var result = response?.Result;
        return response?.Scope == _options.Scope &&
            response.SubjectId == context.Subject.SubjectId &&
            !string.IsNullOrWhiteSpace(response.PolicyVersion) &&
            result is not null && Enum.IsDefined(result.Reason) &&
            result.IsAllowed == ((int)result.Reason < 100) &&
            result.ScopeKey == context.ScopeKey &&
            result.PermissionKey == context.PermissionKey &&
            result.PolicyKey == context.PolicyKey &&
            (result.PolicyVersion is null || result.PolicyVersion == response.PolicyVersion);
    }

    private static WolfAuthEvaluationResult Deny(
        WolfAuthEvaluationContext context, WolfAuthEvaluationReason reason) =>
        WolfAuthEvaluationResult.Deny(reason, scopeKey: context.ScopeKey,
            permissionKey: context.PermissionKey, policyKey: context.PolicyKey);

    private static JsonSerializerOptions CreateJsonOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        options.Converters.Add(new WolfAuthJsonStringKeyConverterFactory());
        return options;
    }
}
