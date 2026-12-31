namespace WolfAuth;

/// <summary>
/// Decorates an evaluator and emits audit records for authorization decisions.
/// </summary>
public sealed class WolfAuthAuditingEvaluator : IWolfAuthEvaluator
{
    private readonly IWolfAuthEvaluator _inner;
    private readonly IWolfAuthAuditStore _auditStore;
    private readonly IWolfAuthDecisionAuditStore? _decisionAuditStore;
    private readonly WolfAuthAuditContext _auditContext;

    /// <summary>Preserves the original evaluator constructor for compiled consumers.</summary>
    public WolfAuthAuditingEvaluator(IWolfAuthEvaluator inner, IWolfAuthAuditStore auditStore,
        IWolfAuthDecisionAuditStore? decisionAuditStore) : this(inner, auditStore, decisionAuditStore, null) { }

    /// <summary>
    /// Initializes a new instance of the <see cref="WolfAuthAuditingEvaluator"/> class.
    /// </summary>
    /// <param name="inner">The evaluator to decorate.</param>
    /// <param name="auditStore">The audit store that receives decision records.</param>
    /// <param name="decisionAuditStore">An optional durable store for request-time decisions.</param>
    /// <param name="auditContext">The correlation shared with the host operation.</param>
    public WolfAuthAuditingEvaluator(
        IWolfAuthEvaluator inner,
        IWolfAuthAuditStore auditStore,
        IWolfAuthDecisionAuditStore? decisionAuditStore = null,
        WolfAuthAuditContext? auditContext = null)
    {
        _inner = inner;
        _auditStore = auditStore;
        _decisionAuditStore = decisionAuditStore;
        _auditContext = auditContext ?? new();
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthEvaluationResult> CanAsync(
        WolfAuthEvaluationContext context,
        CancellationToken cancellationToken = default)
    {
        var result = await _inner.CanAsync(context, cancellationToken);
        var record = CreateAuditRecord(context, result);
        if (_decisionAuditStore is null)
        {
            await _auditStore.AppendAsync(record, cancellationToken);
        }
        else
        {
            await _decisionAuditStore.AppendDecisionAsync(record, cancellationToken);
        }
        return result;
    }

    /// <inheritdoc />
    public ValueTask<WolfAuthEffectiveAccess> GetEffectiveAccessAsync(
        WolfAuthSubject subject,
        CancellationToken cancellationToken = default)
    {
        return _inner.GetEffectiveAccessAsync(subject, cancellationToken);
    }

    /// <summary>
    /// Creates an audit record for an authorization decision.
    /// </summary>
    /// <param name="context">The evaluation context.</param>
    /// <param name="result">The evaluation result.</param>
    /// <returns>The audit record to store.</returns>
    private WolfAuthAuditRecord CreateAuditRecord(
        WolfAuthEvaluationContext context,
        WolfAuthEvaluationResult result)
    {
        var metadata = new Dictionary<string, string>
        {
            ["correlationId"] = _auditContext.CorrelationId.ToString("n"),
            ["kind"] = context.Kind.ToString(),
            ["reason"] = result.Reason.ToString(),
            ["scope"] = context.ScopeKey.ToString()
        };

        var policyVersion = result.PolicyVersion ?? context.PolicyVersion;
        if (!string.IsNullOrWhiteSpace(policyVersion))
        {
            metadata["policyVersion"] = policyVersion;
        }

        if (context.Resource is WolfAuthResourceReference resource)
        {
            metadata["resourceKey"] = resource.ResourceKey;
        }

        if (context.PermissionKey is { } permissionKey)
        {
            metadata["permission"] = permissionKey.ToString();
        }

        if (context.PolicyKey is { } policyKey)
        {
            metadata["policy"] = policyKey.ToString();
        }

        return new WolfAuthAuditRecord
        {
            Action = WolfAuthAuditAction.AuthorizationEvaluated,
            SubjectId = context.Subject.SubjectId,
            ActorSubjectId = context.Subject.SubjectId,
            Succeeded = result.IsAllowed,
            Message = result.Message,
            Metadata = metadata
        };
    }
}
