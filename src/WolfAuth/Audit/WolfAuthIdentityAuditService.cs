namespace WolfAuth;

/// <summary>
/// Provides bounded identity audit recording and recent queries.
/// </summary>
public sealed class WolfAuthIdentityAuditService : IWolfAuthIdentityAuditService
{
    private readonly IWolfAuthAuditStore _store;
    private readonly IWolfAuthUnitOfWork _unitOfWork;
    private readonly WolfAuthOptions? _options;

    /// <summary>Preserves the original identity audit constructor for compiled consumers.</summary>
    public WolfAuthIdentityAuditService(IWolfAuthAuditStore store, IWolfAuthUnitOfWork unitOfWork) : this(store, unitOfWork, null) { }

    /// <summary>
    /// Initializes the identity audit service.
    /// </summary>
    /// <param name="store">The audit store.</param>
    /// <param name="unitOfWork">The unit of work used for durable stores.</param>
    /// <param name="options">The host's active policy version, when configured.</param>
    public WolfAuthIdentityAuditService(IWolfAuthAuditStore store, IWolfAuthUnitOfWork unitOfWork, WolfAuthOptions? options = null)
    {
        _store = store;
        _unitOfWork = unitOfWork;
        _options = options;
    }

    /// <inheritdoc />
    public async ValueTask RecordAsync(WolfAuthIdentityAuditEvent identityEvent,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(identityEvent);
        if (identityEvent.Action is not (WolfAuthAuditAction.SignInSucceeded or
            WolfAuthAuditAction.SignInFailed or WolfAuthAuditAction.SignedOut or
            WolfAuthAuditAction.SessionEnded))
        {
            throw new ArgumentException("The action is not an identity session event.", nameof(identityEvent));
        }

        if (identityEvent.CorrelationId == Guid.Empty)
        {
            throw new ArgumentException("A nonempty correlation ID is required.", nameof(identityEvent));
        }

        var actor = identityEvent.ActorSubjectId ?? identityEvent.SubjectId;
        await _store.AppendAsync(new WolfAuthAuditRecord
        {
            Action = identityEvent.Action,
            SubjectId = identityEvent.SubjectId,
            ActorSubjectId = actor,
            Succeeded = identityEvent.Action != WolfAuthAuditAction.SignInFailed,
            Message = identityEvent.Action.ToString(),
            Metadata = new Dictionary<string, string>
            {
                ["correlationId"] = identityEvent.CorrelationId.ToString("n"),
                ["actor"] = actor is null ? "unknown" : "subject",
                ["decisionReason"] = identityEvent.Action.ToString(),
                ["policyVersion"] = _options?.PolicyVersion ?? "unavailable"
            }
        }, cancellationToken);
        await _unitOfWork.CommitAsync(cancellationToken);
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<WolfAuthAuditRecord>> GetRecentAsync(int take = 100,
        CancellationToken cancellationToken = default)
    {
        if (take is < 1 or > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(take));
        }

        var recent = await _store.GetRecentAsync(1000, cancellationToken);
        return recent.Where(record => record.Action is
            WolfAuthAuditAction.SignInSucceeded or WolfAuthAuditAction.SignInFailed or
            WolfAuthAuditAction.SignedOut or WolfAuthAuditAction.SessionEnded or
            WolfAuthAuditAction.SubjectProvisioned or WolfAuthAuditAction.SubjectDeactivated or
            WolfAuthAuditAction.AssignmentUpserted or WolfAuthAuditAction.AssignmentRemoved)
            .Take(take).ToArray();
    }
}
