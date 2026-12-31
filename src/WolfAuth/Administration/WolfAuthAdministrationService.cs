using System.Text.Json;

namespace WolfAuth;

/// <summary>
/// Provides default WolfAuth administration behavior.
/// </summary>
public sealed class WolfAuthAdministrationService : IWolfAuthAdministrationService
{
    private readonly IWolfAuthAssignmentStore _assignmentStore;
    private readonly IWolfAuthAssignmentValidator _assignmentValidator;
    private readonly IWolfAuthEvaluator _evaluator;
    private readonly IWolfAuthSubjectStore _subjectStore;
    private readonly IWolfAuthUnitOfWork? _unitOfWork;
    private readonly IWolfAuthAuditStore? _auditStore;
    private readonly IWolfAuthEffectiveAccessCache? _cache;
    private readonly WolfAuthAuditContext _auditContext;
    private readonly WolfAuthOptions? _options;

    /// <summary>Preserves the original administration constructor for compiled consumers.</summary>
    public WolfAuthAdministrationService(IWolfAuthAssignmentStore assignmentStore, IWolfAuthAssignmentValidator assignmentValidator,
        IWolfAuthEvaluator evaluator, IWolfAuthSubjectStore subjectStore, IWolfAuthUnitOfWork? unitOfWork,
        IWolfAuthAuditStore? auditStore, IWolfAuthEffectiveAccessCache? cache)
        : this(assignmentStore, assignmentValidator, evaluator, subjectStore, unitOfWork, auditStore, cache, null, null) { }

    /// <summary>
    /// Initializes a new instance of the <see cref="WolfAuthAdministrationService"/> class.
    /// </summary>
    /// <param name="assignmentStore">The assignment store.</param>
    /// <param name="assignmentValidator">The assignment validator.</param>
    /// <param name="evaluator">The authorization evaluator.</param>
    /// <param name="subjectStore">The subject store used to validate user targets.</param>
    /// <param name="unitOfWork">The optional unit of work used to commit changes.</param>
    /// <param name="auditStore">The optional audit store.</param>
    /// <param name="cache">The optional effective access cache.</param>
    /// <param name="auditContext">The correlation shared with the host operation.</param>
    /// <param name="options">The host's active policy version.</param>
    public WolfAuthAdministrationService(
        IWolfAuthAssignmentStore assignmentStore,
        IWolfAuthAssignmentValidator assignmentValidator,
        IWolfAuthEvaluator evaluator,
        IWolfAuthSubjectStore subjectStore,
        IWolfAuthUnitOfWork? unitOfWork = null,
        IWolfAuthAuditStore? auditStore = null,
        IWolfAuthEffectiveAccessCache? cache = null,
        WolfAuthAuditContext? auditContext = null,
        WolfAuthOptions? options = null)
    {
        _assignmentStore = assignmentStore;
        _assignmentValidator = assignmentValidator;
        _evaluator = evaluator;
        _subjectStore = subjectStore;
        _unitOfWork = unitOfWork;
        _auditStore = auditStore;
        _cache = cache;
        _auditContext = auditContext ?? new();
        _options = options;
    }

    /// <inheritdoc />
    public async ValueTask<IReadOnlyList<WolfAuthAssignment>> GetSubjectAssignmentsAsync(
        WolfAuthSubjectId subjectId,
        CancellationToken cancellationToken = default)
    {
        var assignments = await _assignmentStore.GetAssignmentsAsync(cancellationToken);
        return assignments.Where(assignment =>
            assignment.TargetKind == WolfAuthAssignmentTargetKind.Subject &&
            assignment.SubjectId == subjectId).ToArray();
    }

    /// <inheritdoc />
    public async ValueTask<WolfAuthAssignmentOperationResult> UpsertAssignmentAsync(
        WolfAuthAssignmentRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var validation = await _assignmentValidator.ValidateAsync(request.Assignment, cancellationToken);
        if (validation.IsValid &&
            request.Assignment.TargetKind == WolfAuthAssignmentTargetKind.Subject &&
            (request.Assignment.SubjectId is not { } subjectId ||
             await _subjectStore.FindSubjectAsync(subjectId, cancellationToken) is null))
        {
            validation = WolfAuthAssignmentValidationResult.Failure(
                [$"Subject '{request.Assignment.SubjectId}' was not found."]);
        }
        if (!validation.IsValid)
        {
            return new WolfAuthAssignmentOperationResult
            {
                Assignment = request.Assignment,
                Validation = validation
            };
        }

        var previous = await _assignmentStore.FindAssignmentAsync(
            request.Assignment.AssignmentId, cancellationToken);
        await _assignmentStore.UpsertAssignmentAsync(request.Assignment, cancellationToken);
        await AuditAssignmentAsync(
            WolfAuthAuditAction.AssignmentUpserted,
            request.Assignment,
            request.ActorSubjectId,
            previous,
            request.Assignment,
            cancellationToken);
        await CommitAsync(cancellationToken);
        if (previous is not null)
        {
            InvalidateAffectedSubject(previous);
        }
        InvalidateAffectedSubject(request.Assignment);

        return new WolfAuthAssignmentOperationResult
        {
            Assignment = request.Assignment
        };
    }

    /// <inheritdoc />
    public async ValueTask<bool> RemoveAssignmentAsync(
        string assignmentId,
        WolfAuthSubjectId? actorSubjectId = null,
        CancellationToken cancellationToken = default)
    {
        var assignment = await _assignmentStore.FindAssignmentAsync(assignmentId, cancellationToken);
        var removed = await _assignmentStore.RemoveAssignmentAsync(assignmentId, cancellationToken);
        if (!removed)
        {
            return false;
        }

        if (assignment is not null)
        {
            await AuditAssignmentAsync(
                WolfAuthAuditAction.AssignmentRemoved,
                assignment,
                actorSubjectId,
                assignment,
                null,
                cancellationToken);
        }

        await CommitAsync(cancellationToken);
        if (assignment is not null)
        {
            InvalidateAffectedSubject(assignment);
        }

        return true;
    }

    /// <inheritdoc />
    public ValueTask<WolfAuthEffectiveAccess> GetEffectiveAccessAsync(
        WolfAuthSubject subject,
        CancellationToken cancellationToken = default)
    {
        return _evaluator.GetEffectiveAccessAsync(subject, cancellationToken);
    }

    /// <summary>
    /// Commits pending changes when a unit of work is available.
    /// </summary>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>A task that completes when changes have been committed.</returns>
    private ValueTask<int> CommitAsync(CancellationToken cancellationToken)
    {
        return _unitOfWork?.CommitAsync(cancellationToken) ?? ValueTask.FromResult(0);
    }

    /// <summary>
    /// Invalidates cached effective access for subject assignments.
    /// </summary>
    /// <param name="assignment">The assignment that changed.</param>
    private void InvalidateAffectedSubject(WolfAuthAssignment assignment)
    {
        if (assignment.SubjectId is { } subjectId)
        {
            _cache?.Invalidate(subjectId);
        }
        else
        {
            _cache?.InvalidateAll();
        }
    }

    /// <summary>
    /// Writes an assignment audit record when an audit store is available.
    /// </summary>
    /// <param name="action">The audit action.</param>
    /// <param name="assignment">The changed assignment.</param>
    /// <param name="actorSubjectId">The actor making the change.</param>
    /// <param name="beforeGrant">The persisted grant before the mutation, or null when creating.</param>
    /// <param name="afterGrant">The resulting grant, or null when removing.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>A task that completes when the audit record has been appended.</returns>
    private ValueTask AuditAssignmentAsync(
        WolfAuthAuditAction action,
        WolfAuthAssignment assignment,
        WolfAuthSubjectId? actorSubjectId,
        WolfAuthAssignment? beforeGrant,
        WolfAuthAssignment? afterGrant,
        CancellationToken cancellationToken)
    {
        if (_auditStore is null)
        {
            return ValueTask.CompletedTask;
        }

        return _auditStore.AppendAsync(new WolfAuthAuditRecord
        {
            Action = action,
            SubjectId = assignment.SubjectId,
            ActorSubjectId = actorSubjectId,
            Message = assignment.AssignmentId,
            Metadata = new Dictionary<string, string>
            {
                ["correlationId"] = _auditContext.CorrelationId.ToString("n"),
                ["policyVersion"] = _options?.PolicyVersion ?? "unavailable",
                ["decisionReason"] = "assignment-validated",
                ["assignmentId"] = assignment.AssignmentId,
                ["targetKind"] = assignment.TargetKind.ToString(),
                ["grantKind"] = assignment.GrantKind.ToString(),
                ["grantKey"] = assignment.GrantKind == WolfAuthAssignmentGrantKind.Role
                    ? assignment.RoleKey?.ToString() ?? string.Empty
                    : assignment.PermissionKey?.ToString() ?? string.Empty,
                ["beforeGrant"] = SerializeGrant(beforeGrant),
                ["afterGrant"] = SerializeGrant(afterGrant)
            }
        }, cancellationToken);
    }

    /// <summary>Serializes grant state without arbitrary source labels or event metadata.</summary>
    private string SerializeGrant(WolfAuthAssignment? assignment)
    {
        if (assignment is null)
        {
            return "null";
        }

        return JsonSerializer.Serialize(new
        {
            assignmentId = assignment.AssignmentId,
            targetKind = assignment.TargetKind.ToString(),
            subjectId = assignment.SubjectId?.ToString(),
            externalGroupKey = assignment.ExternalGroupKey?.ToString(),
            grantKind = assignment.GrantKind.ToString(),
            permissionKey = assignment.PermissionKey?.ToString(),
            roleKey = assignment.RoleKey?.ToString(),
            scopeKey = assignment.ScopeKey.ToString(),
            resourceKey = assignment.ResourceKey
        });
    }
}
