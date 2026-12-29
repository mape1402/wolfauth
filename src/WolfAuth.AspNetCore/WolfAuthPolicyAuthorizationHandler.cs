using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;

namespace WolfAuth.AspNetCore;

/// <summary>
/// Handles ASP.NET Core authorization checks for WolfAuth policies.
/// </summary>
public sealed class WolfAuthPolicyAuthorizationHandler :
    AuthorizationHandler<WolfAuthPolicyRequirement>
{
    private readonly IWolfAuthCurrentSubjectAccessor _subjectAccessor;
    private readonly IWolfAuthEvaluator _evaluator;
    private readonly WolfAuthOptions _options;
    private readonly bool _requiresPolicyVersion;

    /// <summary>
    /// Initializes a new instance of the <see cref="WolfAuthPolicyAuthorizationHandler"/> class.
    /// </summary>
    /// <param name="subjectAccessor">The current subject accessor.</param>
    /// <param name="evaluator">The WolfAuth evaluator.</param>
    /// <param name="options">The host policy-version options.</param>
    /// <param name="decisionAuditStore">The optional durable decision audit store.</param>
    public WolfAuthPolicyAuthorizationHandler(
        IWolfAuthCurrentSubjectAccessor subjectAccessor,
        IWolfAuthEvaluator evaluator,
        WolfAuthOptions? options = null,
        IWolfAuthDecisionAuditStore? decisionAuditStore = null)
    {
        _subjectAccessor = subjectAccessor;
        _evaluator = evaluator;
        _options = options ?? new WolfAuthOptions();
        _requiresPolicyVersion = decisionAuditStore is not null;
    }

    /// <inheritdoc />
    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        WolfAuthPolicyRequirement requirement)
    {
        var subject = await _subjectAccessor.GetCurrentSubjectAsync();
        if (subject is null)
        {
            return;
        }

        if (_requiresPolicyVersion && string.IsNullOrWhiteSpace(_options.PolicyVersion))
        {
            throw new InvalidOperationException("The host must configure a WolfAuth policy version.");
        }

        var resource = context.Resource is HttpContext httpContext
            ? httpContext.GetWolfAuthResourceReference() ?? context.Resource
            : context.Resource;
        var result = await _evaluator.CanAsync(WolfAuthEvaluationContext.ForPolicy(
            subject,
            requirement.PolicyKey,
            requirement.ScopeKey,
            resource) with { PolicyVersion = _options.PolicyVersion });

        if (result.IsAllowed)
        {
            context.Succeed(requirement);
        }
    }
}
