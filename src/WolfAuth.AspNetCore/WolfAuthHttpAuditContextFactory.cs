using Microsoft.AspNetCore.Http;

namespace WolfAuth.AspNetCore;

/// <summary>Reads correlation metadata without accepting actor, permission or policy assertions from a header.</summary>
internal sealed class WolfAuthHttpAuditContextFactory(IHttpContextAccessor accessor)
{
    internal const string HeaderName = "X-WolfAuth-Correlation-Id";

    public WolfAuthAuditContext Create()
    {
        var values = accessor.HttpContext?.Request.Headers[HeaderName];
        return values is { Count: 1 } && Guid.TryParse(values.Value[0], out var id) && id != Guid.Empty
            ? new(id) : new();
    }
}
