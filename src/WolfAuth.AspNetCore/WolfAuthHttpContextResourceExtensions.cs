using Microsoft.AspNetCore.Http;

namespace WolfAuth.AspNetCore;

/// <summary>
/// Attaches a host-resolved resource reference to ASP.NET Core authorization requests.
/// </summary>
public static class WolfAuthHttpContextResourceExtensions
{
    private static readonly object ResourceItemKey = new();

    /// <summary>
    /// Sets the trusted host resource for subsequent WolfAuth authorization handlers.
    /// </summary>
    /// <param name="context">The current HTTP context.</param>
    /// <param name="resource">The resource resolved by the host.</param>
    public static void SetWolfAuthResourceReference(
        this HttpContext context,
        WolfAuthResourceReference resource)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(resource);
        context.Items[ResourceItemKey] = resource;
    }

    /// <summary>
    /// Gets the trusted host resource attached to the current HTTP context.
    /// </summary>
    /// <param name="context">The current HTTP context.</param>
    /// <returns>The resource reference, when one was attached.</returns>
    public static WolfAuthResourceReference? GetWolfAuthResourceReference(this HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Items.TryGetValue(ResourceItemKey, out var value)
            ? value as WolfAuthResourceReference
            : null;
    }
}
