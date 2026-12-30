namespace WolfAuth.EntityFrameworkCore;

/// <summary>Persists one host-owned bounded-context catalog entry.</summary>
public sealed class WolfAuthBoundedContextEntity
{
    /// <summary>Gets or sets the optimistic revision protecting context and service lifecycle changes.</summary>
    public long GovernanceRevision { get; set; }

    /// <summary>Gets or sets the stable context identifier.</summary>
    public string ContextKey { get; set; } = string.Empty;
    /// <summary>Gets or sets the optional display name.</summary>
    public string? DisplayName { get; set; }
    /// <summary>Gets or sets whether the context is active.</summary>
    public bool IsActive { get; set; } = true;
}
