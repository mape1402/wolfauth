namespace WolfAuth.EntityFrameworkCore;

/// <summary>Serializes policy replacement against other committed authorization changes in the same database.</summary>
public sealed class WolfAuthPolicyStateRevisionEntity
{
    /// <summary>Gets or sets the fixed host-store authorization directory key.</summary>
    public string StateKey { get; set; } = string.Empty;
    /// <summary>Gets or sets the optimistic concurrency revision.</summary>
    public long Revision { get; set; }
}
