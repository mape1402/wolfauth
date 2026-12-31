namespace WolfAuth;

/// <summary>Selects a bounded correlation within the store's most recent thousand events.</summary>
public sealed record WolfAuthAuditQuery
{
    /// <summary>Gets the operation shared across host and WolfAuth audit streams.</summary>
    public required Guid CorrelationId { get; init; }
    /// <summary>Gets the maximum number of matching events, from one to one hundred.</summary>
    public int Take { get; init; } = 100;
}
