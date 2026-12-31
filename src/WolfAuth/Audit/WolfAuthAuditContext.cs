namespace WolfAuth;

/// <summary>Shares one host-owned correlation identifier across identity, authorization and application audit streams.</summary>
public sealed class WolfAuthAuditContext
{
    /// <summary>Initializes an independent correlation when a host has not supplied one.</summary>
    public WolfAuthAuditContext() : this(Guid.NewGuid()) { }

    /// <summary>Initializes the correlation shared by one request or background operation.</summary>
    public WolfAuthAuditContext(Guid correlationId)
    {
        if (correlationId == Guid.Empty)
            throw new ArgumentException("A nonempty correlation identifier is required.", nameof(correlationId));
        CorrelationId = correlationId;
    }

    /// <summary>Gets the identifier hosts also use for Krackend, KnOwl and Themis operation audit.</summary>
    public Guid CorrelationId { get; }
}
