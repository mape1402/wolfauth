namespace WolfAuth;

/// <summary>Requests policy replacement only against an explicitly identified target state.</summary>
public sealed record WolfAuthPolicyMigrationImportRequest
{
    /// <summary>Gets the source or rollback package.</summary>
    public required WolfAuthPolicyMigrationPackage Package { get; init; }
    /// <summary>Gets the target state previously exported from this authority.</summary>
    public required string ExpectedTargetStateStamp { get; init; }
}
