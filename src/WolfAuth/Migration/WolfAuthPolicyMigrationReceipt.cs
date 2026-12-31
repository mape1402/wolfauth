namespace WolfAuth;

/// <summary>Retains an exact inverse package and the state required before a later rollback.</summary>
public sealed record WolfAuthPolicyMigrationReceipt
{
    /// <summary>Gets the package to import to restore the target's previous policy data.</summary>
    public required WolfAuthPolicyMigrationPackage RollbackPackage { get; init; }
    /// <summary>Gets the exact imported state stamp; rollback refuses subsequent policy changes.</summary>
    public required string AppliedStateStamp { get; init; }
}
