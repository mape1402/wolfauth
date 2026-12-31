namespace WolfAuth;

/// <summary>Transfers policy data between hosts without serializing identity profiles, handler code or audit history.</summary>
public sealed record WolfAuthPolicyMigrationPackage
{
    /// <summary>Gets the supported transfer format version.</summary>
    public int FormatVersion { get; init; } = 1;
    /// <summary>Gets the fixed tenant and environment.</summary>
    public required WolfAuthRemoteScope Scope { get; init; }
    /// <summary>Gets the source policy version that must also be active on the target.</summary>
    public required string PolicyVersion { get; init; }
    /// <summary>Gets the persisted authorization revision used to detect intervening writes.</summary>
    public long StoreRevision { get; init; }
    /// <summary>Gets the active catalog; the target must register compatible metadata and policy handlers.</summary>
    public required WolfAuthRemoteCatalogSnapshot Catalog { get; init; }
    /// <summary>Gets the persisted catalog overrides, grants, teams, memberships and ownership.</summary>
    public required WolfAuthGovernanceSnapshot State { get; init; }
    /// <summary>Gets the required subject identities and activation states.</summary>
    public IReadOnlyList<WolfAuthPolicyMigrationSubject> Subjects { get; init; } = [];
    /// <summary>Gets the canonical state checksum; it is a conflict identifier, never authorization.</summary>
    public required string StateStamp { get; init; }
}
