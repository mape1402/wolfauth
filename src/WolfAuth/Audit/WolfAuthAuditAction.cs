namespace WolfAuth;

/// <summary>
/// Identifies a WolfAuth action that can be audited.
/// </summary>
public enum WolfAuthAuditAction
{
    /// <summary>
    /// A subject was provisioned or updated.
    /// </summary>
    SubjectProvisioned = 0,

    /// <summary>
    /// A subject was deactivated.
    /// </summary>
    SubjectDeactivated = 1,

    /// <summary>
    /// An assignment was added or replaced.
    /// </summary>
    AssignmentUpserted = 2,

    /// <summary>
    /// An assignment was removed.
    /// </summary>
    AssignmentRemoved = 3,

    /// <summary>
    /// An authorization decision was evaluated.
    /// </summary>
    AuthorizationEvaluated = 4,

    /// <summary>
    /// Initial ownership was assigned to a team.
    /// </summary>
    ResourceOwnershipCreated = 5,

    /// <summary>
    /// Resource ownership was transferred between teams.
    /// </summary>
    ResourceOwnershipTransferred = 6,

    /// <summary>
    /// A sign-in succeeded.
    /// </summary>
    SignInSucceeded = 7,

    /// <summary>
    /// A sign-in failed without recording credentials or tokens.
    /// </summary>
    SignInFailed = 8,

    /// <summary>
    /// A subject signed out.
    /// </summary>
    SignedOut = 9,

    /// <summary>
    /// A subject session ended.
    /// </summary>
    SessionEnded = 10,

    /// <summary>A governance change was authorized, denied or applied.</summary>
    GovernanceChanged = 11,

    /// <summary>A proposed policy was simulated without activation.</summary>
    PolicySimulated = 12,

    /// <summary>A policy migration package was exported or its export was denied.</summary>
    PolicyExported = 13,

    /// <summary>A policy package was imported or its import was denied.</summary>
    PolicyImported = 14,

    /// <summary>A migration package was compared without activating it.</summary>
    PolicyMigrationCompared = 15
}
