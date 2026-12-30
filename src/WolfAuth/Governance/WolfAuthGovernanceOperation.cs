namespace WolfAuth;

/// <summary>Identifies an explicitly authorized governance mutation.</summary>
public enum WolfAuthGovernanceOperation
{
    /// <summary>Creates or updates a bounded context.</summary>
    UpsertContext = 0,
    /// <summary>Creates or updates a service definition.</summary>
    UpsertService = 1,
    /// <summary>Stores a permission definition for host-controlled policy publication.</summary>
    UpsertPermission = 2,
    /// <summary>Stores a role definition for host-controlled policy publication.</summary>
    UpsertRole = 3,
    /// <summary>Creates or updates a team.</summary>
    UpsertTeam = 4,
    /// <summary>Adds a known subject to an active team.</summary>
    AddMember = 5,
    /// <summary>Removes a member without orphaning owned resources.</summary>
    RemoveMember = 6,
    /// <summary>Assigns an initial owner to a host resource.</summary>
    CreateOwnership = 7,
    /// <summary>Explicitly transfers a resource from its expected owner.</summary>
    TransferOwnership = 8
}
