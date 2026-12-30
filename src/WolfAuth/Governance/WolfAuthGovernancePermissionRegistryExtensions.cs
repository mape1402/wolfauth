namespace WolfAuth;

/// <summary>Registers governance capabilities without granting them to any subject or role.</summary>
public static class WolfAuthGovernancePermissionRegistryExtensions
{
    /// <summary>Identifies permission to read administration data.</summary>
    public const string Read = "wolfauth.governance.read";
    /// <summary>Identifies permission to change administration data.</summary>
    public const string Manage = "wolfauth.governance.manage";
    /// <summary>Identifies permission to explicitly transfer resource owners.</summary>
    public const string Transfer = "wolfauth.governance.transfer";
    /// <summary>Identifies permission to simulate a proposed policy.</summary>
    public const string Simulate = "wolfauth.governance.simulate";

    /// <summary>Adds the four explicit governance permissions to the host registry.</summary>
    public static WolfAuthPermissionRegistryBuilder AddWolfAuthGovernancePermissions(
        this WolfAuthPermissionRegistryBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.AddPermission(Read).AddPermission(Manage).AddPermission(Transfer).AddPermission(Simulate);
    }
}
