namespace WolfAuth.Tests.Registry;

/// <summary>
/// Tests the WolfAuth permission registry and builders.
/// </summary>
public sealed class WolfAuthRegistryTests
{
    /// <summary>
    /// Verifies that a library can publish a stable namespaced and versioned permission.
    /// </summary>
    [Fact]
    public void Builder_ExposesNamespacedPermissionVersion()
    {
        var key = WolfAuthPermissionKey.ForCapability("knowl", "contracts", "view");
        var registry = new WolfAuthPermissionRegistryBuilder()
            .AddPermission(new WolfAuthPermission { Key = key, Version = 2, IsDeprecated = true })
            .Build();

        Assert.Equal("knowl.contracts.view", key.ToString());
        Assert.True(registry.TryGetPermission(key, out var permission));
        Assert.Equal(2, permission?.Version);
        Assert.True(permission?.IsDeprecated);
        Assert.Equal(key, Assert.Single(registry.Permissions).Key);
    }

    /// <summary>
    /// Verifies that invalid catalog versions cannot be registered.
    /// </summary>
    [Fact]
    public void Builder_RejectsNonPositivePermissionVersion()
    {
        var builder = new WolfAuthPermissionRegistryBuilder();

        Assert.Throws<ArgumentOutOfRangeException>(() =>
            builder.AddPermission(new WolfAuthPermission { Key = "knowl.contracts.view", Version = 0 }));
    }

    /// <summary>
    /// Verifies that namespace segments cannot escape the stable key convention.
    /// </summary>
    [Fact]
    public void PermissionKey_RejectsInvalidCapabilitySegments()
    {
        Assert.Throws<ArgumentException>(() => WolfAuthPermissionKey.ForCapability("KnOwl", "contracts", "view"));
        Assert.Throws<ArgumentException>(() => WolfAuthPermissionKey.ForCapability("knowl", "contracts.admin", "view"));
    }

    /// <summary>
    /// Empty, digit-leading, and punctuated namespace segments cannot create permissions.
    /// </summary>
    [Theory]
    [InlineData("", "contracts", "view")]
    [InlineData("1knowl", "contracts", "view")]
    [InlineData("knowl", "", "view")]
    [InlineData("knowl", "contracts", "1view")]
    [InlineData("knowl", "contracts", "view_read")]
    public void PermissionKey_RejectsMalformedSegmentShapes(string library, string capability, string action)
    {
        Assert.Throws<ArgumentException>(() =>
            WolfAuthPermissionKey.ForCapability(library, capability, action));
    }

    /// <summary>
    /// Lowercase capability segments may use digits and hyphens after their first letter.
    /// </summary>
    [Fact]
    public void PermissionKey_AllowsDigitsAndHyphensWithinSegments()
    {
        var key = WolfAuthPermissionKey.ForCapability("knowl2", "contract-api", "view2");

        Assert.Equal("knowl2.contract-api.view2", key.ToString());
    }

    /// <summary>
    /// Verifies that duplicate registrations throw stable registry exceptions.
    /// </summary>
    [Fact]
    public void Builder_ThrowsForDuplicateRegistrations()
    {
        var builder = new WolfAuthPermissionRegistryBuilder();

        builder.AddPermission("contracts.view");
        builder.AddRole("reader");
        builder.AddPolicy("contracts.policy");

        var duplicatePermission = Assert.Throws<WolfAuthDuplicateRegistrationException>(() =>
            builder.AddPermission("contracts.view"));
        var duplicateRole = Assert.Throws<WolfAuthDuplicateRegistrationException>(() =>
            builder.AddRole("reader"));
        var duplicatePolicy = Assert.Throws<WolfAuthDuplicateRegistrationException>(() =>
            builder.AddPolicy("contracts.policy"));

        Assert.Contains("permission", duplicatePermission.Message, StringComparison.Ordinal);
        Assert.Contains("role", duplicateRole.Message, StringComparison.Ordinal);
        Assert.Contains("policy", duplicatePolicy.Message, StringComparison.Ordinal);
        Assert.Equal("permission", duplicatePermission.Kind);
        Assert.Equal("contracts.view", duplicatePermission.Key);
        Assert.IsAssignableFrom<WolfAuthRegistryException>(duplicatePermission);
    }

    /// <summary>
    /// Verifies that registry lookup methods return registered values and miss unknown keys.
    /// </summary>
    [Fact]
    public void Registry_ReturnsCollectionsAndLookupResults()
    {
        var registry = new WolfAuthPermissionRegistryBuilder()
            .AddPermission("contracts.view", "View", "View contracts", "Contracts", WolfAuthPermissionRiskLevel.Low)
            .AddRole("reader", role =>
            {
                role.DisplayName = "Reader";
                role.Description = "Reads contracts";
                role.IsSystem = true;
                role.AddPermission("contracts.view", "environment:qa");
            })
            .AddPolicy(
                "contracts.policy",
                "Policy",
                "Policy description",
                WolfAuthPermissionRiskLevel.Medium,
                ["contracts.view"])
            .Build();

        var hasPermission = registry.TryGetPermission("contracts.view", out var permission);
        var hasRole = registry.TryGetRole("reader", out var role);
        var hasPolicy = registry.TryGetPolicy("contracts.policy", out var policy);
        var missingPermission = registry.TryGetPermission("contracts.missing", out var unknownPermission);

        Assert.True(hasPermission);
        Assert.True(hasRole);
        Assert.True(hasPolicy);
        Assert.False(missingPermission);
        Assert.Null(unknownPermission);
        Assert.Single(registry.Permissions);
        Assert.Single(registry.Roles);
        Assert.Single(registry.Policies);
        Assert.Equal("View", permission?.DisplayName);
        Assert.True(role?.IsSystem);
        Assert.Equal("environment:qa", role?.Permissions[0].ScopeKey.ToString());
        Assert.Equal("Policy", policy?.DisplayName);
    }
}
