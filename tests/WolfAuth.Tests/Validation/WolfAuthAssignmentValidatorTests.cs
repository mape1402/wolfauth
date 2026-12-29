namespace WolfAuth.Tests.Validation;

/// <summary>
/// Tests assignment validation rules.
/// </summary>
public sealed class WolfAuthAssignmentValidatorTests
{
    /// <summary>
    /// Verifies that deprecated permissions cannot receive new assignments.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_RejectsDeprecatedPermissionForNewAssignment()
    {
        var registry = new WolfAuthPermissionRegistryBuilder()
            .AddPermission(new WolfAuthPermission { Key = "knowl.contracts.view", Version = 2, IsDeprecated = true })
            .Build();
        var validator = new WolfAuthAssignmentValidator(registry);

        var result = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "assignment-1",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = "subject-1",
            GrantKind = WolfAuthAssignmentGrantKind.Permission,
            PermissionKey = "knowl.contracts.view"
        });

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, error => error.Contains("deprecated", StringComparison.Ordinal));
    }

    /// <summary>
    /// A registry reporting a key with no definition cannot authorize a new assignment.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_RejectsMissingRegistryDefinitions()
    {
        var registry = new WolfAuthPermissionRegistry(
            new Dictionary<WolfAuthPermissionKey, WolfAuthPermission>
            { ["contracts.view"] = null! },
            new Dictionary<WolfAuthRoleKey, WolfAuthRole> { ["reader"] = null! },
            new Dictionary<WolfAuthPolicyKey, WolfAuthPolicy>());
        var validator = new WolfAuthAssignmentValidator(registry);
        var permission = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "permission",
            TargetKind = WolfAuthAssignmentTargetKind.DefaultAuthenticatedSubject,
            GrantKind = WolfAuthAssignmentGrantKind.Permission,
            PermissionKey = "contracts.view"
        });
        var role = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "role",
            TargetKind = WolfAuthAssignmentTargetKind.DefaultAuthenticatedSubject,
            GrantKind = WolfAuthAssignmentGrantKind.Role,
            RoleKey = "reader"
        });

        Assert.Contains(permission.Errors, error => error.Contains("no definition", StringComparison.Ordinal));
        Assert.Contains(role.Errors, error => error.Contains("no definition", StringComparison.Ordinal));
    }

    /// <summary>
    /// Verifies that a role containing a deprecated permission cannot receive new assignments.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_RejectsRoleContainingDeprecatedPermission()
    {
        var registry = new WolfAuthPermissionRegistryBuilder()
            .AddPermission(new WolfAuthPermission { Key = "knowl.contracts.view", IsDeprecated = true })
            .AddRole("reader", role => role.AddPermission("knowl.contracts.view"))
            .Build();
        var validator = new WolfAuthAssignmentValidator(registry);

        var result = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "assignment-1",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = "subject-1",
            GrantKind = WolfAuthAssignmentGrantKind.Role,
            RoleKey = "reader"
        });

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, error => error.Contains("deprecated", StringComparison.Ordinal));
    }

    /// <summary>
    /// A role assignment cannot grant a permission that the current catalog does not define.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_RejectsRoleContainingUnregisteredPermission()
    {
        var registry = new WolfAuthPermissionRegistryBuilder()
            .AddRole("reader", role => role.AddPermission("contracts.removed"))
            .Build();
        var validator = new WolfAuthAssignmentValidator(registry);

        var result = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "assignment-1",
            TargetKind = WolfAuthAssignmentTargetKind.DefaultAuthenticatedSubject,
            GrantKind = WolfAuthAssignmentGrantKind.Role,
            RoleKey = "reader"
        });

        Assert.Contains(result.Errors, error => error.Contains("unregistered", StringComparison.Ordinal));
    }


    /// <summary>
    /// Verifies that resource restrictions require a direct permission grant.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_RejectsResourceRestrictionOnRoleAssignment()
    {
        var validator = new WolfAuthAssignmentValidator(Registry());

        var result = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "assignment-1",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = "subject-1",
            GrantKind = WolfAuthAssignmentGrantKind.Role,
            RoleKey = "reader",
            ResourceKey = "contract:42"
        });

        Assert.False(result.IsValid);
        Assert.Contains(result.Errors, error => error.Contains("ResourceKey", StringComparison.Ordinal));
    }

    /// <summary>
    /// A resource key must be nonempty even on a direct permission grant.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_RejectsBlankResourceKeyOnDirectPermission()
    {
        var validator = new WolfAuthAssignmentValidator(Registry());
        var result = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "assignment-1",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = "subject-1",
            GrantKind = WolfAuthAssignmentGrantKind.Permission,
            PermissionKey = "contracts.view",
            ResourceKey = " "
        });

        Assert.Contains(result.Errors, error => error.Contains("ResourceKey", StringComparison.Ordinal));
    }

    /// <summary>
    /// A direct permission grant may target one concrete resource.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_AllowsResourceKeyOnDirectPermission()
    {
        var validator = new WolfAuthAssignmentValidator(Registry());
        var result = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "assignment-1",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = "subject-1",
            GrantKind = WolfAuthAssignmentGrantKind.Permission,
            PermissionKey = "contracts.view",
            ResourceKey = "contract:42"
        });

        Assert.True(result.IsValid);
    }


    /// <summary>
    /// Verifies that a valid direct permission assignment succeeds.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ReturnsSuccess_ForValidPermissionAssignment()
    {
        var validator = new WolfAuthAssignmentValidator(Registry());

        var result = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "assignment-1",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = "subject-1",
            GrantKind = WolfAuthAssignmentGrantKind.Permission,
            PermissionKey = "contracts.view"
        });

        Assert.True(result.IsValid);
        Assert.Empty(result.Errors);
    }

    /// <summary>
    /// Verifies that a valid role assignment succeeds.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ReturnsSuccess_ForValidRoleAssignment()
    {
        var validator = new WolfAuthAssignmentValidator(Registry());

        var result = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "assignment-1",
            TargetKind = WolfAuthAssignmentTargetKind.DefaultAuthenticatedSubject,
            GrantKind = WolfAuthAssignmentGrantKind.Role,
            RoleKey = "reader"
        });

        Assert.True(result.IsValid);
        Assert.Empty(result.Errors);
    }

    /// <summary>
    /// Verifies that unknown grant kinds do not trigger permission or role reference validation.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_SkipsGrantReferenceValidation_ForUnknownGrantKinds()
    {
        var validator = new WolfAuthAssignmentValidator(Registry());

        var result = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "assignment-1",
            TargetKind = WolfAuthAssignmentTargetKind.DefaultAuthenticatedSubject,
            GrantKind = (WolfAuthAssignmentGrantKind)999
        });

        Assert.True(result.IsValid);
        Assert.Empty(result.Errors);
    }

    /// <summary>
    /// Verifies that invalid target shapes are reported.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ReturnsErrors_ForInvalidTargets()
    {
        var validator = new WolfAuthAssignmentValidator(Registry());

        var subjectResult = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "subject-assignment",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            GrantKind = WolfAuthAssignmentGrantKind.Permission,
            PermissionKey = "contracts.view"
        });
        var groupResult = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "group-assignment",
            TargetKind = WolfAuthAssignmentTargetKind.ExternalGroup,
            GrantKind = WolfAuthAssignmentGrantKind.Role,
            RoleKey = "reader"
        });

        Assert.Contains(subjectResult.Errors, error => error.Contains("SubjectId", StringComparison.Ordinal));
        Assert.Contains(groupResult.Errors, error => error.Contains("ExternalGroupKey", StringComparison.Ordinal));
    }

    /// <summary>
    /// Verifies that missing grant values are reported.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ReturnsErrors_ForMissingGrantValues()
    {
        var validator = new WolfAuthAssignmentValidator(Registry());

        var permissionResult = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "permission-assignment",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = "subject-1",
            GrantKind = WolfAuthAssignmentGrantKind.Permission
        });
        var roleResult = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "role-assignment",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = "subject-1",
            GrantKind = WolfAuthAssignmentGrantKind.Role
        });

        Assert.Contains(permissionResult.Errors, error => error.Contains("PermissionKey", StringComparison.Ordinal));
        Assert.Contains(roleResult.Errors, error => error.Contains("RoleKey", StringComparison.Ordinal));
    }

    /// <summary>
    /// Verifies that unknown registry references are reported.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_ReturnsErrors_ForUnknownRegistryReferences()
    {
        var validator = new WolfAuthAssignmentValidator(Registry());

        var permissionResult = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "permission-assignment",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = "subject-1",
            GrantKind = WolfAuthAssignmentGrantKind.Permission,
            PermissionKey = "contracts.unknown"
        });
        var roleResult = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = "role-assignment",
            TargetKind = WolfAuthAssignmentTargetKind.Subject,
            SubjectId = "subject-1",
            GrantKind = WolfAuthAssignmentGrantKind.Role,
            RoleKey = "unknown-role"
        });

        Assert.Contains(permissionResult.Errors, error => error.Contains("contracts.unknown", StringComparison.Ordinal));
        Assert.Contains(roleResult.Errors, error => error.Contains("unknown-role", StringComparison.Ordinal));
    }

    /// <summary>
    /// Verifies that assignment id and null assignments are guarded.
    /// </summary>
    [Fact]
    public async Task ValidateAsync_GuardsAssignmentShapeAndNull()
    {
        var validator = new WolfAuthAssignmentValidator(Registry());

        var result = await validator.ValidateAsync(new WolfAuthAssignment
        {
            AssignmentId = " ",
            TargetKind = WolfAuthAssignmentTargetKind.DefaultAuthenticatedSubject,
            GrantKind = WolfAuthAssignmentGrantKind.Role,
            RoleKey = "reader"
        });

        Assert.Contains(result.Errors, error => error.Contains("AssignmentId", StringComparison.Ordinal));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await validator.ValidateAsync(null!));
    }

    /// <summary>
    /// Creates the validation registry.
    /// </summary>
    /// <returns>The registry.</returns>
    private static IWolfAuthPermissionRegistry Registry()
    {
        return new WolfAuthPermissionRegistryBuilder()
            .AddPermission("contracts.view")
            .AddRole("reader", role => role.AddPermission("contracts.view"))
            .Build();
    }
}
