# Roadmap Implementation Notes

Date: 2026-10-07

## Implemented Scope

This pass advances the multi-iteration roadmap beyond the core evaluator.

Implemented packages:

- `WolfAuth`
- `WolfAuth.AspNetCore`
- `WolfAuth.EntityFrameworkCore`
- `WolfAuth.OpenIdConnect`
- `WolfAuth.Microsoft.EntraId`

Implemented capabilities:

- ASP.NET Core dependency injection, middleware, dynamic policies, authorization handlers, attributes, and minimal admin endpoints.
- Persistence abstractions for subjects, assignments, audit records, and units of work.
- Entity Framework Core context, entities, and store implementation.
- Idempotent provisioning service for subject upserts and deactivation.
- OpenID Connect and Microsoft Entra ID claim-to-provisioning mappers.
- Administration service for assignment validation, upsert, removal, audit, and cache invalidation.
- Audit records and an evaluator decorator that records authorization decisions.
- Effective access cache and cached resolver decorator.
- Assignment validation for unknown permissions, unknown roles, invalid targets, and invalid grants.
- CI coverage for build, tests, pack, and release packaging.

## Host-owned database configuration

Hosts using the Entity Framework Core project can opt in to its persistence after registering WolfAuth. For example, a host that uses the EF Core SQL Server provider can register its connection and explicitly select its own migrations assembly.

```csharp
using Microsoft.EntityFrameworkCore;
using WolfAuth.AspNetCore;
using WolfAuth.EntityFrameworkCore;

var connectionString = builder.Configuration.GetConnectionString("WolfAuth")
    ?? throw new InvalidOperationException("The WolfAuth connection string is required.");

builder.Services.AddWolfAuth();
builder.Services.AddWolfAuthEntityFrameworkCore(options => options.UseSqlServer(
    connectionString,
    sql => sql.MigrationsAssembly(typeof(Program).Assembly.GetName().Name)));
```

The host creates and applies migrations for `WolfAuthDbContext`. WolfAuth uses the selected store for authorization, subjects, assignments, audit, and commits in the same dependency injection scope. If the host omits the provider, resolving the store fails with a configuration error.

With EF Core configured, the existing `GET /wolfauth/subjects/{subjectId}/effective-access` endpoint reads from the selected store when the host uses the default `MapWolfAuthAdminApi(adminPolicy)` route prefix. The host must provide its administration policy when mapping that route group. Host pages can render the same `WolfAuthEffectiveAccess` snapshot from `IWolfAuthAdministrationService`, as the Entra ID sample dashboard does for its signed-in subject. A provider configuration failure or a policy evaluator error aborts authorization and is handled by the host's error pipeline.

After the host has registered its own administrator authorization policy, it may opt in to the read-only local-state API and page:

```csharp
app.MapWolfAuthLocalStateApi("HostAdminPolicy");
```

`GET /wolfauth/local-state/` returns JSON by default and an encoded HTML view when the client requests `Accept: text/html`. It shows persisted subjects, teams, memberships, role and permission definitions, assignments, resource owners and recent audit; the policy is required for both representations. This route requires the EF local-state reader and fails closed if the host omits it. Hosts own additive migrations for teams, memberships, roles, permissions and resource ownership before enabling these operations.

## Remote administration compatibility

Remote Mode implements the same `IWolfAuthAdministrationService` abstraction as
Local Mode. `GetSubjectAssignmentsAsync` uses the administration-protected
`POST /v1/admin/assignments/query` route with an explicit tenant/environment and
subject. The host's `IWolfAuthRemotePolicyStore` supplies the direct assignments.
Both server and client reject another scope or subject, group/default grants,
missing results and assignments without the requested subject. Unavailable or
invalid remote responses do not fall back to a local assignment store.

Remote decisions reject a present nested result policy version that differs from
the response envelope before caching. The previously integrated
`DeniedResourceMismatch` reason remains code 108; new, unpublished remote failure
reasons use 109 and 110. The host still owns persistence and service identity.

## Remaining Future Work

The implementation deliberately keeps some areas at foundation level:

- Full reusable admin UI is not included yet.
- Microsoft Graph directory search is not included yet.
- Invitation workflows and email sender abstractions are not included yet.
- Distributed cache support is not included yet.

## Validation

The implemented surface is covered by tests for:

- Core authorization.
- Authentication binding.
- Provisioning.
- Administration.
- Audit emission.
- Cache invalidation.
- ASP.NET Core authorization integration.
- Provider mappers.
- EF Core persistence.
