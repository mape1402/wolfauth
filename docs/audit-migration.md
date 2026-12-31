# Correlated audit and Local/Remote policy migration

WolfAuth provides library contracts and authenticated host APIs. Themis screens, policy-server composition, authentication and deployment remain host-owned. Krackend and KnOwl keep using `IWolfAuthEvaluator`; changing modes changes host registration and configuration.

## Shared operation correlation

`WolfAuthAuditContext` is scoped to one host request or background operation. Hosts can register their own context before `AddWolfAuth`, using the same nonempty GUID in their application operation audit. The default HTTP registration preserves a single valid `X-WolfAuth-Correlation-Id` header or creates a new identifier. This header carries correlation metadata only: it cannot set an actor, grant, scope or policy version.

Local decisions, provisioning, assignments, governance and ownership events use the shared context. Remote decision, administration and governance clients forward it to the authority. Identity events retain their explicit `CorrelationId`; supply the context's identifier when recording them. Unknown/system actors remain explicitly unknown/system; no identity is inferred from a header. Existing constructors remain available to compiled consumers.

Opt into `AddWolfAuthCorrelatedAudit()` locally or `AddWolfAuthRemoteCorrelatedAudit()` remotely. `IWolfAuthCorrelatedAuditService.ReadAsync` uses fresh `wolfauth.governance.read` authorization and the active policy version. It selects one correlation from the latest 1,000 events, then applies a limit from 1 to 100. This is a bounded recent window, not a complete historical search. Results expose fixed evidence fields rather than arbitrary messages, profiles or metadata. Hosts correlate those identifiers with their own operation stream; WolfAuth does not copy application audit databases into its store.

`MapWolfAuthCorrelatedAuditApi(authenticationPolicy)` maps the current-user API. `MapWolfAuthRemoteCorrelatedAuditApi(scope, servicePolicy)` maps the trusted-service authority. Host actors come from `IWolfAuthCurrentSubjectAccessor`; delegated actors require both service authentication and fresh actor permission. Scope/version, malformed responses, provider failures and degraded policy responses fail closed.

## Policy transfer

Register the existing governance permission catalog. `AddWolfAuthPolicyMigration(scope)` selects local migration over an explicitly registered `IWolfAuthPolicyMigrationStore`; the EF helper registers that interface. `AddWolfAuthRemotePolicyMigration()` selects the same service contract through the existing service-token provider, fixed remote scope and policy version. A host may opt into `MapWolfAuthPolicyMigrationApi(authenticationPolicy)` and an authority into `MapWolfAuthRemotePolicyMigrationApi(scope, servicePolicy)`.

- `ExportAsync` requires governance read. A version-one package contains the active catalog, persisted catalog overrides, assignments, contexts/services, teams/memberships, ownership and redacted subject identifiers/activation states. It excludes identity profiles, credentials, executable policy handlers and audit history.
- `CompareAsync` requires governance simulation. Explicit subject/action/resource checks use the existing isolated read-only simulator. It reports gains/losses without applying the package. Unsupported handlers and remote/policy errors do not produce a successful comparison.
- `ImportAsync` requires both governance manage and ownership transfer. Source and target tenant/environment and active policy version must match. The target must already register the same active catalog and compatible handlers, and must already provision the referenced subjects with matching activation states. Import never creates identities, activates users, executes imported code or chooses a new policy version.
- The import precondition is the target's exact exported `StateStamp`. A checksum is a conflict identifier, not authentication. The EF unit atomically commits replacement data, its audit and a checked authorization revision. Every policy writer must use that persistence unit. Intervening writes reject the import rather than being retried.
- The receipt retains the target's original package and the exact applied state stamp. To roll back policy data, import `RollbackPackage` using `AppliedStateStamp` as the target precondition. Subsequent policy changes reject that rollback. Audit history and identity profiles remain intact.

## Host rollout and rollback

1. Preserve the current package versions, host registrations and policy data. Qualify the same catalog, handlers, scope and policy version on the destination. Use a separately scoped store per authority; the default EF directory is not a cross-tenant partitioning layer.
2. Before updating any EF policy writer, apply the host-owned additive migration for `PolicyStateRevisions`: `StateKey` string (maximum 100), primary key, and required `Revision` long, configured as an optimistic concurrency token. The first policy commit creates the `authorization` row. Generate the migration from the host's existing `WolfAuthDbContext` model; this library does not apply a migration or create infrastructure.
3. Stop or drain policy writers and consumer traffic for the cutover. Do not mix old writers that bypass the new revision contract with migration operations. Export the source and target; retain both packages and stamps in the host's authorized policy-data storage.
4. Run representative positive, negative and ownership comparisons, including the host's required policy handlers. A sample inventory is evidence for those decisions, not proof over all possible requests. Resolve incomplete or differing outcomes before selecting the target.
5. Import against the exact target stamp and retain the receipt. Local effective-access cache invalidation occurs before import; traffic must stay drained so it cannot repopulate an old decision. Clear/recreate all consumer contexts and optional remote decision caches, switch host Local/Remote configuration, verify expected permissions and denied operations, then restore traffic. No consuming-library code change is required. The SDK does not switch live hosts or broadcast cache invalidations.
6. For data rollback, drain traffic again and use the receipt's inverse package and exact stamp. Refresh consumer contexts/caches before restoring the previous host registration. A conflict requires a new review of intervening work; never overwrite it. Source/package rollback may retain the additive revision table and existing audit data. Do not drop the guard table while new writers or migration operations still use it.

No database migration, live policy import, host cutover, QA/UAT acceptance or public release is implied by the SDK's tests.
