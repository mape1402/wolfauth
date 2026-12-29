# Assignment administration (EC-139)

The host maps the reusable WolfAuth administration contract with an explicit, host-defined authorization policy, for example `endpoints.MapWolfAuthAdminApi("security-admin", "/security")`. The policy must identify administrators; WolfAuth does not choose or grant that role for the host. A host that does not enable WolfAuth does not map these endpoints. The route group requires the policy for every operation and contributes names, summaries, and response metadata to endpoint discovery.

| Method and route | Result |
| --- | --- |
| `GET /subjects/{subjectId}/assignments` | Direct role and permission assignments for a stored subject; 404 if absent. Inherited group/default grants are available through effective access, not this edit list. |
| `GET /subjects/{subjectId}/effective-access` | Effective access snapshot; 404 if absent. |
| `POST /assignments/validate` | Assignment validation without a write; invalid registry keys or missing subjects return 400 with errors. |
| `POST /assignments` | Upserts a validated assignment; the server uses the authenticated administrator as audit actor, ignoring any actor ID in the request. |
| `DELETE /assignments/{assignmentId}` | Revokes the assignment; 204 on success, 404 when absent. |
| `GET /audit/assignments` | Assignment changes found in the audit store's recent 100-record window. This is an operational recent view, not a historical export. |

`IWolfAuthAdministrationService` supports the same direct subject assignment list, upsert, remove, and effective-access operations for host-owned UIs. Subject assignments must target an existing WolfAuth subject, and role/permission keys must exist in the registry. A successful mutation appends its audit record before the shared EF unit of work commits; the effective-access cache is invalidated after the commit. Reusing an assignment ID replaces its grant. Hosts should use durable storage and treat the administrator policy and audit retention as deployment configuration.
