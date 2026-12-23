# WolfAuth delivery standard replication (EC-346)

The evaluated outputs are WolfAuth, WolfAuth.AspNetCore, WolfAuth.OpenIdConnect
and WolfAuth.Microsoft.EntraId on net8/net9/net10. The EntityFrameworkCore helper
is explicitly nonpackable and remains covered by the original net8 suite, as do
ASP.NET TestServer, OIDC/Entra mappings and EF InMemory checks. Samples and tests
cannot publish. No product/authentication/provider behavior, package IDs, pins,
source versions, MinVer fallback or stable release marker are changed.

Read-only PR/main and release-source verification replace the combined source
publisher. Preserve the existing CS1591 build error and Coverlet total99percent
line AND branch thresholds across all five original assemblies, not just the
four shipping packages. Original measured baseline is1710/1710lines and468/468
branches. The extra net10 symbol protocol tests do not enter that coverage scope.
Full restored project/framework audit, transitive/direct vulnerabilities at all
severities, analyzers and granular original tests remain gates. No reporting-tool
dependency or coverage exclusion is introduced.

The paired private profile explicitly names the four shipping IDs and preserves
snupkg capability. Its accepted-final caller uses the shared controller's current
human/full-cohort gate. The read-only bounded public-only PE/PDB verifier never
executes downloaded assemblies; controlled transport fixtures are not live public
symbol availability. Keep the original v-prefixed release changelog contract.

Existing authenticated source-main reconciliation verifies each triggering source
revision before private immutable publication. Private retention/privacy/reader
receipts, dependency/provenance manifests and content-equality retry checks stay
with the shared controller. Registry remains disabled pending paired review,
authorized rebase-only integration and separately reviewed first-run boundary.
Neither source JSON nor a status transition grants publication authority.

The selected VM requires ASP.NET Core8 for the original tests; GitHub setup-dotnet
SDK8 installs that runtime as part of its original matrix. Use only local/in-process
fixtures and shared services when needed; no external identity account/database
or per-feature infrastructure is required by the existing tests. Claims mapping
fixtures do not establish a live Entra tenant or OIDC provider connection.

Native Git SourceLink/release provenance, actual private feed/reader/cohort, QA/UAT
and explicit human final acceptance remain distinct from export/local package
qualification. Rollback removes only these source/profile migration commits,
retaining existing packages, source data, unrelated work and security boundaries.
