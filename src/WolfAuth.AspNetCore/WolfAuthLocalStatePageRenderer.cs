using System.Net;
using System.Text;

namespace WolfAuth.AspNetCore;

/// <summary>
/// Renders a read-only administrator view of local WolfAuth state.
/// </summary>
public sealed class WolfAuthLocalStatePageRenderer
{
    /// <summary>
    /// Renders an HTML snapshot of local state.
    /// </summary>
    /// <param name="snapshot">The state to display.</param>
    /// <returns>An encoded HTML document.</returns>
    public string Render(WolfAuthLocalStateSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var page = new StringBuilder("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>WolfAuth local state</title></head><body><h1>WolfAuth local state</h1>");
        AppendSection(page, "Subjects", snapshot.Subjects.Select(subject =>
            $"{Encode(subject.Subject.SubjectId.ToString())} — {Encode(subject.Subject.DisplayName ?? string.Empty)}"));
        AppendSection(page, "Teams", snapshot.Teams.Select(team =>
            $"{Encode(team.TeamKey)} — {Encode(team.DisplayName)} ({(team.IsActive ? "active" : "inactive")})"));
        AppendSection(page, "Team memberships", snapshot.TeamMemberships.Select(membership =>
            $"{Encode(membership.TeamKey)} — {Encode(membership.SubjectId.ToString())}"));
        AppendSection(page, "Roles", snapshot.Roles.Select(role =>
            $"{Encode(role.Key.ToString())} — {Encode(role.DisplayName ?? string.Empty)}"));
        AppendSection(page, "Permissions", snapshot.Permissions.Select(permission =>
            $"{Encode(permission.Key.ToString())} — {Encode(permission.DisplayName ?? string.Empty)}"));
        AppendSection(page, "Assignments", snapshot.Assignments.Select(assignment =>
            Encode(assignment.AssignmentId)));
        AppendSection(page, "Resource ownership", snapshot.ResourceOwnerships.Select(ownership =>
            $"{Encode(ownership.ResourceKey)} — {Encode(ownership.TeamKey)}"));
        AppendSection(page, "Recent audit", snapshot.RecentAudit.Select(record =>
            $"{Encode(record.Action.ToString())} — actor: {Encode(record.ActorSubjectId?.ToString() ?? string.Empty)}; " +
            $"reason: {Encode(record.Metadata.GetValueOrDefault("reason", string.Empty))}; " +
            $"resource: {Encode(record.Metadata.GetValueOrDefault("resourceKey", string.Empty))}; " +
            $"outcome: {(record.Succeeded ? "allowed" : "denied")}; " +
            $"policy: {Encode(record.Metadata.GetValueOrDefault("policyVersion", string.Empty))}"));
        return page.Append("</body></html>").ToString();
    }

    private static void AppendSection(StringBuilder page, string heading, IEnumerable<string> rows)
    {
        page.Append("<h2>").Append(Encode(heading)).Append("</h2><ul>");
        foreach (var row in rows)
        {
            page.Append("<li>").Append(row).Append("</li>");
        }

        page.Append("</ul>");
    }

    private static string Encode(string value) => WebUtility.HtmlEncode(value);
}
