namespace WolfAuth;

/// <summary>
/// Persists local teams and their subject memberships.
/// </summary>
public interface IWolfAuthTeamStore
{
    /// <summary>
    /// Finds a team by key.
    /// </summary>
    /// <param name="teamKey">The stable team key.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The team when present; otherwise, <c>null</c>.</returns>
    ValueTask<WolfAuthTeam?> FindTeamAsync(string teamKey, CancellationToken cancellationToken = default);

    /// <summary>
    /// Inserts or updates a team.
    /// </summary>
    /// <param name="team">The team to persist.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>A task that completes when the team is staged.</returns>
    ValueTask UpsertTeamAsync(WolfAuthTeam team, CancellationToken cancellationToken = default);

    /// <summary>
    /// Gets the persisted memberships of a team.
    /// </summary>
    /// <param name="teamKey">The stable team key.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The stored team memberships.</returns>
    ValueTask<IReadOnlyList<WolfAuthTeamMembership>> GetMembershipsAsync(
        string teamKey,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Adds a subject to a team.
    /// </summary>
    /// <param name="membership">The membership to persist.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>A task that completes when the membership is staged.</returns>
    ValueTask AddMembershipAsync(WolfAuthTeamMembership membership, CancellationToken cancellationToken = default);

    /// <summary>
    /// Removes a subject from a team.
    /// </summary>
    /// <param name="teamKey">The stable team key.</param>
    /// <param name="subjectId">The subject identifier.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns><c>true</c> when a membership was removed.</returns>
    ValueTask<bool> RemoveMembershipAsync(
        string teamKey,
        WolfAuthSubjectId subjectId,
        CancellationToken cancellationToken = default);
}
