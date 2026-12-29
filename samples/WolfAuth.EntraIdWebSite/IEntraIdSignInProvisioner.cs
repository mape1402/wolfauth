using System.Security.Claims;
using WolfAuth;

namespace WolfAuth.EntraIdWebSite;

/// <summary>
/// Provisions WolfAuth subjects after a successful Microsoft Entra ID sign-in.
/// </summary>
internal interface IEntraIdSignInProvisioner
{
    /// <summary>
    /// Provisions the signed-in principal and grants the sample site role.
    /// </summary>
    /// <param name="principal">The signed-in principal.</param>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The provisioned WolfAuth subject identifier.</returns>
    Task<WolfAuthSubjectId> ProvisionAsync(ClaimsPrincipal principal, CancellationToken cancellationToken = default);
}
