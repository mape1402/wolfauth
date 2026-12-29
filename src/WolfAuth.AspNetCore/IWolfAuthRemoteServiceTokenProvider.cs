namespace WolfAuth.AspNetCore;

/// <summary>
/// Supplies a service credential to authenticate remote WolfAuth calls.
/// </summary>
public interface IWolfAuthRemoteServiceTokenProvider
{
    /// <summary>
    /// Gets the bearer token for one service request.
    /// </summary>
    /// <param name="cancellationToken">A token used to cancel the operation.</param>
    /// <returns>The bearer token, or null when the service is not configured.</returns>
    ValueTask<string?> GetBearerTokenAsync(CancellationToken cancellationToken = default);
}
