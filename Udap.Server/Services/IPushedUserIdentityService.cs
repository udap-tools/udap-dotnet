#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using Duende.IdentityServer.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Udap.Server.Configuration;
using Udap.Server.Validation;

namespace Udap.Server.Services;

/// <summary>
/// Finds the user identity this server verified at the PAR endpoint for a pushed authorization request.
/// The login pages use it to sign the user in without asking for credentials.
/// </summary>
public interface IPushedUserIdentityService
{
    /// <summary>
    /// Returns the identity stored with the pushed request <paramref name="requestUri"/> names, or null when
    /// there is none, it belongs to another client, or its ID token has expired. The identity is read from
    /// the server's own pushed request store, never from anything the browser sent.
    /// </summary>
    Task<PushedUserIdentity?> FindAsync(string clientId, string? requestUri, CancellationToken ct = default);
}

/// <inheritdoc />
public class DefaultPushedUserIdentityService : IPushedUserIdentityService
{
    private readonly IPushedAuthorizationService _pushedAuthorizationService;
    private readonly IOptionsMonitor<UserIdTokenOptions> _options;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<DefaultPushedUserIdentityService> _logger;

    public DefaultPushedUserIdentityService(
        IPushedAuthorizationService pushedAuthorizationService,
        IOptionsMonitor<UserIdTokenOptions> options,
        TimeProvider timeProvider,
        ILogger<DefaultPushedUserIdentityService> logger)
    {
        _pushedAuthorizationService = pushedAuthorizationService;
        _options = options;
        _timeProvider = timeProvider;
        _logger = logger;
    }

    public async Task<PushedUserIdentity?> FindAsync(string clientId, string? requestUri, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(requestUri) ||
            !requestUri.StartsWith(Constants.PushedAuthorization.RequestUriPrefix, StringComparison.Ordinal))
        {
            return null;
        }

        var reference = requestUri[Constants.PushedAuthorization.RequestUriPrefix.Length..];
        var pushed = await _pushedAuthorizationService.GetPushedAuthorizationRequestAsync(reference, ct);

        return Read(pushed?.PushedParameters[Constants.PushedAuthorization.UserIdentityParameter], clientId);
    }

    /// <summary>
    /// Reads a stored identity and applies the rules every caller needs: it was stored for this client and
    /// its ID token has not expired.
    /// </summary>
    internal PushedUserIdentity? Read(string? json, string clientId)
    {
        return Read(json, clientId, _options.CurrentValue, _timeProvider, _logger);
    }

    internal static PushedUserIdentity? Read(
        string? json,
        string clientId,
        UserIdTokenOptions options,
        TimeProvider timeProvider,
        ILogger logger)
    {
        if (string.IsNullOrEmpty(json))
        {
            return null;
        }

        PushedUserIdentity? identity;

        try
        {
            identity = JsonSerializer.Deserialize<PushedUserIdentity>(json);
        }
        catch (JsonException ex)
        {
            logger.LogWarning(ex, "The user identity stored with a pushed authorization request could not be read");
            return null;
        }

        if (identity == null || string.IsNullOrEmpty(identity.Issuer) || string.IsNullOrEmpty(identity.Subject))
        {
            return null;
        }

        if (!string.Equals(identity.ClientId, clientId, StringComparison.Ordinal))
        {
            logger.LogWarning(
                "The user identity stored with a pushed authorization request belongs to client_id {StoredClientId}, not {ClientId}",
                identity.ClientId, clientId);
            return null;
        }

        var expires = DateTimeOffset.FromUnixTimeSeconds(identity.Expires).Add(options.ClockSkew);

        if (expires <= timeProvider.GetUtcNow())
        {
            logger.LogInformation("The ID token behind a pushed user identity expired before the user arrived");
            return null;
        }

        return identity;
    }
}
