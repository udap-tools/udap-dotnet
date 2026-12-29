#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using Duende.IdentityModel;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Validation;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Udap.Model;
using Udap.Model.UdapAuthenticationExtensions;
using Udap.Server.Configuration;
using Udap.Server.Storage;
using Udap.Server.Storage.Extensions;

namespace Udap.Server.Validation.Default;

/// <summary>
/// Applies the UDAP rules to a Pushed Authorization Request (RFC 9126) from a UDAP client.
/// <para>
/// The client authenticates at the PAR endpoint with the same Authentication Token it would send to the
/// token endpoint, and that token carries the Authorization Extension Objects (hl7-b2b, hl7-b2b-user, ...).
/// They are validated here, before the user is involved, with the same
/// <see cref="IUdapAuthorizationExtensionValidator"/> the token endpoint uses. The validated objects are
/// stored with the pushed parameters so the authorization code, and then the token request, can find them;
/// the client must not send them again at the token endpoint.
/// </para>
/// </summary>
/// <remarks>
/// Follows the "PAR without JAR" form of the "UDAP JWT-Based Pushed Authorization Requests" working paper
/// (2026-12-07). Requests sent straight to the authorization endpoint are left alone.
/// </remarks>
public class UdapCustomAuthorizeRequestValidator : ICustomAuthorizeRequestValidator
{
    private readonly IUdapAuthorizationExtensionValidator _extensionValidator;
    private readonly IEnumerable<IAuthorizationExtensionDeserializer> _customDeserializers;
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly ServerSettings _serverSettings;
    private readonly ILogger<UdapCustomAuthorizeRequestValidator> _logger;
    private readonly IUserIdTokenValidator? _userIdTokenValidator;
    private readonly IOptionsMonitor<UserIdTokenOptions>? _userIdTokenOptions;

    /// <summary>
    /// With a <see cref="IUserIdTokenValidator"/>, the ID token of a <c>udap-user-id-token</c> extension object
    /// is verified when <see cref="UserIdTokenOptions.Enabled"/> is set.
    /// </summary>
    public UdapCustomAuthorizeRequestValidator(
        IUdapAuthorizationExtensionValidator extensionValidator,
        IEnumerable<IAuthorizationExtensionDeserializer> customDeserializers,
        IHttpContextAccessor httpContextAccessor,
        ServerSettings serverSettings,
        ILogger<UdapCustomAuthorizeRequestValidator> logger,
        IUserIdTokenValidator userIdTokenValidator,
        IOptionsMonitor<UserIdTokenOptions> userIdTokenOptions)
        : this(extensionValidator, customDeserializers, httpContextAccessor, serverSettings, logger)
    {
        _userIdTokenValidator = userIdTokenValidator;
        _userIdTokenOptions = userIdTokenOptions;
    }

    public UdapCustomAuthorizeRequestValidator(
        IUdapAuthorizationExtensionValidator extensionValidator,
        IEnumerable<IAuthorizationExtensionDeserializer> customDeserializers,
        IHttpContextAccessor httpContextAccessor,
        ServerSettings serverSettings,
        ILogger<UdapCustomAuthorizeRequestValidator> logger)
    {
        _extensionValidator = extensionValidator;
        _customDeserializers = customDeserializers;
        _httpContextAccessor = httpContextAccessor;
        _serverSettings = serverSettings;
        _logger = logger;
    }

    public async Task ValidateAsync(CustomAuthorizeRequestValidationContext context, CancellationToken ct)
    {
        var request = context.Result?.ValidatedRequest;

        if (request == null || request.AuthorizeRequestType != AuthorizeRequestType.PushedAuthorization)
        {
            return;
        }

        // Only this validator may write these entries: they are what the authorization and token endpoints later trust.
        request.Raw.Remove(Constants.PushedAuthorization.ExtensionsParameter);
        request.Raw.Remove(Constants.PushedAuthorization.UserIdentityParameter);

        if (!IsUdapClient(request.Client))
        {
            return;
        }

        // The authorization endpoint middleware requires state for UDAP clients. A pushed request reaches that
        // endpoint with only client_id and request_uri, so the same rule is applied to the pushed parameters.
        if (_serverSettings.EffectiveForceState && string.IsNullOrEmpty(request.State))
        {
            Fail(context, request, OidcConstants.AuthorizeErrors.InvalidRequest, "Missing state");
            return;
        }

        var clientAssertion = request.Raw.Get(OidcConstants.TokenRequest.ClientAssertion);
        JsonWebToken? jwtToken = null;

        if (!string.IsNullOrEmpty(clientAssertion))
        {
            try
            {
                jwtToken = new JsonWebTokenHandler().ReadJsonWebToken(clientAssertion);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Could not read client assertion JWT for extension validation");
            }
        }

        if (jwtToken == null)
        {
            // The client authenticated some other way (not a UDAP Authentication Token), so there is nothing to carry.
            return;
        }

        Dictionary<string, object>? extensions = null;
        var extensionsJson = "{}";

        if (jwtToken.TryGetPayloadValue<JsonElement>(UdapConstants.JwtClaimTypes.Extensions, out var extensionsElement)
            && extensionsElement.ValueKind == JsonValueKind.Object)
        {
            extensions = PayloadSerializer.Deserialize(extensionsElement, _customDeserializers);
            extensionsJson = extensionsElement.GetRawText();
        }

        var result = await _extensionValidator.ValidateAsync(new UdapAuthorizationExtensionValidationContext
        {
            ClientAssertionToken = jwtToken,
            ClientId = request.ClientId ?? string.Empty,
            Extensions = extensions,
            CommunityId = request.Client.GetUdapCommunityId(),
            GrantType = OidcConstants.GrantTypes.AuthorizationCode,
            SanUri = request.Client.GetUdapIssuer(),
            RequestedScopes = request.RequestedScopes
        });

        if (!result.IsValid)
        {
            _logger.LogError(
                "Authorization extension validation failed at the pushed authorization endpoint for client_id {ClientId}: {Error}",
                request.ClientId, result.ErrorDescription);

            if (result.ErrorExtensions != null && _httpContextAccessor.HttpContext != null)
            {
                _httpContextAccessor.HttpContext.Items[UdapServerConstants.HttpContextItems.UdapErrorExtensions] =
                    result.ErrorExtensions;
            }

            // invalid_grant is a token endpoint error; RFC 9126 section 2.3 uses the authorization request errors.
            var error = result.Error is null or OidcConstants.TokenErrors.InvalidGrant
                ? OidcConstants.AuthorizeErrors.InvalidRequest
                : result.Error;

            Fail(context, request, error, result.ErrorDescription);
            return;
        }

        string? userIdentityJson = null;

        if (_userIdTokenValidator != null && _userIdTokenOptions?.CurrentValue.Enabled == true
            && extensions != null
            && extensions.TryGetValue(UdapConstants.UdapAuthorizationExtensions.UdapUserIdToken, out var userIdTokenValue))
        {
            if (userIdTokenValue is not UdapUserIdTokenAuthorizationExtension userIdToken)
            {
                Fail(context, request, OidcConstants.AuthorizeErrors.InvalidRequest,
                    $"Authorization extension '{UdapConstants.UdapAuthorizationExtensions.UdapUserIdToken}' could not be read");
                return;
            }

            var identityResult = await _userIdTokenValidator.ValidateAsync(new UserIdTokenValidationContext
            {
                Extension = userIdToken,
                ClientId = request.ClientId ?? string.Empty,
                CommunityId = request.Client.GetUdapCommunityId(),
                SanUri = request.Client.GetUdapIssuer()
            }, ct);

            if (!identityResult.IsValid || identityResult.Identity == null)
            {
                _logger.LogError(
                    "User ID token validation failed at the pushed authorization endpoint for client_id {ClientId}: {Error}",
                    request.ClientId, identityResult.ErrorDescription);

                Fail(context, request, OidcConstants.AuthorizeErrors.InvalidRequest, identityResult.ErrorDescription);
                return;
            }

            userIdentityJson = JsonSerializer.Serialize(identityResult.Identity);
        }

        // The Authentication Token has done its job; it is not kept with the pushed parameters.
        request.Raw.Remove(OidcConstants.TokenRequest.ClientAssertion);
        request.Raw.Remove(OidcConstants.TokenRequest.ClientAssertionType);
        request.Raw.Set(Constants.PushedAuthorization.ExtensionsParameter, extensionsJson);

        if (userIdentityJson != null)
        {
            request.Raw.Set(Constants.PushedAuthorization.UserIdentityParameter, userIdentityJson);
        }
    }

    private static void Fail(
        CustomAuthorizeRequestValidationContext context,
        ValidatedAuthorizeRequest request,
        string error,
        string? errorDescription)
    {
        context.Result = new AuthorizeRequestValidationResult(request, error, errorDescription);
    }

    private static bool IsUdapClient(Duende.IdentityServer.Models.Client client)
    {
        return client.IsUdapClient();
    }
}
