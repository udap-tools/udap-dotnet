#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using System.Text.Json;
using Duende.IdentityServer.Validation;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Udap.Model;
using Udap.Model.UdapAuthenticationExtensions;
using Udap.Server.Configuration;
using Udap.Server.Storage;
using Udap.Server.Storage.Stores;

namespace Udap.Server.Validation.Default;

/// <summary>
/// Custom token request validator that enforces UDAP authorization extension
/// requirements (e.g., hl7-b2b, hl7-b2b-user) for UDAP clients.
/// Profile-specific extensions (e.g., tefca_ias) are supported via
/// <see cref="IAuthorizationExtensionDeserializer"/> registrations.
/// Runs after client authentication succeeds, returning <c>invalid_grant</c>
/// with a descriptive error when required extensions are missing or invalid.
/// </summary>
public class UdapCustomTokenRequestValidator : ICustomTokenRequestValidator
{
    private readonly IUdapAuthorizationExtensionValidator _extensionValidator;
    private readonly IEnumerable<IAuthorizationExtensionDeserializer> _customDeserializers;
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly ServerSettings _serverSettings;
    private readonly IUdapClientRegistrationStore _store;
    private readonly ILogger<UdapCustomTokenRequestValidator> _logger;

    public UdapCustomTokenRequestValidator(
        IUdapAuthorizationExtensionValidator extensionValidator,
        IEnumerable<IAuthorizationExtensionDeserializer> customDeserializers,
        IHttpContextAccessor httpContextAccessor,
        ServerSettings serverSettings,
        IUdapClientRegistrationStore store,
        ILogger<UdapCustomTokenRequestValidator> logger)
    {
        _extensionValidator = extensionValidator;
        _customDeserializers = customDeserializers;
        _httpContextAccessor = httpContextAccessor;
        _serverSettings = serverSettings;
        _store = store;
        _logger = logger;
    }

    public async Task ValidateAsync(CustomTokenRequestValidationContext context, CancellationToken ct)
    {
        var request = context.Result?.ValidatedRequest;

        if (request == null || !IsUdapClient(request))
        {
            return;
        }

        await AddCommunityClaimAsync(request);

        var clientAssertion = request.Secret?.Credential as string;
        if (clientAssertion == null)
        {
            return;
        }

        var tokenHandler = new JsonWebTokenHandler();
        JsonWebToken jwtToken;

        try
        {
            jwtToken = tokenHandler.ReadJsonWebToken(clientAssertion);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Could not read client assertion JWT for extension validation");
            return;
        }

        Dictionary<string, object>? extensions = null;

        if (jwtToken.TryGetPayloadValue<JsonElement>(UdapConstants.JwtClaimTypes.Extensions, out var extensionsElement)
            && extensionsElement.ValueKind == JsonValueKind.Object)
        {
            extensions = PayloadSerializer.Deserialize(extensionsElement, _customDeserializers);
        }

        // After a Pushed Authorization Request (RFC 9126) the Authorization Extension Objects were sent, and
        // validated, at the PAR endpoint. They apply to this token request, and the client must not send them
        // again in this Authentication Token.
        if (request.AuthorizationCode?.Properties != null
            && request.AuthorizationCode.Properties.TryGetValue(Constants.PushedAuthorization.ExtensionsParameter, out var pushedExtensionsJson))
        {
            if (extensions is { Count: > 0 })
            {
                _logger.LogError(
                    "client_id {ClientId} sent authorization extension objects at the token endpoint after a pushed authorization request",
                    request.ClientId);

                context.Result = new TokenRequestValidationResult(
                    request,
                    "invalid_request",
                    "Authorization extension objects were sent with the pushed authorization request and must not be sent again in the token request");

                return;
            }

            extensions = ReadPushedExtensions(pushedExtensionsJson);
        }

        var communityId = request.Client.ClientSecrets
            .FirstOrDefault(s => s.Type == UdapServerConstants.SecretTypes.UDAP_COMMUNITY)
            ?.Value;

        var sanUri = request.Client.ClientSecrets
            .FirstOrDefault(s => s.Type == UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME)
            ?.Value;

        var extensionContext = new UdapAuthorizationExtensionValidationContext
        {
            ClientAssertionToken = jwtToken,
            ClientId = request.ClientId ?? string.Empty,
            Extensions = extensions,
            CommunityId = communityId,
            GrantType = request.GrantType,
            SanUri = sanUri,
            RequestedScopes = GetRequestedScopes(request)
        };

        var result = await _extensionValidator.ValidateAsync(extensionContext);

        if (!result.IsValid)
        {
            _logger.LogError(
                "Authorization extension validation failed for client_id {ClientId}: {Error}",
                request.ClientId, result.ErrorDescription);

            if (result.ErrorExtensions != null && _httpContextAccessor.HttpContext != null)
            {
                _httpContextAccessor.HttpContext.Items[UdapServerConstants.HttpContextItems.UdapErrorExtensions] =
                    result.ErrorExtensions;
            }

            context.Result = new TokenRequestValidationResult(
                request,
                result.Error ?? "invalid_grant",
                result.ErrorDescription);

            return;
        }

        AddPurposeOfUseClaims(request, extensions);
    }

    /// <summary>
    /// When <see cref="ServerSettings.IncludePurposeOfUseClaims"/> is enabled, copies the
    /// purpose-of-use codes declared by the (already validated) authorization extensions into
    /// the access token as a repeated <c>purpose_of_use</c> claim, one claim per distinct code,
    /// value verbatim. For <c>hl7-b2b</c> the <c>organization_id</c> and <c>organization_name</c>
    /// travel too. Resource servers need this to enforce purpose of use per request and to
    /// propagate it downstream; without it the declaration is validated here and then lost.
    /// </summary>
    private void AddPurposeOfUseClaims(ValidatedTokenRequest request, Dictionary<string, object>? extensions)
    {
        if (!_serverSettings.IncludePurposeOfUseClaims || extensions == null || extensions.Count == 0)
        {
            return;
        }

        var codes = new List<string>();
        var organizationClaims = new List<Claim>();

        foreach (var (key, value) in extensions)
        {
            if (value is not IAuthorizationExtensionObject extensionObject)
            {
                continue;
            }

            foreach (var code in extensionObject.GetPurposeOfUse() ?? Array.Empty<string>())
            {
                if (!string.IsNullOrWhiteSpace(code) && !codes.Contains(code, StringComparer.Ordinal))
                {
                    codes.Add(code);
                }
            }

            if (key == UdapConstants.UdapAuthorizationExtensions.Hl7B2B && value is HL7B2BAuthorizationExtension b2b)
            {
                if (!string.IsNullOrWhiteSpace(b2b.OrganizationId))
                {
                    organizationClaims.Add(new Claim(UdapConstants.JwtClaimTypes.OrganizationId, b2b.OrganizationId));
                }

                if (!string.IsNullOrWhiteSpace(b2b.OrganizationName))
                {
                    organizationClaims.Add(new Claim(UdapConstants.JwtClaimTypes.OrganizationName, b2b.OrganizationName));
                }
            }
        }

        if (codes.Count == 0 && organizationClaims.Count == 0)
        {
            return;
        }

        EnsureBareClientClaims(request);

        foreach (var code in codes)
        {
            request.ClientClaims.Add(new Claim(UdapConstants.JwtClaimTypes.PurposeOfUse, code));
        }

        foreach (var claim in organizationClaims)
        {
            request.ClientClaims.Add(claim);
        }

        _logger.LogDebug(
            "Added purpose_of_use claims {Codes} for client_id {ClientId}",
            string.Join(" ", codes), request.ClientId);
    }

    /// <summary>
    /// Emit client claims without the default "client_" prefix so they appear under their own
    /// names (<c>udap_community</c>, <c>purpose_of_use</c>, ...). UDAP-registered clients carry no
    /// other client claims, so clearing the per-request prefix is safe and does not persist.
    /// AlwaysSendClientClaims is required so the claims are emitted on the authorization_code
    /// flow too (Duende only sends client claims on the client_credentials flow by default).
    /// </summary>
    private static void EnsureBareClientClaims(ValidatedTokenRequest request)
    {
        request.Client.ClientClaimsPrefix = string.Empty;
        request.Client.AlwaysSendClientClaims = true;
    }

    /// <summary>
    /// When <see cref="ServerSettings.IncludeCommunityClaim"/> is enabled, adds a
    /// <c>udap_community</c> claim to the access token. The value is resolved from the
    /// client's stored community id so a later community rename is reflected automatically.
    /// </summary>
    private async Task AddCommunityClaimAsync(ValidatedTokenRequest request)
    {
        if (!_serverSettings.IncludeCommunityClaim)
        {
            return;
        }

        var communityId = request.Client.ClientSecrets
            .FirstOrDefault(s => s.Type == UdapServerConstants.SecretTypes.UDAP_COMMUNITY)
            ?.Value;

        if (string.IsNullOrEmpty(communityId))
        {
            return;
        }

        var communityName = await _store.GetCommunityName(communityId);

        if (string.IsNullOrEmpty(communityName))
        {
            return;
        }

        EnsureBareClientClaims(request);
        request.ClientClaims.Add(new Claim(UdapConstants.JwtClaimTypes.UdapCommunity, communityName));
    }

    /// <summary>
    /// The raw scope values of the token request. <c>ValidatedResources</c> covers every grant
    /// type (for <c>authorization_code</c> it carries the scopes bound to the code);
    /// <c>RequestedScopes</c> is the fallback.
    /// </summary>
    private static IReadOnlyCollection<string>? GetRequestedScopes(ValidatedTokenRequest request)
    {
        var scopes = request.ValidatedResources?.RawScopeValues ?? request.RequestedScopes;
        return scopes?.ToList();
    }

    private Dictionary<string, object>? ReadPushedExtensions(string json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);

            if (document.RootElement.ValueKind != JsonValueKind.Object || !document.RootElement.EnumerateObject().Any())
            {
                return null;
            }

            return PayloadSerializer.Deserialize(document.RootElement.Clone(), _customDeserializers);
        }
        catch (JsonException ex)
        {
            _logger.LogError(ex, "Could not read the authorization extension objects stored with the pushed authorization request");
            return null;
        }
    }

    private static bool IsUdapClient(ValidatedTokenRequest request)
    {
        return request.Client.ClientSecrets
            .Any(s => s.Type == UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME);
    }
}
