#region (c) 2022 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityServer;
using Duende.IdentityServer.Configuration;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Services;
using Duende.IdentityServer.Validation;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Udap.Common.Certificates;
using Udap.Common.Extensions;
using Udap.Model;
using Udap.Model.Statement;
using Udap.Server.Configuration;
using Udap.Server.Extensions;
using Udap.Server.Registration;
using Udap.Server.Storage;
using Udap.Server.Storage.Extensions;
using Udap.Server.Storage.Stores;
using Udap.Util.Extensions;

namespace Udap.Server.Validation.Default;

/// <summary>
/// Validates a secret based on UDAP.  <a href="Udap.org"/>
/// </summary>
public class UdapJwtSecretValidator : ISecretValidator
{
    private readonly IIssuerNameService _issuerNameService;
    private readonly IReplayCache _replayCache;
    private readonly IServerUrls _urls;
    private readonly IdentityServerOptions _options;
    private readonly TrustChainValidator _trustChainValidator;
    private readonly IUdapClientRegistrationStore _clientStore;
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly ServerSettings _serverSettings;
    private readonly ILogger _logger;
    private readonly IEnumerable<ICommunityX5cPolicy> _x5cPolicies = [];

    private const string Purpose = nameof(UdapJwtSecretValidator);
    private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    public UdapJwtSecretValidator(
        IIssuerNameService issuerNameService,
        IReplayCache replayCache,
        IServerUrls urls,
        IdentityServerOptions options,
        TrustChainValidator trustChainValidator,
        IUdapClientRegistrationStore clientStore,
        IHttpContextAccessor httpContextAccessor,
        ServerSettings serverSettings,
        ILogger<UdapJwtSecretValidator> logger,
        IEnumerable<ICommunityX5cPolicy> x5cPolicies)
        : this(issuerNameService, replayCache, urls, options, trustChainValidator, clientStore, httpContextAccessor, serverSettings, logger)
    {
        _x5cPolicies = x5cPolicies;
    }

    public UdapJwtSecretValidator(
        IIssuerNameService issuerNameService,
        IReplayCache replayCache,
        IServerUrls urls,
        IdentityServerOptions options,
        TrustChainValidator trustChainValidator,
        IUdapClientRegistrationStore clientStore,
        IHttpContextAccessor httpContextAccessor,
        ServerSettings serverSettings,
        ILogger<UdapJwtSecretValidator> logger)
    {
        _issuerNameService = issuerNameService;
        _replayCache = replayCache;
        _urls = urls;
        _options = options;
        _trustChainValidator = trustChainValidator;
        _clientStore = clientStore;
        _httpContextAccessor = httpContextAccessor;
        _serverSettings = serverSettings;

        _logger = logger;
    }
    
    /// <summary>Validates a secret</summary>
    /// <param name="secrets">The stored secrets.</param>
    /// <param name="parsedSecret">The received secret.</param>
    /// <param name="ct">The cancellation token.</param>
    /// <returns>A validation result</returns>
    public async Task<SecretValidationResult> ValidateAsync(IEnumerable<Secret> secrets, ParsedSecret parsedSecret, CancellationToken ct)
    {
        var fail = new SecretValidationResult { Success = false };
        var success = new SecretValidationResult { Success = true };
        
        // Never the credential itself: it is the client assertion.
        _logger.LogDebug("Parsed secret of type {SecretType} for client_id: {ClientId}", parsedSecret.Type, parsedSecret.Id);

        if (parsedSecret.Type != IdentityServerConstants.ParsedSecretTypes.JwtBearer)
        {
            return fail;
        }

        if (parsedSecret.Credential is not string clientAssertion)
        {
            _logger.LogError("ParsedSecret.Credential is not a string.");
            return fail;
        }

        // Without an x5c header this is not a UDAP client assertion (e.g. private_key_jwt against a
        // registered JWKS). Decline quietly so the next secret validator decides: recording an error
        // description here would leave it on the request, where the token response middleware would
        // attach it to an unrelated error once another validator has authenticated the client.
        if (!HasX5cHeader(clientAssertion))
        {
            _logger.LogDebug("Client assertion for client_id {ClientId} has no x5c header; not a UDAP client assertion", parsedSecret.Id);
            return fail;
        }

        var tokenHandler = new JsonWebTokenHandler() { MaximumTokenSizeInBytes = _options.InputLengthRestrictions.Jwt };
        var exactUriComparison = _serverSettings.SsraaVersion.RequiresExactUriComparison();
        var isPushedAuthorizationRequest = AdvertisedEndpointUris.IsPushedAuthorizationRequest(_httpContextAccessor.HttpContext);

        var tokenValidationParameters = new TokenValidationParameters
        {
            IssuerSigningKeys = parsedSecret.GetUdapKeys(),
            ValidateIssuerSigningKey = true,

            ValidIssuer = parsedSecret.Id,
            ValidateIssuer = true,

            ValidateAudience = true,
            // Audiences are compared ordinally. SSRAA 2.0 and later also forbid ignoring a trailing slash, and
            // accept the token endpoint as the server advertises it as well as the request URL (reverse proxies).
            // At the PAR endpoint (RFC 9126) the server's base URL, token endpoint and PAR endpoint are all accepted.
            ValidAudiences = exactUriComparison || isPushedAuthorizationRequest
                ? AdvertisedEndpointUris.ResolveForClientAuthentication(
                    _httpContextAccessor.HttpContext,
                    isPushedAuthorizationRequest ? await _issuerNameService.GetCurrentAsync(ct) : null)
                : [_httpContextAccessor.HttpContext?.Request.GetDisplayUrl() ?? string.Empty],
            IgnoreTrailingSlashWhenValidatingAudience = !exactUriComparison,

            RequireSignedTokens = true,
            RequireExpirationTime = true,
            
            ValidAlgorithms =
            [
                UdapConstants.SupportedAlgorithm.RS256, UdapConstants.SupportedAlgorithm.RS384,
                UdapConstants.SupportedAlgorithm.ES256, UdapConstants.SupportedAlgorithm.ES384,
                // Only an ML-DSA key can produce these, and only a client whose certificate chains to one of
                // the community's anchors gets this far.
                UdapConstants.SupportedAlgorithm.MLDSA44, UdapConstants.SupportedAlgorithm.MLDSA65,
                UdapConstants.SupportedAlgorithm.MLDSA87
            ],

            ClockSkew = ClockSkew,

            ValidateSignatureLast = true
        };
        
        var result = await tokenHandler.ValidateTokenAsync(clientAssertion, tokenValidationParameters);
        
        if (!result.IsValid)
        {
            _logger.LogError(result.Exception, "JWT token validation error for client_id: {ClientId}", parsedSecret.Id);

            var jsonWebToken = tokenHandler.ReadJsonWebToken(clientAssertion);

            if (!jsonWebToken!.TryGetHeaderValue(JwtHeaderParameterNames.Alg, out string _))
            {
                _logger.LogError("Missing jwt alg claim in header for client_id: {ClientId}", parsedSecret.Id);
            }

            if (!jsonWebToken.TryGetHeaderValue(JwtHeaderParameterNames.X5c, out string _))
            {
                _logger.LogError("Missing jwt x5c claim in header for client_id: {ClientId}", parsedSecret.Id);
            }

            SetErrorDescription("Client assertion JWT validation failed");
            return fail;
        }

        var jwtToken = (JsonWebToken)result.SecurityToken;

        if (jwtToken.Subject != jwtToken.Issuer)
        {
            _logger.LogError("Both 'sub' and 'iss' in the client assertion token must have a value of client_id.");
            SetErrorDescription("Both 'sub' and 'iss' in the client assertion token must have a value of client_id");
            return fail;
        }

        var exp = jwtToken.ValidTo;
        if (exp == DateTime.MinValue)
        {
            _logger.LogError("exp is missing.");
            SetErrorDescription("exp claim is missing from client assertion");
            return fail;
        }

        // UDAP JWT-Based Client Authentication section 6.3: a maximum AnT lifetime of 5 minutes is RECOMMENDED.
        // TokenValidationParameters only checks that exp has not already passed, so bound exp against iat here.
        // UDAP JWT-Based Client Authentication section 4 lists iat as an AnT claim and 6.3 has the AS validate it;
        // without it the lifetime bound below could not be applied.
        var iat = jwtToken.IssuedAt;
        if (iat == DateTime.MinValue)
        {
            _logger.LogError("iat is missing.");
            SetErrorDescription("iat claim is missing from client assertion");
            return fail;
        }

        // The lifetime bound below is measured from iat, so an iat in the future would let exp sit
        // arbitrarily far out. Allow the same clock skew the token handler allows for exp and nbf.
        if (iat > DateTime.UtcNow.Add(ClockSkew))
        {
            _logger.LogError("Client assertion iat is in the future for client_id: {ClientId}. iat={Iat:O}",
                parsedSecret.Id, iat);
            SetErrorDescription("Client assertion iat is in the future");
            return fail;
        }

        if (_serverSettings.ClientAssertionMaxLifetimeSeconds > 0
            && exp > iat.AddSeconds(_serverSettings.ClientAssertionMaxLifetimeSeconds))
        {
            _logger.LogError("Client assertion exp exceeds the maximum lifetime of {MaxLifetimeSeconds} seconds from iat for client_id: {ClientId}. iat={Iat:O} exp={Exp:O}",
                _serverSettings.ClientAssertionMaxLifetimeSeconds, parsedSecret.Id, iat, exp);
            SetErrorDescription($"Client assertion exp exceeds the maximum lifetime of {_serverSettings.ClientAssertionMaxLifetimeSeconds} seconds from iat");
            return fail;
        }

        var jti = jwtToken.Id;
        if (jti.IsMissing())
        {
            _logger.LogError("jti is missing.");
            SetErrorDescription("jti claim is missing from client assertion");
            return fail;
        }

        // Check-then-add: concurrent requests carrying the same assertion would otherwise both pass.
        using (await StripedAsyncLock.AcquireAsync($"{Purpose}|{jti}", ct))
        {
            if (await _replayCache.ExistsAsync(Purpose, jti, ct))
            {
                _logger.LogError("jti is found in replay cache. Possible replay attack.");
                SetErrorDescription("jti is found in replay cache. Possible replay attack");
                return fail;
            }

            await _replayCache.AddAsync(Purpose, jti, exp.Add(ClockSkew), ct);
        }

        var udapSecret = parsedSecret.ToModel();
        var endCertificate = udapSecret.GetUdapEndCert();

        if (endCertificate == null)
        {
            _logger.LogError("Client assertion x5c header does not contain a certificate for client_id: {ClientId}", parsedSecret.Id);
            SetErrorDescription("Client assertion x5c header does not contain a certificate");
            return fail;
        }

        // Give a precise reason before chain building would otherwise report a generic failure.
        var now = DateTime.UtcNow;
        if (endCertificate.NotAfter.ToUniversalTime() < now || endCertificate.NotBefore.ToUniversalTime() > now)
        {
            _logger.LogError(
                "Client certificate is outside its validity period (NotBefore: {NotBefore:u}, NotAfter: {NotAfter:u}) for client_id: {ClientId}",
                endCertificate.NotBefore.ToUniversalTime(), endCertificate.NotAfter.ToUniversalTime(), parsedSecret.Id);
            SetErrorDescription(
                $"Client certificate is outside its validity period (NotBefore: {endCertificate.NotBefore.ToUniversalTime():u}, " +
                $"NotAfter: {endCertificate.NotAfter.ToUniversalTime():u}). Register again with a current certificate");
            return fail;
        }

        // Duende hands this validator only the client's non-expired secrets, and not the client. The
        // registration (issuer, community, current certificate thumbprint) is read from the store instead,
        // so it does not disappear when a secret expires.
        UdapClientRegistration? registration;
        IList<X509Certificate2>? certChainList = null;

        try
        {
            registration = await ResolveRegistrationAsync(parsedSecret.Id, secrets, ct);

            if (registration is { Issuer: not null, CommunityId: not null })
            {
                // Anchors and intermediates of the client's own community only, and only enabled ones.
                certChainList = (await _clientStore.GetCommunityCertificates(registration.CommunityId.Value, ct))?.ToList();
            }
        }
        catch (Exception e)
        {
            _logger.LogError(e, "Could not resolve the registration of client_id: {ClientId}", parsedSecret.Id);
            SetErrorDescription("Could not resolve client registration");
            return fail;
        }

        if (registration == null || certChainList == null || certChainList.Count == 0)
        {
            var description = DescribeMissingTrustAnchors(registration);
            _logger.LogError("{Description} for client_id: {ClientId}", description, parsedSecret.Id);
            SetErrorDescription(description);
            return fail;
        }

        // The certificate must be this client's: UDAP JWT-Based Client Authentication section 6.3 requires
        // a uniformResourceIdentifier SAN equal to the issuer the client registered with. A certificate that
        // only chains to the same community belongs to some other client.
        var registeredIssuer = registration.Issuer;

        if (registeredIssuer == null || !endCertificate.HasUriSubjectAltName(registeredIssuer))
        {
            _logger.LogError(
                "Client certificate URI SANs [{CertificateSans}] do not include the registered issuer {RegisteredIssuer} for client_id: {ClientId}",
                string.Join(", ", endCertificate.GetSubjectAltNames(n => n.TagNo == (int)X509Extensions.GeneralNameType.URI).Select(san => san.Item2)),
                registeredIssuer, parsedSecret.Id);
            SetErrorDescription("Client certificate does not match the certificate the client registered with");
            return fail;
        }

        // Communities an ICommunityX5cPolicy claims build the chain from the x5c intermediates and the
        // community's configured intermediates only, never from AIA, and x5c must carry the issuing intermediate.
        var communityName = await GetCommunityNameAsync(registration, ct);

        // With an x5c policy registered, a client whose community cannot be resolved might belong to a policy
        // community, so it is rejected rather than validated without the policy. Servers without a policy skip this.
        if (_x5cPolicies.Any() && string.IsNullOrEmpty(communityName))
        {
            _logger.LogError(
                "Cannot resolve the community of client_id: {ClientId} from its registration; rejecting the client assertion because a community x5c policy is configured",
                parsedSecret.Id);
            SetErrorDescription("The client's community cannot be determined from its registration. Register again");
            return fail;
        }

        var issuingIntermediateRequired = X5cIssuingIntermediate.IsRequired(_x5cPolicies, communityName);
        var intermediates = new X509Certificate2Collection(certChainList.ToArray());
        List<string>? x5c = null;

        if (issuingIntermediateRequired)
        {
            jwtToken.TryGetHeaderValue(JwtHeaderParameterNames.X5c, out x5c);
            var x5cIntermediates = X5cIssuingIntermediate.ReadIntermediates(x5c);

            if (X5cChain.FindIssuer(endCertificate, x5cIntermediates) == null)
            {
                return FailMissingIssuingIntermediate(parsedSecret.Id, communityName, fail);
            }

            intermediates.AddRange(x5cIntermediates);
        }

        //
        // PKI chain validation, including CRL checking
        //
        var chainValidationResult = await _trustChainValidator.IsTrustedCertificateAsync(
            parsedSecret.Id,
            endCertificate,
            intermediates,
            new X509Certificate2Collection(certChainList.ToRootCertArray()),
            anchors: null,
            communityName: await ResolveCommunityNameForChainPolicyAsync(registration, ct),
            allowAiaDownload: !issuingIntermediateRequired,
            ct);

        if (!chainValidationResult.IsValid)
        {
            SetErrorDescription("Certificate chain validation failed");
            return fail;
        }

        if (issuingIntermediateRequired && !X5cIssuingIntermediate.IsPresent(x5c, chainValidationResult))
        {
            return FailMissingIssuingIntermediate(parsedSecret.Id, communityName, fail);
        }

        // Only now, with every check passed, is the certificate recorded as the client's.
        await RecordCertificateAsync(registration, endCertificate, ct);
        await RecordUseAsync(registration.ClientId, ct);

        return success;
    }

    /// <summary>
    /// Reads the client's registration from the store, which also sees expired secrets.
    /// </summary>
    private async Task<UdapClientRegistration?> ResolveRegistrationAsync(string clientId, IEnumerable<Secret> secrets, CancellationToken ct)
    {
        var registration = await _clientStore.GetUdapRegistration(clientId, ct);

        if (registration is { Issuer: not null, CommunityId: not null })
        {
            return registration;
        }

        // Legacy fallback, remove with the legacy secret types: a store that cannot read the client back
        // still has its issuer and community in the secrets Duende passed, while those have not expired.
        var fromSecrets = new Duende.IdentityServer.Models.Client { ClientId = clientId, ClientSecrets = secrets.ToList() }.ToUdapRegistration();

        return fromSecrets is { Issuer: not null, CommunityId: not null } ? fromSecrets : registration;
    }

    /// <summary>
    /// Records a fully validated certificate as the client's current one when it is not already: the client
    /// renewed its certificate, its thumbprint secret is missing or expired, or the client is still stored in
    /// the legacy layout. Authentication has succeeded by now, so a store failure is logged, not returned.
    /// </summary>
    private async Task RecordCertificateAsync(UdapClientRegistration registration, X509Certificate2 certificate, CancellationToken ct)
    {
        var isCurrent = !registration.IsLegacyLayout
                        && string.Equals(registration.CertificateThumbprint, certificate.GetUdapThumbprint(), StringComparison.OrdinalIgnoreCase)
                        && registration.CertificateExpiration > DateTime.UtcNow;

        if (isCurrent)
        {
            return;
        }

        try
        {
            if (await _clientStore.RecordClientCertificate(registration.ClientId, certificate, registration.CommunityId, ct))
            {
                _logger.LogInformation(
                    "Recorded certificate {Thumbprint} as the current certificate of client_id: {ClientId}",
                    certificate.GetUdapThumbprint(), registration.ClientId);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Could not record the certificate of client_id: {ClientId}", registration.ClientId);
        }
    }

    /// <summary>
    /// Notes that the client authenticated. Authentication has succeeded by now, so a store failure is logged,
    /// not returned.
    /// </summary>
    private async Task RecordUseAsync(string clientId, CancellationToken ct)
    {
        try
        {
            await _clientStore.RecordClientUse(clientId, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Could not record the use of client_id: {ClientId}", clientId);
        }
    }

    private SecretValidationResult FailMissingIssuingIntermediate(string clientId, string? communityName, SecretValidationResult fail)
    {
        _logger.LogError(
            "Client assertion x5c header does not contain the intermediate that issued the client certificate for client_id: {ClientId} in community {Community}",
            clientId, communityName);
        SetErrorDescription("Client assertion x5c must contain the client certificate followed by the intermediate that issued it");
        return fail;
    }

    private async Task<string?> GetCommunityNameAsync(UdapClientRegistration registration, CancellationToken ct)
    {
        if (!_x5cPolicies.Any())
        {
            return null;
        }

        var communityId = registration.CommunityId?.ToString();

        if (string.IsNullOrEmpty(communityId))
        {
            return null;
        }

        try
        {
            return await _clientStore.GetCommunityName(communityId, ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not resolve the community name of community id {CommunityId} for client_id: {ClientId}", communityId, registration.ClientId);
            return null;
        }
    }

    /// <summary>
    /// Resolves the client's community name so a per-community chain-length limit can be applied.
    /// The lookup is skipped when no community has its own limit.
    /// </summary>
    private async Task<string?> ResolveCommunityNameForChainPolicyAsync(UdapClientRegistration registration, CancellationToken ct)
    {
        if (_trustChainValidator.Options?.HasCommunityLimits != true)
        {
            return null;
        }

        var communityId = registration.CommunityId?.ToString();

        if (string.IsNullOrEmpty(communityId))
        {
            return null;
        }

        return await _clientStore.GetCommunityName(communityId, ct);
    }

    /// <summary>
    /// Explains why no trust anchors could be resolved, so the client can act on the error_description.
    /// </summary>
    private static string DescribeMissingTrustAnchors(UdapClientRegistration? registration)
    {
        if (registration?.Issuer == null || registration.CommunityId == null)
        {
            return "Client registration has no UDAP issuer and community. " +
                   "Cancel the registration and register again with the current client certificate";
        }

        return $"No trust anchors are configured for the client's community (community id {registration.CommunityId}). " +
               "Contact the authorization server administrator";
    }

    // Reads the JOSE header directly so a header the token handler cannot parse, or an x5c of any JSON
    // shape, never throws here; the full validation below reports anything malformed.
    private static bool HasX5cHeader(string clientAssertion)
    {
        var dot = clientAssertion.IndexOf('.');
        if (dot <= 0)
        {
            return false;
        }

        try
        {
            var header = Base64UrlEncoder.DecodeBytes(clientAssertion[..dot]);
            using var doc = JsonDocument.Parse(header);
            return doc.RootElement.ValueKind == JsonValueKind.Object
                   && doc.RootElement.TryGetProperty(JwtHeaderParameterNames.X5c, out _);
        }
        catch (Exception)
        {
            return false;
        }
    }

    private void SetErrorDescription(string description)
    {
        var httpContext = _httpContextAccessor.HttpContext;
        if (httpContext != null)
        {
            httpContext.Items[UdapServerConstants.HttpContextItems.UdapErrorDescription] = description;
        }
    }
}