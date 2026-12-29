#region (c) 2022 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

// Copyright (c) Duende Software. All rights reserved.
// See LICENSE in the project root for license information.

//
// Most of this file is copied from Duende's Identity Server dom/dcr-proc branch
//
//

using Duende.IdentityModel;
using Duende.IdentityServer.Services;
using Duende.IdentityServer.Stores;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.WebUtilities; // added
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Net.Mime;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Udap.Common;
using Udap.Common.Certificates;
using Udap.Common.Extensions;
using Udap.Common.Models;
using Udap.Model;
using Udap.Model.Registration;
using Udap.Server.Configuration;
using Udap.Server.Validation;
using Udap.Util.Extensions;
using Udap.Model.Statement;

namespace Udap.Server.Registration;

/// <summary>
/// UDAP Validator
/// </summary>
public class UdapDynamicClientRegistrationValidator : IUdapDynamicClientRegistrationValidator
{
    private readonly TrustChainValidator _trustChainValidator;
    private readonly HttpClient _httpClient;
    private readonly IReplayCache _replayCache;
    private readonly ILogger _logger;
    private readonly ServerSettings _serverSettings;
    private readonly IHttpContextAccessor _httpContextAccessor;
    private readonly IScopeExpander _scopeExpander;
    private readonly IResourceStore _resourceStore;
    private readonly IEnumerable<ICommunityX5cPolicy> _x5cPolicies = [];

    private const string Purpose = nameof(UdapDynamicClientRegistrationValidator);

    /// <summary>
    /// Name of the HttpClient that fetches registration logos. Its handler refuses non-public addresses unless
    /// <see cref="OutboundConnectionOptions"/> allows them.
    /// </summary>
    public const string LogoHttpClientName = "Udap.Registration.Logo";

    private const int MaxLogoRedirects = 3;
    private static readonly TimeSpan LogoFetchTimeout = TimeSpan.FromSeconds(10);

    public UdapDynamicClientRegistrationValidator(
        TrustChainValidator trustChainValidator,
        HttpClient httpClient,
        IReplayCache replayCache,
        ServerSettings serverSettings,
        IHttpContextAccessor httpContextAccessor,
        IScopeExpander scopeExpander,
        IResourceStore resourceStore, //TODO use CachingResourceStore
        ILogger<UdapDynamicClientRegistrationValidator> logger,
        IEnumerable<ICommunityX5cPolicy> x5cPolicies)
        : this(trustChainValidator, httpClient, replayCache, serverSettings, httpContextAccessor, scopeExpander, resourceStore, logger)
    {
        _x5cPolicies = x5cPolicies;
    }

    public UdapDynamicClientRegistrationValidator(
        TrustChainValidator trustChainValidator,
        HttpClient httpClient,
        IReplayCache replayCache,
        ServerSettings serverSettings,
        IHttpContextAccessor httpContextAccessor,
        IScopeExpander scopeExpander,
        IResourceStore resourceStore, //TODO use CachingResourceStore
        ILogger<UdapDynamicClientRegistrationValidator> logger)
    {
        _trustChainValidator = trustChainValidator;
        _httpClient = httpClient;
        _replayCache = replayCache;
        _serverSettings = serverSettings;
        _httpContextAccessor = httpContextAccessor;
        _scopeExpander = scopeExpander;
        _resourceStore = resourceStore;
        _logger = logger;
    }

    /// <inheritdoc />
    public async Task<UdapDynamicClientRegistrationValidationResult> ValidateAsync(
        UdapDynamicClientRegistrationContext context,
        X509Certificate2Collection? intermediateCertificates,
        X509Certificate2Collection anchorCertificates,
        IEnumerable<Anchor>? anchors
        )
    {
        using var activity = Tracing.ValidationActivitySource.StartActivity();

        var request = context.Request;

        //////////////////////////////
        // validate udap version
        //////////////////////////////
        // The UDAP base protocol (udap.org) is at version 1. Both SSRAA STU 1.1 and STU 2.0
        // profile UDAP v1, so this field is always "1". Which SSRAA IG version the server
        // enforces is a server-side policy (SsraaVersion in ServerSettings).
        if (string.IsNullOrEmpty(request.Udap))
        {
            _logger.LogWarning("{Error}::{Description}",
                UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                UdapDynamicClientRegistrationErrorDescriptions.MissingUdapVersion);

            return new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                UdapDynamicClientRegistrationErrorDescriptions.MissingUdapVersion);
        }

        if (request.Udap != UdapConstants.UdapVersionsSupportedValue)
        {
            var errorDescription = string.Format(
                UdapDynamicClientRegistrationErrorDescriptions.UnsupportedUdapVersion,
                UdapConstants.UdapVersionsSupportedValue);

            _logger.LogWarning("{Error}::{Description}",
                UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                errorDescription);

            return new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                errorDescription);
        }

        var tokenHandler = new JsonWebTokenHandler();
        var jsonWebToken = tokenHandler.ReadJsonWebToken(request.SoftwareStatement);
        var jwtHeader = JwtHeader.Base64UrlDeserialize(jsonWebToken.EncodedHeader);

        var x5cArray = Getx5c(jwtHeader);

        if (x5cArray == null)
        {
            return await Task.FromResult(
                new UdapDynamicClientRegistrationValidationResult(
                    UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                    UdapDynamicClientRegistrationErrorDescriptions.CannotFindorParseX5c));
        }

#if NET9_0_OR_GREATER
        var publicCert = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(x5cArray.First()));
#else
        var publicCert = new X509Certificate2(Convert.FromBase64String(x5cArray.First()));
#endif
        var subAltNames = publicCert.GetSubjectAltNames(n => n.TagNo == (int)X509Extensions.GeneralNameType.URI);
        TokenValidationResult? validatedToken;
        var publicKey = publicCert.PublicKey.GetRSAPublicKey();
        var mlDsaAlgorithm = MlDsaSigningAlgorithm.ForCertificate(publicCert);

        if (mlDsaAlgorithm != null)
        {
            validatedToken = await tokenHandler.ValidateTokenAsync(request.SoftwareStatement,
                new TokenValidationParameters
                {
                    RequireSignedTokens = true,
                    ValidateIssuer = true,
                    ValidateIssuerSigningKey = true,
                    ValidIssuers = subAltNames.Select(san => san.Item2).ToArray(),
                    ValidateAudience = false, // No aud for UDAP metadata
                    ValidateLifetime = true,
                    IssuerSigningKey = new X509SecurityKey(publicCert),
                    // A fixed list rather than the token's own alg header: the one algorithm this ML-DSA key signs with.
                    ValidAlgorithms = [mlDsaAlgorithm],
                });
        }
        else if (publicKey != null)
        {
            validatedToken = await tokenHandler.ValidateTokenAsync(request.SoftwareStatement,
                new TokenValidationParameters
                {
                    RequireSignedTokens = true,
                    ValidateIssuer = true,
                    // Udap section 4.3 is strict concerning the SANs being of type uniformResourceIdentifier. https://www.udap.org/udap-dynamic-client-registration.html
                    // See RFC 2459 for SAN choice semantics https://www.rfc-editor.org/rfc/rfc2459#section-4.2.1.7
                    ValidIssuers = subAltNames.Select(san => san.Item2).ToArray(),
                    //With ValidateIssuer = true issuer is validated against this list.  Docs are not clear on this, thus this example.
                    ValidateAudience = false, // No aud for UDAP metadata
                    ValidateLifetime = true,
                    IssuerSigningKey = new X509SecurityKey(publicCert),
                    // A fixed list rather than the token's own alg header: only RSA algorithms fit this key.
                    ValidAlgorithms = [UdapConstants.SupportedAlgorithm.RS256, UdapConstants.SupportedAlgorithm.RS384],
                    // AudienceValidator = (audiences, token, parameters) =>  Potential enhanced validation.  or replace inline validation code below
                }
            );
        }
        else
        {
            var ecdsaPublicKey = publicCert.PublicKey.GetECDsaPublicKey();

            validatedToken = await tokenHandler.ValidateTokenAsync(request.SoftwareStatement,
                new TokenValidationParameters
                {
                    RequireSignedTokens = true,
                    ValidateIssuer = true,
                    ValidateIssuerSigningKey = true,
                    ValidIssuers = subAltNames.Select(san => san.Item2).ToArray(),
                    ValidateAudience = false, // No aud for UDAP metadata
                    ValidateLifetime = true,
                    IssuerSigningKey = new ECDsaSecurityKey(ecdsaPublicKey),
                    // A fixed list rather than the token's own alg header: only ECDSA algorithms fit this key.
                    ValidAlgorithms = [UdapConstants.SupportedAlgorithm.ES256, UdapConstants.SupportedAlgorithm.ES384],
                });
        }

        _logger.LogDebug("Is token valid: {IsValid}", validatedToken.IsValid);

        if (!validatedToken.IsValid)
        {
            if (validatedToken.Exception.GetType() == typeof(SecurityTokenNoExpirationException))
            {
                return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                    UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                    UdapDynamicClientRegistrationErrorDescriptions.ExpMissing));
            }

            if (validatedToken.Exception.GetType() == typeof(SecurityTokenExpiredException))
            {
                return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                    UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                    $"{UdapDynamicClientRegistrationErrorDescriptions.ExpExpired}: {validatedToken.Exception.Message}"));
            }

            _logger.LogWarning(validatedToken.Exception, "Invalid software statement: {Error}", UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement);

            return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                UdapDynamicClientRegistrationErrorDescriptions.FailedTokenValidation));
        }

        var document = new UdapDynamicClientRegistrationDocument();
        document.AddClaims(jsonWebToken.Claims);

        if (_serverSettings.RegistrationJtiRequired)
        {
            var result = await ValidateJti(document, document.Expiration.GetValueOrDefault());

            if (result.IsError)
            {
                return result;
            }
        }

        if (document.Subject == null)
        {
            _logger.LogWarning("{Error}::{Description}",
                UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                UdapDynamicClientRegistrationErrorDescriptions.SubIsMissing);

            return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                UdapDynamicClientRegistrationErrorDescriptions.SubIsMissing));
        }

        if (document.Subject != document.Issuer)
        {
            _logger.LogWarning("{Error}::{Description}",
                UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                UdapDynamicClientRegistrationErrorDescriptions.SubNotEqualToIss);

            return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                UdapDynamicClientRegistrationErrorDescriptions.SubNotEqualToIss));
        }

        if (!Uri.TryCreate(document.Audience, UriKind.Absolute, out var aud))
        {
            _logger.LogWarning("{Error}::{Description}: {Aud}",
                UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                UdapDynamicClientRegistrationErrorDescriptions.InvalidAud,
                aud);

            return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                $"{UdapDynamicClientRegistrationErrorDescriptions.InvalidAud}: {aud}"));
        }

        if (!AudienceMatchesRegistrationEndpoint(document.Audience!, aud))
        {
            _logger.LogWarning("{Error}::{Description}",
                UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                UdapDynamicClientRegistrationErrorDescriptions.InvalidMatchAud);

            return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                $"{UdapDynamicClientRegistrationErrorDescriptions.InvalidMatchAud}"));
        }

        //TODO Server Config for iat window (clock skew?)
        if (document.IssuedAt == 0)
        {
            _logger.LogWarning("{Error}::{Description}",
                UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                UdapDynamicClientRegistrationErrorDescriptions.IssuedAtMissing);

            return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                UdapDynamicClientRegistrationErrorDescriptions.IssuedAtMissing));
        }

        var iat = EpochTime.DateTime(document.IssuedAt.GetValueOrDefault()).ToUniversalTime();
        //TODO Server Config for iat window (clock skew?)
        if (iat > DateTime.UtcNow.AddSeconds(5))
        {
            _logger.LogWarning("{Error}::{Description}",
                   UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                   UdapDynamicClientRegistrationErrorDescriptions.IssuedAtInFuture);

            return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                UdapDynamicClientRegistrationErrorDescriptions.IssuedAtInFuture));
        }

        // UDAP DCR section 4.3: a maximum software statement lifetime of 5 minutes is RECOMMENDED.
        // JsonWebTokenHandler only checks that exp has not already passed, so bound exp against iat here.
        if (_serverSettings.SoftwareStatementMaxLifetimeSeconds > 0)
        {
            var exp = EpochTime.DateTime(document.Expiration.GetValueOrDefault()).ToUniversalTime();

            if (exp > iat.AddSeconds(_serverSettings.SoftwareStatementMaxLifetimeSeconds))
            {
                var errorDescription = string.Format(
                    UdapDynamicClientRegistrationErrorDescriptions.ExpExceedsMaxLifetime,
                    _serverSettings.SoftwareStatementMaxLifetimeSeconds);

                _logger.LogWarning("{Error}::{Description}: iat={Iat:O} exp={Exp:O}",
                    UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                    errorDescription,
                    iat,
                    exp);

                return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                    UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                    errorDescription));
            }
        }

        if (string.IsNullOrEmpty(document.ClientName))
        {
            _logger.LogWarning("{Error}::{Description}",
                UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                UdapDynamicClientRegistrationErrorDescriptions.ClientNameMissing);

            return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                UdapDynamicClientRegistrationErrorDescriptions.ClientNameMissing));
        }

        if (string.IsNullOrEmpty(document.TokenEndpointAuthMethod))
        {
            _logger.LogWarning("{Error}::{Description}",
                UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                UdapDynamicClientRegistrationErrorDescriptions.TokenEndpointAuthMethodMissing);

            return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                UdapDynamicClientRegistrationErrorDescriptions.TokenEndpointAuthMethodMissing));
        }

        // Populate context with parsed JWT state
        context.Document = document;
        context.JsonWebToken = jsonWebToken;
        context.JwtHeader = jwtHeader;
        context.ClientCertificate = publicCert;

        _logger.LogDebug("Validating chain for client certificate {Thumbprint}", publicCert.Thumbprint);

        var (chainValidationResult, issuingIntermediateRequired) =
            await ValidateChainAsync(context, jsonWebToken, jwtHeader, intermediateCertificates, anchorCertificates, anchors);

        if (chainValidationResult == null)
        {
            _logger.LogWarning("{Error}::{Description}",
                UdapDynamicClientRegistrationErrors.UnapprovedSoftwareStatement,
                UdapDynamicClientRegistrationErrorDescriptions.UntrustedCertificate);

            var sb = new StringBuilder();
            sb.AppendLine($"Client Thumbprint: {publicCert.Thumbprint}");

            if (intermediateCertificates != null)
            {
                sb.AppendLine(
                    $"Intermediate Thumbprints: {string.Join(" | ", intermediateCertificates.Select(a => a.Thumbprint))}");

            }

            sb.AppendLine($"Anchor Certificate Thumbprints: {string.Join(" | ", anchorCertificates.Select(a => a.Thumbprint))}");
            _logger.LogWarning("{Message}", sb.ToString());

            return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.UnapprovedSoftwareStatement,
                UdapDynamicClientRegistrationErrorDescriptions.UntrustedCertificate));
        }

        _logger.LogDebug("Chain Validated");

        if (issuingIntermediateRequired &&
            !X5cIssuingIntermediate.IsPresent(Getx5c(jwtHeader), chainValidationResult))
        {
            _logger.LogWarning("{Error}::{Description} Community: {Community} Client Thumbprint: {Thumbprint}",
                UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                UdapDynamicClientRegistrationErrorDescriptions.X5cMissingIssuingIntermediate,
                chainValidationResult.CommunityName,
                publicCert.Thumbprint);

            return new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                UdapDynamicClientRegistrationErrorDescriptions.X5cMissingIssuingIntermediate);
        }

        var (org, dataHolder) = ResolveOrgAndDataHolder(_httpContextAccessor.HttpContext, aud);
        context.Organization = org;
        context.DataHolder = dataHolder;

        //////////////////////////////
        // validate grant_types
        //////////////////////////////
        if (jsonWebToken.Claims.FirstOrDefault(c => c.Type == UdapConstants.RegistrationDocumentValues.GrantTypes) == null)
        {
            //
            // The jsonWeToken.Claims will always drop an empty array.  So we can not tell the difference
            // between a Cancel Registration (empty array of grant_types) vs an invalid_client_metadata error.
            // So in this path we look at the payload for the grant_types string.
            //
            var payload = Base64UrlEncoder.Decode(jsonWebToken.EncodedPayload);

            if (payload != null)
            {
                if (!payload.Contains(UdapConstants.RegistrationDocumentValues.GrantTypes))
                {
                    _logger.LogWarning("{Error}::{Description}",
                                       UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                                       UdapDynamicClientRegistrationErrorDescriptions.GrantTypeMissing);

                    return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                        UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                        UdapDynamicClientRegistrationErrorDescriptions.GrantTypeMissing));
                }
            }
        }

        // Track recognized grant types for validation purposes (no Client mutation)
        var hasClientCredentials = document.GrantTypes != null && document.GrantTypes.Contains(OidcConstants.GrantTypes.ClientCredentials);
        var hasAuthorizationCode = document.GrantTypes != null && document.GrantTypes.Contains(OidcConstants.GrantTypes.AuthorizationCode);
        var recognizedGrantTypeCount = (hasClientCredentials ? 1 : 0) + (hasAuthorizationCode ? 1 : 0);

        // we only support the two above grant types but, an empty GrantType is an indication of a cancel registration action.
        if (recognizedGrantTypeCount == 0 &&
            document.GrantTypes != null &&
            document.GrantTypes.Count != 0)
        {
            return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                UdapDynamicClientRegistrationErrorDescriptions.UnsupportedGrantType));
        }

        //TODO: Ensure test covers this and follows Security IG: http://hl7.org/fhir/us/udap-security/b2b.html#refresh-tokens
        if (document.GrantTypes != null && document.GrantTypes.Contains(OidcConstants.GrantTypes.RefreshToken))
        {
            if (recognizedGrantTypeCount == 1 && hasClientCredentials)
            {
                return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                    UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                    UdapDynamicClientRegistrationErrorDescriptions.ClientCredentialsRefreshError));
            }
        }

        //
        // validate redirect URIs and ResponseTypes and logo_uri
        //
        if (hasAuthorizationCode)
        {
            // The logo is only fetched when it is required; otherwise nothing it could say changes the result.
            if (_serverSettings.LogoRequired)
            {
                var (successFlag, errorResult) = await ValidateLogoUri(document);

                if (!successFlag)
                {
                    return errorResult!;
                }
            }

            if (document.RedirectUris != null && document.RedirectUris.Count != 0)
            {
                foreach (var requestRedirectUri in document.RedirectUris)
                {
                    var redirectUriError = ValidateRedirectUri(requestRedirectUri);

                    if (redirectUriError != null)
                    {
                        _logger.LogWarning("{Error}: {RedirectUri}", redirectUriError, requestRedirectUri);

                        return new UdapDynamicClientRegistrationValidationResult(
                            UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                            redirectUriError);
                    }
                }
            }
            else
            {
                return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                    UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                    UdapDynamicClientRegistrationErrorDescriptions.RedirectUriRequiredForAuthCode));
            }

            // Optional. Each is held to the same rules as a redirect URI.
            if (document.PostLogoutRedirectUris != null)
            {
                foreach (var postLogoutRedirectUri in document.PostLogoutRedirectUris)
                {
                    var postLogoutRedirectUriError = ValidateRedirectUri(postLogoutRedirectUri);

                    if (postLogoutRedirectUriError != null)
                    {
                        _logger.LogWarning("post_logout_redirect_uris: {Error}: {RedirectUri}", postLogoutRedirectUriError, postLogoutRedirectUri);

                        return new UdapDynamicClientRegistrationValidationResult(
                            UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                            $"post_logout_redirect_uris: {postLogoutRedirectUriError}");
                    }
                }
            }

            if (document.ResponseTypes != null && document.ResponseTypes.Count == 0)
            {
                _logger.LogWarning($"{UdapDynamicClientRegistrationErrors.InvalidClientMetadata}::" +
                                   UdapDynamicClientRegistrationErrorDescriptions.ResponseTypesMissing);

                return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                    UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                    UdapDynamicClientRegistrationErrorDescriptions.ResponseTypesMissing));
            }
        }

        if (recognizedGrantTypeCount == 1 && hasClientCredentials)
        {
            //TODO: find the RFC reference for this rule and add a Test
            if (document.RedirectUris != null && document.RedirectUris.Count != 0)
            {
                return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                    UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                    "redirect URI not compatible with client_credentials grant type"));
            }
        }

        //////////////////////////////
        // validate scopes
        //////////////////////////////

        if (recognizedGrantTypeCount != 0 && //Cancel Registration
            string.IsNullOrEmpty(document.Scope))
        {
            return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                "scope is required"));
        }

        if (!string.IsNullOrWhiteSpace(document.Scope))
        {
            var scopes = document.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            // todo: ideally scope names get checked against configuration store?

            var resources = await _resourceStore.GetAllEnabledResourcesAsync(
                _httpContextAccessor.HttpContext?.RequestAborted ?? CancellationToken.None);
            var expandedScopes = _scopeExpander.Expand(scopes).ToList();
            var explodedScopes = _scopeExpander.WildCardExpand(expandedScopes, resources.ApiScopes.Select(a => a.Name).ToList()).ToList();
            var allowedApiScopes = resources.ApiScopes.Where(s => explodedScopes.Contains(s.Name));
            var allowedResourceScopes = resources.IdentityResources.Where(s => explodedScopes.Contains(s.Name));

            var allValidScopes = allowedApiScopes.Select(s => s.Name)
                .Concat(allowedResourceScopes.Select(s => s.Name))
                .ToHashSet();

            if (explodedScopes.All(s => !allValidScopes.Contains(s)))
            {
                return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(
                    UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                    "invalid_scope supplied"));
            }

            // Collect resolved scopes and store in context for the processor
            var resolvedScopes = new List<string>();

            foreach (var scope in allowedApiScopes)
            {
                resolvedScopes.Add(scope.Name);
            }

            foreach (var scope in allowedResourceScopes.Where(s => s.Enabled).Select(s => s.Name))
            {
                resolvedScopes.Add(scope);
            }

            context.Items["ResolvedScopes"] = (IEnumerable<string>)resolvedScopes;

            //
            // Present scopes in aggregate form
            //
            document.Scope = _scopeExpander.Aggregate(resolvedScopes).OrderBy(s => s).ToSpaceSeparatedString();
        }

        // validation successful - return document
        _logger.LogDebug("Validation success");

        return await Task.FromResult(new UdapDynamicClientRegistrationValidationResult(document));
    }

    /// <summary>
    /// SSRAA 2.0 and later: the software statement <c>aud</c> must equal the registration endpoint exactly
    /// (case-sensitive, no normalization). It is compared against each URL a client may have been told to use
    /// (see <see cref="AdvertisedEndpointUris"/>). SSRAA 1.1 keeps the lenient comparison: host, port, path and
    /// query compared case-insensitively.
    /// </summary>
    internal bool AudienceMatchesRegistrationEndpoint(string audience, Uri aud)
    {
        var httpContext = _httpContextAccessor.HttpContext!;

        if (_serverSettings.SsraaVersion.RequiresExactUriComparison())
        {
            var endpoints = AdvertisedEndpointUris.Resolve(
                httpContext,
                Constants.ProtocolRoutePaths.Register,
                Duende.IdentityModel.OidcConstants.Discovery.RegistrationEndpoint);

            if (endpoints.Contains(audience, StringComparer.Ordinal))
            {
                return true;
            }

            _logger.LogWarning(
                "Software statement aud {Aud} does not exactly match the registration endpoint ({Endpoints}); SSRAA {SsraaVersion} compares URIs as case-sensitive strings",
                audience, string.Join(", ", endpoints), _serverSettings.SsraaVersion);

            return false;
        }

        var endpoint = new Uri(httpContext.Request.GetDisplayUrl());

        return Uri.Compare(endpoint, aud,
                   UriComponents.Host | UriComponents.PathAndQuery | UriComponents.Port,
                   UriFormat.SafeUnescaped, StringComparison.OrdinalIgnoreCase) == 0;
    }

    // Extracts org/dataholder from:
    //   Query:  /connect/register?{org}={dataholder}
    // org is the parameter name; the value is any non-empty string.
    private static (string? Org, string? Holder) ResolveOrgAndDataHolder(HttpContext? http, Uri aud)
    {
        if (TryGetOrgHolderFromQuery(aud, out var org, out var holder))
        {
            return (org, holder);
        }

        if (http is not null)
        {
            var requestUri = new Uri(http.Request.GetDisplayUrl());
            if (TryGetOrgHolderFromQuery(requestUri, out org, out holder))
            {
                return (org, holder);
            }
        }

        return (null, null);
    }

    private static bool TryGetOrgHolderFromQuery(Uri uri, out string? org, out string? holder)
    {
        org = null;
        holder = null;

        if (string.IsNullOrEmpty(uri.Query))
        {
            return false;
        }

        var q = QueryHelpers.ParseQuery(uri.Query);

        // Select the first query parameter with a non-empty key and value.
        foreach (var kv in q)
        {
            var key = kv.Key;
            var value = kv.Value.FirstOrDefault();

            if (string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(value))
            {
                continue;
            }

            org = key;
            holder = value;
            return true;
        }

        return false;
    }

    /// <summary>
    /// A registered redirect URI must be an absolute https URI (SSRAA), fully specified without wildcards
    /// (UDAP Certifications and Endorsements) and without a fragment (RFC 6749 section 3.1.2).
    /// http on a loopback host is accepted only when <see cref="ServerSettings.AllowLoopbackHttpRedirectUris"/> is set.
    /// </summary>
    /// <returns>The error description, or null when the URI is acceptable.</returns>
    internal string? ValidateRedirectUri(string? redirectUri)
    {
        // A bare path is malformed: on Unix, Uri.TryCreate would otherwise accept "/path" as file:///path.
        if (string.IsNullOrWhiteSpace(redirectUri)
            || redirectUri.StartsWith('/')
            || !Uri.TryCreate(redirectUri, UriKind.Absolute, out var uri))
        {
            return UdapDynamicClientRegistrationErrorDescriptions.MalformedRedirectUri;
        }

        var isHttps = uri.Scheme == Uri.UriSchemeHttps;
        var isLoopbackHttp = uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback && _serverSettings.AllowLoopbackHttpRedirectUris;

        if (!isHttps && !isLoopbackHttp)
        {
            return UdapDynamicClientRegistrationErrorDescriptions.RedirectUriSchemeNotHttps;
        }

        if (redirectUri.Contains('#'))
        {
            return UdapDynamicClientRegistrationErrorDescriptions.RedirectUriHasFragment;
        }

        if (redirectUri.Contains('*'))
        {
            return UdapDynamicClientRegistrationErrorDescriptions.RedirectUriHasWildcard;
        }

        return null;
    }

    public async Task<(bool, UdapDynamicClientRegistrationValidationResult?)> ValidateLogoUri(UdapDynamicClientRegistrationDocument document)
    {
        UdapDynamicClientRegistrationValidationResult? errorResult;

        if (string.IsNullOrEmpty(document.LogoUri))
        {
            errorResult = new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                UdapDynamicClientRegistrationErrorDescriptions.LogoMissing);

            return (false, errorResult);
        }

        if (Uri.TryCreate(document.LogoUri, UriKind.Absolute, out var logoUri))
        {
            _logger.LogDebug("Validating logo: {LogoUri}", logoUri.OriginalString);

            // A logo URL has no business carrying credentials, and userinfo is where ';' survives unescaped.
            if (!logoUri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase) || !string.IsNullOrEmpty(logoUri.UserInfo))
            {
                errorResult = new UdapDynamicClientRegistrationValidationResult(
                    UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                    UdapDynamicClientRegistrationErrorDescriptions.LogoInvalidScheme);

                return (false, errorResult);
            }

            using var response = await GetLogoResponseAsync(logoUri);

            if (response == null || response.StatusCode != System.Net.HttpStatusCode.OK)
            {
                errorResult = new UdapDynamicClientRegistrationValidationResult(
                   UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                   UdapDynamicClientRegistrationErrorDescriptions.LogoCannotBeResolved);

                return (false, errorResult);
            }

            response.Content.Headers.TryGetValues("Content-Type", out var contentTypes);
            var contentType = contentTypes?.FirstOrDefault();

            if (contentType == null ||
                !contentType.Equals("image/png", StringComparison.OrdinalIgnoreCase) &&
                !contentType.Equals(MediaTypeNames.Image.Jpeg, StringComparison.OrdinalIgnoreCase) &&
                !contentType.Equals(MediaTypeNames.Image.Gif, StringComparison.OrdinalIgnoreCase))
            {
                errorResult = new UdapDynamicClientRegistrationValidationResult(
                    UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                    UdapDynamicClientRegistrationErrorDescriptions.LogoInvalidContentType);

                _logger.LogDebug("Logo validation failed: {LogoUri}", logoUri.OriginalString);

                return (false, errorResult);
            }
        }
        else
        {
            errorResult = new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                UdapDynamicClientRegistrationErrorDescriptions.LogoInvalidUri);

            _logger.LogDebug("Logo validation failed: {LogoUri}", document.LogoUri);

            return (false, errorResult);
        }

        _logger.LogDebug("Logo validation succeeded: {LogoUri}", logoUri.OriginalString);

        return (true, null);
    }

    /// <summary>
    /// Requests the logo and reads only the response headers, within <see cref="LogoFetchTimeout"/>.
    /// A redirect the HttpClient hands back is followed here, up to <see cref="MaxLogoRedirects"/>
    /// hops and only to https URLs. Returns null when the logo cannot be reached within those limits.
    /// </summary>
    private async Task<HttpResponseMessage?> GetLogoResponseAsync(Uri logoUri)
    {
        using var timeout = new CancellationTokenSource(LogoFetchTimeout);
        var current = logoUri;

        try
        {
            for (var hop = 0; ; hop++)
            {
                var response = await _httpClient.GetAsync(current, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
                var status = (int)response.StatusCode;

                if (status is < 300 or >= 400 || response.Headers.Location == null)
                {
                    return response;
                }

                var next = response.Headers.Location.IsAbsoluteUri
                    ? response.Headers.Location
                    : new Uri(current, response.Headers.Location);
                response.Dispose();

                if (hop >= MaxLogoRedirects || !next.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                {
                    _logger.LogDebug("Logo redirect not followed: {LogoUri}", next.OriginalString);
                    return null;
                }

                current = next;
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
        {
            _logger.LogDebug(ex, "Logo could not be fetched: {LogoUri}", current.OriginalString);
            return null;
        }
    }

    public async Task<UdapDynamicClientRegistrationValidationResult> ValidateJti(
        UdapDynamicClientRegistrationDocument document,
        long exp)
    {
        var jti = document.JwtId;


        if (jti == null || jti.IsMissing())
        {
            _logger.LogWarning("jti is missing.");
            return new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                UdapDynamicClientRegistrationErrorDescriptions.InvalidJti);

        }

        // Check-then-add: concurrent requests with the same jti would otherwise both pass.
        using var jtiLock = await StripedAsyncLock.AcquireAsync(jti,
            _httpContextAccessor.HttpContext?.RequestAborted ?? CancellationToken.None);

        if (await _replayCache.ExistsAsync(Purpose, jti,
                _httpContextAccessor.HttpContext?.RequestAborted ?? CancellationToken.None))
        {
            _logger.LogWarning("jti is found in replay cache. Possible replay attack.");

            return new UdapDynamicClientRegistrationValidationResult(
                UdapDynamicClientRegistrationErrors.InvalidClientMetadata,
                UdapDynamicClientRegistrationErrorDescriptions.Replay);
        }
        else
        {
            // The software statement is accepted until exp plus the token handler's clock skew, so the jti must be
            // remembered at least that long or the same statement could be replayed in between.
            await _replayCache.AddAsync(Purpose, jti, DateTimeOffset.FromUnixTimeSeconds(exp).Add(TokenValidationParameters.DefaultClockSkew),
                _httpContextAccessor.HttpContext?.RequestAborted ?? CancellationToken.None);
        }

        return new UdapDynamicClientRegistrationValidationResult(string.Empty);
    }

    /// <summary>
    /// Validates the trust chain of the first x5c certificate and returns the validation result when trusted, otherwise null.
    /// <para>
    /// Communities an <see cref="ICommunityX5cPolicy"/> claims are tried first: their chain is built from the other
    /// x5c entries and the configured intermediates only, with no AIA download. When that chain is trusted,
    /// <c>IssuingIntermediateRequired</c> is true and the caller checks that x5c carries the issuing intermediate.
    /// All other communities are validated as before: from the configured intermediates and AIA, never from the
    /// other x5c entries, and only against anchors that belong to at least one community the policies do not claim.
    /// </para>
    /// </summary>
    private async Task<(ChainValidationResult? Result, bool IssuingIntermediateRequired)> ValidateChainAsync(
        UdapDynamicClientRegistrationContext context,
        JsonWebToken jwtSecurityToken,
        JwtHeader jwtHeader,
        X509Certificate2Collection? intermediateCertificates,
        X509Certificate2Collection anchorCertificates,
        IEnumerable<Anchor>? anchors)
    {
        var x5cArray = Getx5c(jwtHeader);

        if (x5cArray != null)
        {
#if NET9_0_OR_GREATER
            var cert = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(x5cArray.First()));
#else
            var cert = new X509Certificate2(Convert.FromBase64String(x5cArray.First()));
#endif
            var clientName = context.Document?.ClientName ?? string.Empty;
            var anchorList = anchors?.ToList();
            var policyAnchors = anchorList?
                .Where(a => X5cIssuingIntermediate.IsRequired(_x5cPolicies, a.Community))
                .ToList() ?? [];

            ChainValidationResult? result = null;
            var issuingIntermediateRequired = false;

            if (policyAnchors.Count != 0)
            {
                var policyThumbprints = policyAnchors.Select(a => a.Thumbprint).ToHashSet(StringComparer.OrdinalIgnoreCase);
                var policyAnchorCertificates = new X509Certificate2Collection(
                    anchorCertificates.Where(c => policyThumbprints.Contains(c.Thumbprint)).ToArray());

                var policyIntermediates = X5cIssuingIntermediate.ReadIntermediates(x5cArray);
                if (intermediateCertificates != null)
                {
                    policyIntermediates.AddRange(intermediateCertificates);
                }

                if (policyAnchorCertificates.Count != 0)
                {
                    var policyResult = await _trustChainValidator.IsTrustedCertificateAsync(
                        clientName,
                        cert,
                        policyIntermediates,
                        policyAnchorCertificates,
                        policyAnchors,
                        communityName: null,
                        allowAiaDownload: false);

                    if (policyResult.IsValid)
                    {
                        result = policyResult;
                        issuingIntermediateRequired = true;
                    }
                }

                if (result == null)
                {
                    // Anchors used only by policy communities are left out, so a chain completed through AIA
                    // can never place the client in one of those communities.
                    var otherAnchors = anchorList!.Except(policyAnchors).ToList();
                    var otherThumbprints = otherAnchors.Select(a => a.Thumbprint).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    var otherAnchorCertificates = new X509Certificate2Collection(
                        anchorCertificates.Where(c => otherThumbprints.Contains(c.Thumbprint) || !policyThumbprints.Contains(c.Thumbprint)).ToArray());

                    if (otherAnchorCertificates.Count != 0)
                    {
                        result = await _trustChainValidator.IsTrustedCertificateAsync(
                            clientName,
                            cert,
                            intermediateCertificates,
                            otherAnchorCertificates,
                            otherAnchors);
                    }
                }
            }
            else
            {
                result = await _trustChainValidator.IsTrustedCertificateAsync(
                    clientName,
                    cert,
                    intermediateCertificates,
                    anchorCertificates,
                    anchors);
            }

            if (result is { IsValid: true })
            {
                if (result.ChainElements.Count == 0)
                {
                    _logger.LogError("Missing chain elements");

                    return (null, false);
                }

                // The client is stored under one community, and that community's registration and token rules
                // apply to it. An anchor configured in more than one community cannot say which one, so refuse
                // rather than pick one whose rules may be weaker.
                var matchedThumbprint = result.MatchedAnchor?.Thumbprint;
                var anchorCommunities = matchedThumbprint == null
                    ? 0
                    : (anchors ?? Enumerable.Empty<Anchor>())
                        .Where(a => string.Equals(a.Thumbprint, matchedThumbprint, StringComparison.OrdinalIgnoreCase))
                        // Stored anchors carry their community's id. In-memory anchors leave CommunityId at 0, so
                        // fall back to the community name for them. Names compare ordinally, as the community
                        // validators match them.
                        .Select(a => a.CommunityId != 0 ? $"#{a.CommunityId}" : a.Community ?? string.Empty)
                        .Distinct(StringComparer.Ordinal)
                        .Count();

                if (anchorCommunities > 1)
                {
                    _logger.LogError(
                        "Trust anchor {Thumbprint} is configured in {Count} enabled communities; registration cannot choose one. " +
                        "Give each community its own anchor, or disable the anchor in all but one.",
                        matchedThumbprint,
                        anchorCommunities);

                    return (null, false);
                }

                context.Issuer = jwtSecurityToken.Issuer;
                context.CommunityId = result.CommunityId;
                context.CommunityName = result.CommunityName;
                context.CertificateExpiration = result.ChainElements.First().Certificate.NotAfter.ToUniversalTime();

                return (result, issuingIntermediateRequired);
            }
        }

        return (null, false);
    }

    private string[]? _x5cArray;

    //Todo duplicate code
    private string[]? Getx5c(JwtHeader jwtHeader)
    {
        if (_x5cArray != null && _x5cArray.Length != 0) return _x5cArray;

        if (jwtHeader.X5c == null)
        {
            return null;
        }

        var certificates = jwtHeader["x5c"] as List<object>;

        if (certificates == null)
        {
            return null;
        }

        _x5cArray = certificates.Select(c => c.ToString()).ToArray()!;

        return _x5cArray;
    }

}
