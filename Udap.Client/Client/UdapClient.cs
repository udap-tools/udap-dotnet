#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Duende.IdentityModel.Client;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Udap.Client.Extensions;
using Udap.Client.Messages;
using Udap.Client.Configuration;
using Udap.Common.Authentication;
using Udap.Common.Certificates;
using Udap.Common.Extensions;
using Udap.Model;
using Udap.Model.Access;
using Udap.Model.Registration;
using Udap.Model.Statement;


#if NET7_0_OR_GREATER
using System.Net.Http.Headers;
#endif
// using Microsoft.AspNetCore.Authentication.OAuth;

namespace Udap.Client
{
    public class UdapClient : IUdapClient
    {
        private readonly HttpClient _httpClient;
        private readonly UdapClientDiscoveryValidator _clientDiscoveryValidator;
        private readonly UdapClientOptions _udapClientOptions;
        private DiscoveryPolicy _discoveryPolicy;
        private readonly ILogger<UdapClient> _logger;
        private readonly ICertificateDownloadCache? _certificateDownloadCache;

        public UdapClient(
            HttpClient httpClient,
            UdapClientDiscoveryValidator clientDiscoveryValidator,
            IOptionsMonitor<UdapClientOptions> udapClientOptions,
            ILogger<UdapClient> logger,
            DiscoveryPolicy? discoveryPolicy = null,
            ICertificateDownloadCache? certificateDownloadCache = null)
        {
            _httpClient = httpClient;
            _clientDiscoveryValidator = clientDiscoveryValidator;
            _clientDiscoveryValidator.TokenError += NotifyTokenError;
            _udapClientOptions = udapClientOptions.CurrentValue;
            _logger = logger;
            _discoveryPolicy = discoveryPolicy ?? DiscoveryPolicy.DefaultMetadataServerPolicy();
            _certificateDownloadCache = certificateDownloadCache;
        }

        public UdapMetadata? UdapDynamicClientRegistrationDocument { get; set; }
        public UdapMetadata? UdapServerMetadata { get; set; }

        /// <inheritdoc/>
        public ChainValidationResult? TrustChainValidationResult { get; private set; }

        /// <inheritdoc/>
        public event Action<X509Certificate2>? Untrusted
        {
            add => _clientDiscoveryValidator.Untrusted += value;
            remove => _clientDiscoveryValidator.Untrusted -= value;
        }

        /// <inheritdoc/>
        public event Action<ChainElementInfo>? Problem
        {
            add => _clientDiscoveryValidator.Problem += value;
            remove => _clientDiscoveryValidator.Problem -= value;
        }

        /// <inheritdoc/>
        public event Action<X509Certificate2, Exception>? Error
        {
            add => _clientDiscoveryValidator.Error += value;
            remove => _clientDiscoveryValidator.Error -= value;
        }

        /// <inheritdoc/>
        public event Action<string>? TokenError;

        //TODO the certs include the private key.  This needs work.  It should be a service or struct that
        // allows an abstraction in "Sign" so that a vault or HSM can sign the metadata.
        public async Task<UdapDynamicClientRegistrationDocument> RegisterTieredClient(string redirectUrl,
            IEnumerable<X509Certificate2> certificates,
            string scopes,
            CancellationToken cancellationToken = default)
        {
            if (this.UdapServerMetadata == null)
            {
                throw new Exception("Tiered OAuth Client: UdapServerMetadata is null.  Call ValidateResource first.");
            }

            try
            {
                var resultDocument = await RegisterAuthCodeFlow(certificates, scopes, logoUrl: _udapClientOptions.TieredOAuthClientLogo, redirectUrls: [redirectUrl], issuer: null, cancellationToken);

                if (!string.IsNullOrEmpty(resultDocument.GetError()))
                {
                    _logger.LogWarning("Tiered OAuth Client: Unable to register client to {RegistrationEndpoint}. Error: {Error}. Description: {ErrorDescription}",
                        this.UdapServerMetadata?.RegistrationEndpoint, resultDocument.GetError(), resultDocument.GetErrorDescription());
                }

                return resultDocument;
            }
            catch(Exception ex)
            {
                _logger.LogError(ex, "Tiered OAuth Client: Unable to register client to {RegistrationEndpoint}",
                        this.UdapServerMetadata?.RegistrationEndpoint);
                throw;
            }
        }

        /// <inheritdoc />
        public async Task<UdapDynamicClientRegistrationDocument> RegisterAuthCodeClient(
            IEnumerable<X509Certificate2> certificates,
            string scopes,
            string logo,
            ICollection<string> redirectUrl,
            string? issuer,
            CancellationToken cancellationToken = default)
        {
            if (this.UdapServerMetadata == null)
            {
                throw new Exception("UdapClient: UdapServerMetadata is null.  Call ValidateResource first.");
            }

            try
            {
                var resultDocument = await RegisterAuthCodeFlow(certificates, scopes, logoUrl: logo, redirectUrls: redirectUrl, issuer: issuer, cancellationToken);

                if (!string.IsNullOrEmpty(resultDocument.GetError()))
                {
                    _logger.LogWarning("UdapClient: Unable to register authorization_code client to {RegistrationEndpoint}. Error: {Error}. Description: {ErrorDescription}",
                        this.UdapServerMetadata?.RegistrationEndpoint, resultDocument.GetError(), resultDocument.GetErrorDescription());
                }

                return resultDocument;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UdapClient: Unable to register authorization_code client to {RegistrationEndpoint}",
                    this.UdapServerMetadata?.RegistrationEndpoint);
                throw;
            }
        }

        /// <inheritdoc />
        public Task<UdapDynamicClientRegistrationDocument> RegisterAuthCodeClient(
            X509Certificate2 certificate,
            string scopes,
            string logo,
            ICollection<string> redirectUrl,
            string? issuer,
            CancellationToken cancellationToken = default)
        {
            return this.RegisterAuthCodeClient(
                new List<X509Certificate2> { certificate },
                scopes,
                logo: logo,
                redirectUrl: redirectUrl,
                issuer: issuer,
                cancellationToken
            );
        }

        /// <inheritdoc />
        public async Task<UdapDynamicClientRegistrationDocument> RegisterClientCredentialsClient(
            IEnumerable<X509Certificate2> certificates,
            string scopes,
            string? issuer,
            string? logo,
            CancellationToken cancellationToken = default)
        {
            if (this.UdapServerMetadata == null)
            {
                throw new Exception("UdapClient: UdapServerMetadata is null.  Call ValidateResource first.");
            }

            try
            {
                var resultDocument = await RegisterClientCredFlow(certificates, scopes, issuer: issuer, logoUrl: logo, cancellationToken);

                if (!string.IsNullOrEmpty(resultDocument.GetError()))
                {
                    _logger.LogWarning("UdapClient: Unable to register client_credentials client to {RegistrationEndpoint}. Error: {Error}. Description: {ErrorDescription}",
                        this.UdapServerMetadata?.RegistrationEndpoint, resultDocument.GetError(), resultDocument.GetErrorDescription());
                }

                return resultDocument;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "UdapClient: Unable to register client_credentials client to {RegistrationEndpoint}",
                    this.UdapServerMetadata?.RegistrationEndpoint);
                throw;
            }
        }

        //// <inheritdoc />
        public Task<UdapDynamicClientRegistrationDocument> RegisterClientCredentialsClient(
            X509Certificate2 certificate,
            string scopes,
            string? issuer,
            string? logo,
            CancellationToken cancellationToken = default)
        {
            return this.RegisterClientCredentialsClient(
                new List<X509Certificate2> { certificate },
                scopes,
                issuer: issuer,
                logo: logo,
                cancellationToken
            );
        }

        /// <inheritdoc />
        public Task<HttpResponseMessage> Authorize(AuthorizeRequest request)
        {
            var url = new RequestUrl(request.AuthorizationUrl).CreateAuthorizeUrl(
                clientId: request.ClientId,
                responseType: request.ResponseType,
                scope: request.Scope,
                redirectUri: request.RedirectUri,
                state: request.State,
                nonce: request.Nonce,
                loginHint: request.LoginHint,
                acrValues: request.AcrValues,
                prompt: request.Prompt,
                responseMode: request.ResponseMode,
                codeChallenge: request.CodeChallenge,
                codeChallengeMethod: request.CodeChallengeMethod,
                display: request.Display,
                maxAge: request.MaxAge,
                uiLocales: request.UiLocales,
                idTokenHint: request.IdTokenHint,
                requestUri: request.RequestUri,
                extra: request.Extra == null ? null : Parameters.FromObject(request.Extra)
                );

            return _httpClient.AuthorizeAsync(url, request.Method);
        }

        /// <summary>
        /// UdapClient is enabled for PKCE by default in constructor.  This can be overridden by setting this property to false or at construction.
        /// Overriding at construction time will avoid the allocation of CodeVerifier and CodeChallenge.
        /// <a href="https://datatracker.ietf.org/doc/html/rfc7636"/>,
        /// <a href="https://build.fhir.org/ig/HL7/fhir-udap-security-ig/b2b.html#obtaining-an-authorization-code" /> and 
        /// <a href="https://build.fhir.org/ig/HL7/fhir-udap-security-ig/consumer.html#obtaining-an-authorization-code"/>
        /// </summary>
        public Pkce GeneratePkce()
        {
            return new Pkce();
        }
        
        
        /// <inheritdoc />
        public async Task<PushedAuthorizationResponse> PushAuthorizationRequest(
            PushedAuthorizationRequest request,
            CancellationToken cancellationToken = default)
        {
            // UdapServerMetadata only carries a PAR endpoint the server put in signed_metadata, so comparing
            // against it is what keeps the client assertion from being posted to an unsigned endpoint.
            // Exact comparison: SSRAA does not normalize URIs.
            var signedEndpoint = UdapServerMetadata?.PushedAuthorizationRequestEndpoint;
            string? refusal = null;

            if (UdapServerMetadata == null)
            {
                refusal = "Pushed authorization request not sent: no validated UDAP metadata. Call ValidateResource first.";
            }
            else if (string.IsNullOrEmpty(signedEndpoint))
            {
                refusal = "Pushed authorization request not sent: the server's signed_metadata has no pushed_authorization_request_endpoint.";
            }
            else if (!string.Equals(request.Address, signedEndpoint, StringComparison.Ordinal))
            {
                refusal = $"Pushed authorization request not sent: {request.Address} is not the pushed_authorization_request_endpoint in the server's signed_metadata ({signedEndpoint}).";
            }

            if (refusal != null)
            {
                NotifyTokenError(refusal);
                return ProtocolResponse.FromException<PushedAuthorizationResponse>(new InvalidOperationException(refusal), refusal);
            }

            var response = await _httpClient.PushAuthorizationAsync(request, cancellationToken);

            var errorDescription = response.Json?.TryGetString(Duende.IdentityModel.OidcConstants.TokenResponse.ErrorDescription);

            if (response.IsError)
            {
                NotifyTokenError($"Pushed authorization request failed: {response.Error} {errorDescription}".TrimEnd());
            }

            // Never the request_uri itself.
            _logger.LogDebug(
                "Pushed authorization response: status {StatusCode}, error {Error} {ErrorDescription}, expires in {ExpiresIn}",
                response.HttpStatusCode, response.Error, errorDescription, response.ExpiresIn);

            return response;
        }

        /// <summary>
        /// Sends a token request using the authorization_code grant type.
        /// </summary>
        /// <param name="tokenRequest">The request.</param>
        /// <param name="cancellationToken">The cancellation token.</param>
        /// <returns><see cref="TokenResponse"/></returns>
        public async Task<TokenResponse> ExchangeCodeForTokenResponse(
            UdapAuthorizationCodeTokenRequest tokenRequest,
            CancellationToken cancellationToken = default)
        {
            var response = await _httpClient.ExchangeCodeForTokenResponse(tokenRequest, cancellationToken);
            // Never the tokens themselves.
            _logger.LogDebug(
                "OAuth token response: status {StatusCode}, error {Error} {ErrorDescription}, token type {TokenType}, expires in {ExpiresIn}, scope {Scope}",
                response.HttpStatusCode, response.Error, response.ErrorDescription, response.TokenType, response.ExpiresIn, response.Scope);
            return response;
        }
        
        /// <summary>
        /// Sends a token request using the authorization_code grant type.  Typically used when called
        /// from a OAuthHandler implementation.  TieredOAuthAuthenticationHandler is an implementation that
        /// calls this method.
        /// </summary>
        /// <param name="tokenRequest">The request.</param>
        /// <param name="cancellationToken">The cancellation token.</param>
        /// <returns><see cref="OAuthTokenResponse"/></returns>
        public async Task<OAuthTokenResponse> ExchangeCodeForAuthTokenResponse(
            UdapAuthorizationCodeTokenRequest tokenRequest,
            CancellationToken cancellationToken = default)
        {
            var response = await _httpClient.ExchangeCodeForAuthTokenResponse(tokenRequest, cancellationToken);

            // Never the tokens themselves.
            _logger.LogDebug(
                "Tiered OAuth token response: error {Error}, token type {TokenType}, expires in {ExpiresIn}",
                response.Error?.Message, response.TokenType, response.ExpiresIn);
            return response;
        }

        /// <summary>
        /// Client dynamically supplying the trustAnchorStore
        /// </summary>
        /// <param name="baseUrl"></param>
        /// <param name="trustAnchorStore"></param>
        /// <param name="community"></param>
        /// <param name="discoveryPolicy"></param>
        /// <param name="cancellationToken"></param>
        /// <returns></returns>
        public Task<UdapDiscoveryDocumentResponse> ValidateResource(
            string baseUrl,
            ITrustAnchorStore? trustAnchorStore,
            string? community = null,
            DiscoveryPolicy? discoveryPolicy = null,
            CancellationToken cancellationToken = default)
        {
            return InternalValidateResource(baseUrl, trustAnchorStore, community, discoveryPolicy, cancellationToken);
        }

        /// <summary>
        /// Typical dependency injection client where the trust anchors are loaded from a static resource.
        /// </summary>
        /// <param name="baseUrl"></param>
        /// <param name="community"></param>
        /// <param name="discoveryPolicy"></param>
        /// <param name="cancellationToken"></param>
        /// <returns></returns>
        /// <exception cref="UnauthorizedAccessException"></exception>
        public Task<UdapDiscoveryDocumentResponse> ValidateResource(
            string baseUrl,
            string? community,
            DiscoveryPolicy? discoveryPolicy,
            CancellationToken cancellationToken = default)
        {
            return InternalValidateResource(baseUrl, null, community, discoveryPolicy, cancellationToken);
        }

        private async Task<UdapDiscoveryDocumentResponse> InternalValidateResource(
            string baseUrl,
            ITrustAnchorStore? trustAnchorStore,
            string? community,
            DiscoveryPolicy? discoveryPolicy,
            CancellationToken cancellationToken = default)
         {

            baseUrl.AssertUri();

            // UdapServerMetadata only ever holds metadata that passed validation: registration and token
            // requests go to its endpoints. The downloaded document is returned on the response either way.
            UdapServerMetadata = null;
            UdapMetadata? downloadedMetadata = null;

            try
            {
                if (discoveryPolicy != null)
                {
                    _discoveryPolicy = discoveryPolicy;

                }

                if (_discoveryPolicy.SsraaVersion.HasValue)
                {
                    _clientDiscoveryValidator.SsraaVersion = _discoveryPolicy.SsraaVersion.Value;
                }

                // SSRAA 3.0.0: a FHIR base URL has no trailing slash. Fail before fetching rather than trimming it.
                var ssraaVersion = _clientDiscoveryValidator.SsraaVersion;
                var fhirBaseUrl = baseUrl.Contains(UdapConstants.Discovery.DiscoveryEndpoint)
                    ? baseUrl.Substring(0, baseUrl.IndexOf(UdapConstants.Discovery.DiscoveryEndpoint, StringComparison.Ordinal)).RemoveTrailingSlash()
                    : baseUrl;
                if (ssraaVersion.ForbidsBaseUrlTrailingSlash() && fhirBaseUrl.EndsWith('/'))
                {
                    var message = $"The FHIR base URL must not end in '/' (SSRAA {ssraaVersion}). baseUrl: {fhirBaseUrl}";
                    NotifyTokenError(message);
                    throw new ArgumentException(message, nameof(baseUrl));
                }

                var disco = await _httpClient.GetUdapDiscoveryDocument(
                    new UdapDiscoveryDocumentRequest()
                    {
                        Address = baseUrl,
                        Community = community,
                        Policy = _discoveryPolicy
                    }, cancellationToken: cancellationToken);

                if (disco.HttpStatusCode == HttpStatusCode.OK && !disco.IsError)
                {
                    downloadedMetadata = disco.Json?.Deserialize<UdapMetadata>();
                    disco.UnvalidatedMetadata = downloadedMetadata;
                    _logger.LogDebug("UdapServerMetadata: {UdapServerMetadataJson}", downloadedMetadata?.SerializeToJson());

                    if (baseUrl.Contains(UdapConstants.Discovery.DiscoveryEndpoint))
                    {
                        var i = baseUrl.IndexOf(UdapConstants.Discovery.DiscoveryEndpoint, StringComparison.Ordinal);
                        baseUrl = baseUrl.Substring(0, i).RemoveTrailingSlash();
                    }

                    if (downloadedMetadata == null)
                    {
                        throw new NullReferenceException("Missing UDAP Metadata");
                    }

                    if (!await _clientDiscoveryValidator.ValidateJwtToken(downloadedMetadata, baseUrl))
                    {
                        throw new SecurityTokenInvalidTypeException("Failed JWT Token Validation");
                    }

                    var trustChainValid = await _clientDiscoveryValidator.ValidateTrustChain(community, trustAnchorStore);
                    TrustChainValidationResult = _clientDiscoveryValidator.LastChainValidationResult;

                    if (!trustChainValid)
                    {
                        throw new UnauthorizedAccessException("Failed Trust Chain Validation");
                    }

                    if (!_clientDiscoveryValidator.ValidateSigningCertificateOrganizationalUnit(
                            _discoveryPolicy.GetRequiredSigningCertificateOrganizationalUnits(community)))
                    {
                        throw new UnauthorizedAccessException("Failed Signing Certificate Organizational Unit Validation");
                    }

                    // Signed metadata takes precedence over the plain JSON (UDAP Security IG 2.3): from here
                    // on, registration and token requests go to the endpoints the server signed.
                    var signedEndpoints = SignedMetadataEndpoints.Resolve(
                        downloadedMetadata.SignedMetadata!,
                        downloadedMetadata,
                        disco.Policy ?? _discoveryPolicy,
                        _logger);
                    SignedMetadataEndpoints.Apply(downloadedMetadata, signedEndpoints);
                    disco.UseSignedEndpoints(signedEndpoints);

                    // Validated: from here on, registration and token requests use this metadata.
                    UdapServerMetadata = downloadedMetadata;
                }
                else
                {
                    NotifyTokenError(disco.Error ?? "Unknown Error");
                }

                return disco;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed validating resource metadata");
                var failed = ProtocolResponse.FromException<UdapDiscoveryDocumentResponse>(ex);
                failed.UnvalidatedMetadata = downloadedMetadata;
                return failed;
            }
         }

        
        public async Task<IEnumerable<SecurityKey>?> ResolveJwtKeys(DiscoveryDocumentRequest? request = null, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);

            //TODO: Cache Discovery Document?
            var disco = await _httpClient.GetDiscoveryDocumentAsync(request, cancellationToken: cancellationToken);
           
            if (disco.HttpStatusCode != HttpStatusCode.OK || disco.IsError)
            {
                throw new Exception("Failed to retrieve discovery document: " + disco.Error);
            }

            IEnumerable<SecurityKey>? keys = disco.KeySet?.Keys
                .Where(x => x.N != null && x.E != null)
                .Select(x => {
                    var rsa = new RSAParameters
                    {
                        Exponent = Base64UrlEncoder.DecodeBytes(x.E),
                        Modulus = Base64UrlEncoder.DecodeBytes(x.N),
                    };

                    return new RsaSecurityKey(rsa)
                    {
                        KeyId = x.Kid
                    };
                });

            return keys;
        }

        public async Task<DiscoveryDocumentResponse> ResolveOpenIdConfig(DiscoveryDocumentRequest? request = null, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(request);

            //TODO: Cache Discovery Document?
            var disco = await _httpClient.GetDiscoveryDocumentAsync(request, cancellationToken: cancellationToken);

            if (disco.HttpStatusCode != HttpStatusCode.OK || disco.IsError)
            {
                throw new Exception("Failed to retrieve discovery document: " + disco.Error);
            }

            return disco;
        }


        private void NotifyTokenError(string message)
        {
            _logger.LogWarning("Token error occurred: {ErrorMessage}", message);

            if (TokenError != null)
            {
                try
                {
                    TokenError(message);
                }
                catch
                {
                    // ignored
                }
            }
        }

        private async Task<UdapDynamicClientRegistrationDocument> RegisterAuthCodeFlow(
            IEnumerable<X509Certificate2> certificates,
            string scopes,
            string logoUrl,
            ICollection<string>? redirectUrls,
            string? issuer,
            CancellationToken cancellationToken)
        {
            var x509Certificates = certificates.ToList();
            if (certificates == null || x509Certificates.Count == 0)
            {
                throw new Exception("Tiered OAuth: No client certificates provided.");
            }

            if (string.IsNullOrEmpty(_udapClientOptions.ClientName))
            {
                throw new ArgumentException("UdapClientOptions.ClientName is empty");
            }

            UdapDynamicClientRegistrationDocument? resultDocument;
            var (signingCertificates, intermediates) = SplitCertificates(x509Certificates);

            foreach (var clientCert in signingCertificates)
            {
                _logger.LogDebug("Using certificate {CertificateSubjectName} [ {CertificateThumbprint} ]", clientCert.SubjectName.Name, clientCert.Thumbprint);

                var builder = UdapDcrBuilderForAuthorizationCode
                    .Create(BuildX5cCertificates(clientCert, intermediates))
                    .WithAudience(this.UdapServerMetadata?.RegistrationEndpoint)
                    .WithExpiration(TimeSpan.FromMinutes(5))
                    .WithJwtId()
                    .WithClientName(_udapClientOptions.ClientName)
                    .WithLogoUri(logoUrl)
                    .WithContacts(_udapClientOptions.Contacts)
                    .WithTokenEndpointAuthMethod(UdapConstants.RegistrationDocumentValues.TokenEndpointAuthMethodValue)
                    .WithScope(scopes)
                    .WithResponseTypes(["code"])
                    .WithRedirectUrls(redirectUrls);

                if (!string.IsNullOrEmpty(issuer))
                {
                    builder.WithIssuer(new Uri(issuer));
                }

                var signedSoftwareStatement = builder.BuildSoftwareStatement();

                var requestBody = new UdapRegisterRequest
                (
                    signedSoftwareStatement,
                    _udapClientOptions.UdapVersion
                );

                // New StringContent constructor taking a MediaTypeHeaderValue to ensure CharSet can be controlled
                // by the caller.  
                // Good historical conversations.  
                // https://github.com/dotnet/runtime/pull/63231
                // https://github.com/dotnet/runtime/issues/17036
                //
#if NET7_0_OR_GREATER
                var content = new StringContent(
                    JsonSerializer.Serialize(requestBody),
                    new MediaTypeHeaderValue("application/json"));
#else
                    var content = new StringContent(JsonSerializer.Serialize(requestBody), null, "application/json");
                                        content.Headers.ContentType!.CharSet = string.Empty;
#endif

                var response = await _httpClient.PostAsync(this.UdapServerMetadata?.RegistrationEndpoint, content, cancellationToken);

                if (response.StatusCode == HttpStatusCode.NotFound)
                {
                    return new UdapDynamicClientRegistrationDocument
                    {
                        { "error", "Not Found(404)" },
                        { "error_description", $"Registration endpoint not found {this.UdapServerMetadata?.RegistrationEndpoint}" }
                    };
                }

                if (((int)response.StatusCode) < 500)
                {
                    resultDocument =
                        await response.Content.ReadFromJsonAsync<UdapDynamicClientRegistrationDocument>(
                            cancellationToken: cancellationToken);

                    resultDocument ??= new UdapDynamicClientRegistrationDocument
                        {
                            { "error", "Unknown error" },
                            { "error_description", response.StatusCode }
                        };

                    return resultDocument;
                }
            }

            resultDocument = new UdapDynamicClientRegistrationDocument
            {
                { "error", "Unknown error" },
                { "error_description", "Failed to register with all client certificates" }
            };

            return resultDocument;
        }


        private async Task<UdapDynamicClientRegistrationDocument> RegisterClientCredFlow(
           IEnumerable<X509Certificate2> certificates,
           string scopes,
           string? issuer,
           string? logoUrl,
           CancellationToken cancellationToken)
        {
            var x509Certificates = certificates.ToList();
            if (certificates == null || x509Certificates.Count == 0)
            {
                throw new Exception("Tiered OAuth: No client certificates provided.");
            }

            if (string.IsNullOrEmpty(_udapClientOptions.ClientName))
            {
                throw new ArgumentException("UdapClientOptions.ClientName is empty");
            }

            UdapDynamicClientRegistrationDocument? resultDocument;
            var (signingCertificates, intermediates) = SplitCertificates(x509Certificates);

            foreach (var clientCert in signingCertificates)
            {
                _logger.LogDebug("Using certificate {CertificateSubjectName} [{CertificateThumbprint}]", clientCert.SubjectName.Name, clientCert.Thumbprint);

                var builder = UdapDcrBuilderForClientCredentials
                    .Create(clientCert)
                    .WithAudience(this.UdapServerMetadata?.RegistrationEndpoint)
                    .WithExpiration(TimeSpan.FromMinutes(5))
                    .WithJwtId()
                    .WithClientName(_udapClientOptions.ClientName)
                    .WithContacts(_udapClientOptions.Contacts)
                    .WithTokenEndpointAuthMethod(UdapConstants.RegistrationDocumentValues.TokenEndpointAuthMethodValue)
                    .WithScope(scopes);

                if (logoUrl != null)
                {
                    builder.WithLogoUri(logoUrl);
                }

                if (!string.IsNullOrEmpty(issuer))
                {
                    builder.WithIssuer(new Uri(issuer));
                }

                var document = builder.Build();

                var signedSoftwareStatement =
                    SignedSoftwareStatementBuilder<UdapDynamicClientRegistrationDocument>
                        .Create(BuildX5cCertificates(clientCert, intermediates), document)
                        .Build();

                var requestBody = new UdapRegisterRequest
                (
                    signedSoftwareStatement,
                    _udapClientOptions.UdapVersion
                );

                // New StringContent constructor taking a MediaTypeHeaderValue to ensure CharSet can be controlled
                // by the caller.  
                // Good historical conversations.  
                // https://github.com/dotnet/runtime/pull/63231
                // https://github.com/dotnet/runtime/issues/17036
                //
#if NET7_0_OR_GREATER
                var content = new StringContent(
                    JsonSerializer.Serialize(requestBody),
                    new MediaTypeHeaderValue("application/json"));
#else
                    var content = new StringContent(JsonSerializer.Serialize(requestBody), null, "application/json");
                                        content.Headers.ContentType!.CharSet = string.Empty;
#endif

                var response = await _httpClient.PostAsync(this.UdapServerMetadata?.RegistrationEndpoint, content, cancellationToken);

                if (((int)response.StatusCode) < 500)
                {
                    resultDocument =
                        await response.Content.ReadFromJsonAsync<UdapDynamicClientRegistrationDocument>(
                            cancellationToken: cancellationToken);

                    resultDocument ??= new UdapDynamicClientRegistrationDocument
                        {
                            { "error", "Unknown error" },
                            { "error_description", response.StatusCode }
                        };

                    return resultDocument;
                }
            }

            resultDocument = new UdapDynamicClientRegistrationDocument
            {
                { "error", "Unknown error" },
                { "error_description", "Failed to register with all client certificates" }
            };

            return resultDocument;
        }

        /// <summary>
        /// Picks the certificates the Register methods try as signers, in order, and the CA certificates that can
        /// supply a signer's issuing intermediate. When the list holds at least one end-entity certificate, the
        /// end-entity certificates sign and the CA certificates only supply intermediates. A list of CA certificates
        /// only is tried as before: every certificate in turn, with no intermediates added.
        /// </summary>
        private static (List<X509Certificate2> SigningCertificates, List<X509Certificate2> Intermediates)
            SplitCertificates(List<X509Certificate2> certificates)
        {
            var endEntityCertificates = certificates.Where(c => !X5cChain.IsCertificateAuthority(c)).ToList();

            if (endEntityCertificates.Count == 0)
            {
                return (certificates, []);
            }

            return (endEntityCertificates, certificates.Where(X5cChain.IsCertificateAuthority).ToList());
        }

        /// <summary>
        /// The x5c certificates for <paramref name="signingCertificate"/>: the certificate followed by the
        /// intermediate(s) that issued it, taken from the CA certificates the caller passed alongside it.
        /// </summary>
        private List<X509Certificate2> BuildX5cCertificates(X509Certificate2 signingCertificate, List<X509Certificate2> intermediates)
        {
            var x5c = X5cChain.Build(signingCertificate, intermediates);

            if (x5c.Count == 1)
            {
                _logger.LogDebug(
                    "No issuing intermediate supplied for certificate {CertificateThumbprint}; the x5c header carries only the signing certificate",
                    signingCertificate.Thumbprint);
            }

            return x5c;
        }

        /// <inheritdoc />
        public async Task RemoveCachedIntermediateAsync(string url, CancellationToken cancellationToken = default)
        {
            if (_certificateDownloadCache == null)
            {
                throw new InvalidOperationException(
                    $"{nameof(ICertificateDownloadCache)} is not registered. " +
                    "Register it in DI to enable cache eviction.");
            }

            await _certificateDownloadCache.RemoveIntermediateAsync(url, cancellationToken);
        }

        /// <inheritdoc />
        public async Task RemoveCachedCrlAsync(string url, CancellationToken cancellationToken = default)
        {
            if (_certificateDownloadCache == null)
            {
                throw new InvalidOperationException(
                    $"{nameof(ICertificateDownloadCache)} is not registered. " +
                    "Register it in DI to enable cache eviction.");
            }

            await _certificateDownloadCache.RemoveCrlAsync(url, cancellationToken);
        }
    }
}
