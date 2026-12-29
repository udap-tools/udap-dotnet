#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Web;
using Duende.IdentityModel;
using Duende.IdentityModel.Client;
using Duende.IdentityServer.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Udap.Client;
using Udap.Common.Certificates;
using Udap.Common.Models;
using Udap.Model;
using Udap.Model.Access;
using Udap.Server.Configuration;
using Udap.Server.Mappers;
using Udap.Server.Storage.Stores;
using Udap.Util.Extensions;

namespace Udap.Server.Security.Authentication.TieredOAuth;


public class TieredOAuthAuthenticationHandler : OAuthHandler<TieredOAuthAuthenticationOptions>
{
    private static readonly JsonSerializerOptions IndentedJsonOptions =  new JsonSerializerOptions { WriteIndented = true };
    private readonly IUdapClient _udapClient;
    private readonly IPrivateCertificateStore _certificateStore;
    private readonly IUdapClientRegistrationStore _udapClientRegistrationStore;

    /// <summary>
    /// Initializes a new instance of <see cref="TieredOAuthAuthenticationHandler" />.
    /// </summary>
    /// <inheritdoc />
    public TieredOAuthAuthenticationHandler(
        IOptionsMonitor<TieredOAuthAuthenticationOptions> options,
        ILoggerFactory logger, 
        UrlEncoder encoder, 
        IUdapClient udapClient,
        IPrivateCertificateStore certificateStore,
        IUdapClientRegistrationStore udapClientRegistrationStore
        ) :
        base(options, logger, encoder)
    {
        _udapClient = udapClient;
        _certificateStore = certificateStore;
        _udapClientRegistrationStore = udapClientRegistrationStore;
    }

    /// <summary>Constructs the OAuth challenge url.</summary>
    /// <param name="properties">The <see cref="T:Microsoft.AspNetCore.Authentication.AuthenticationProperties" />.</param>
    /// <param name="redirectUri">The url to redirect to once the challenge is completed.</param>
    /// <returns>The challenge url.</returns>
    protected override string BuildChallengeUrl(AuthenticationProperties properties, string redirectUri)
    {
        var queryStrings = new Dictionary<string, string>
        {
            { "response_type", "code" },
            // The base class builds redirectUri from the request's Host header; use the configured callback.
            { "redirect_uri", BuildCallbackUrl() }
        };

        AddQueryString(queryStrings, properties, "client_id", true);
        AddQueryString(queryStrings, properties, OAuthChallengeProperties.ScopeKey, FormatScope, Options.Scope);

        // PKCE - generate code_verifier and code_challenge
        var codeVerifier = CryptoRandom.CreateUniqueId(32);
        properties.Items[OidcConstants.TokenRequest.CodeVerifier] = codeVerifier;

        using var sha256 = SHA256.Create();
        var challengeBytes = sha256.ComputeHash(Encoding.ASCII.GetBytes(codeVerifier));
        var codeChallenge = WebEncoders.Base64UrlEncode(challengeBytes);

        queryStrings.Add(OidcConstants.AuthorizeRequest.CodeChallenge, codeChallenge);
        queryStrings.Add(OidcConstants.AuthorizeRequest.CodeChallengeMethod, OidcConstants.CodeChallengeMethods.Sha256);

        var state = Options.StateDataFormat.Protect(properties);
        queryStrings.Add("state", state);

        var authEndpoint = properties.Parameters[UdapConstants.Discovery.AuthorizationEndpoint] as string ??
                           throw new InvalidOperationException("Missing IdP authorization endpoint.");

        var community = properties.GetParameter<string>(UdapConstants.Community);

        if (!string.IsNullOrEmpty(community))
        {
            queryStrings.Add(UdapConstants.Community, community);
        }

        // The token endpoint is not written to Options here: the options instance is shared by every
        // request, and the code exchange reads the endpoint from the stored tiered client instead.

        // Dynamic options
        return QueryHelpers.AddQueryString(authEndpoint, queryStrings!);
    }
    

    // ReSharper disable once RedundantOverriddenMember
    /// <summary>
    /// Called after options/events have been initialized for the handler to finish initializing itself.
    /// </summary>
    /// <returns>A task</returns>
    protected override Task InitializeHandlerAsync()
    {

        return base.InitializeHandlerAsync();
    }

    //
    // TODO: come back here and decide if this was the way to go.
    // Code from base Microsoft.AspNetCore.Authentication.OAuth.OAuthHandler.
    // Modified to behave according to UDAP Tiered OAuth // I am considering going
    // implementing OpenIdConnectHandler.HandleRemoteAuthenticateAsync internals instead.
    // Or start over and use OpenIdConnectHandler.  Maybe not inherit from it, but connect up the DCR and PKI
    // mechanics via OpenIdConnectEvents, like hook events via
    // options.Events.OnAuthorizationCodeReceived = RedeemAuthorizationCodeAsync;
    // from within the OpenIdConnectHandler.HandleRemoteAuthenticateAsync method
    // https://github.com/dotnet/aspnetcore/issues/10564
    // 

    /// <inheritdoc />
    protected override async Task<HandleRequestResult> HandleRemoteAuthenticateAsync()
    {
        var query = Request.Query;

        try
        {
            var state = query["state"];
            var properties = Options.StateDataFormat.Unprotect(state);

            if (properties == null)
            {
                return HandleRequestResults.InvalidState;
            }

            // OAuth2 10.12 CSRF
            // https://datatracker.ietf.org/doc/html/rfc6749#section-10.12
            if (!ValidateCorrelationId(properties))
            {
                return HandleRequestResult.Fail("Correlation failed.", properties);
            }

            var error = query["error"];
            if (!StringValues.IsNullOrEmpty(error))
            {
                // Note: access_denied errors are special protocol errors indicating the user didn't
                // approve the authorization demand requested by the remote authorization server.
                // Since it's a frequent scenario (that is not caused by incorrect configuration),
                // denied errors are handled differently using HandleAccessDeniedErrorAsync().
                // Visit https://tools.ietf.org/html/rfc6749#section-4.1.2.1 for more information.
                var errorDescription = query["error_description"];
                var errorUri = query["error_uri"];
                if (StringValues.Equals(error, "access_denied"))
                {
                    var result = await HandleAccessDeniedErrorAsync(properties);
                    if (!result.None)
                    {
                        return result;
                    }

                    var deniedEx = new Exception("Access was denied by the resource owner or by the remote server.");
                    deniedEx.Data["error"] = error.ToString();
                    deniedEx.Data["error_description"] = errorDescription.ToString();
                    deniedEx.Data["error_uri"] = errorUri.ToString();

                    return HandleRequestResult.Fail(deniedEx, properties);
                }

                var failureMessage = new StringBuilder();
                failureMessage.Append(error);
                if (!StringValues.IsNullOrEmpty(errorDescription))
                {
                    failureMessage.Append(";Description=").Append(errorDescription);
                }

                if (!StringValues.IsNullOrEmpty(errorUri))
                {
                    failureMessage.Append(";Uri=").Append(errorUri);
                }

                var ex = new Exception(failureMessage.ToString());
                ex.Data["error"] = error.ToString();
                ex.Data["error_description"] = errorDescription.ToString();
                ex.Data["error_uri"] = errorUri.ToString();

                return HandleRequestResult.Fail(ex, properties);
            }

            var code = query["code"];

            if (StringValues.IsNullOrEmpty(code))
            {
                return HandleRequestResult.Fail("Code was not found.", properties);
            }


            // JwtSecurityToken? jwt = null;
            // string? nonce = null;
            //
            // Options.ProtocolValidator.ValidateAuthenticationResponse(new OpenIdConnectProtocolValidationContext()
            // {
            //     ClientId = Options.ClientId,
            //     ProtocolMessage = authorizationResponse,
            //     ValidatedIdToken = jwt,
            //     Nonce = nonce
            // });


            var codeExchangeContext =
                new OAuthCodeExchangeContext(properties, code.ToString(), BuildCallbackUrl());

            // UDAP
            using var tokens = await ExchangeCodeAsync(codeExchangeContext);

            if (tokens.Error != null)
            {
                return HandleRequestResult.Fail(tokens.Error, properties);
            }

            if (string.IsNullOrEmpty(tokens.AccessToken))
            {
                return HandleRequestResult.Fail("Failed to retrieve access token.", properties);
            }

            var idToken = tokens.Response?.RootElement.GetString("id_token");
            
            if (idToken == null)
            {
                return HandleRequestResults.MissingIdToken;
            }

            var validationParameters = Options.TokenValidationParameters.Clone();

            var clientId = properties.Items["client_id"] ?? throw new InvalidOperationException($"client_id not found in properties");
            var tieredClient = await FindStateTieredClient(properties, clientId) ?? throw new InvalidOperationException($"client_id not found in registration store: {clientId}");

            if (string.IsNullOrEmpty(tieredClient.IdPBaseUrl))
            {
                throw new InvalidOperationException("Tiered Client is missing an IdP base url.");
            }

            // TODO: pre-installed keys check?

            var request = new DiscoveryDocumentRequest
            {
                Address = tieredClient.IdPBaseUrl,
                Policy = new Duende.IdentityModel.Client.DiscoveryPolicy()
                {
                    //TODO: Promote to TieredOAuthOptions.  Maybe even injectable for advanced use cases.
                    EndpointValidationExcludeList = new List<string>{ OidcConstants.Discovery.RegistrationEndpoint }
                }
            };

            var keys = await _udapClient.ResolveJwtKeys(request, Context.RequestAborted);
            validationParameters.IssuerSigningKeys = keys;

            var tokenEndpointUser =
                ValidateToken(idToken, tieredClient.IdPBaseUrl, clientId, validationParameters, out var issuer);

            // Every upstream IdP signs in through this one scheme, so the scheme name alone does not say
            // who vouched for the user. Carry the validated issuer so the host can link accounts on iss + sub.
            properties.Items[TieredOAuthAuthenticationDefaults.IdPIssuerItem] = issuer;

            // nonce = tokenEndpointJwt.Payload.Nonce;
            // if (!string.IsNullOrEmpty(nonce))
            // {
            //     nonce = ReadNonceCookie(nonce);
            // }

            // var tokenValidatedContext = await RunTokenValidatedEventAsync(authorizationResponse, tokenEndpointResponse, tokenEndpointUser, properties, tokenEndpointJwt, nonce);
            // if (tokenValidatedContext.Result != null)
            // {
            //     return tokenValidatedContext.Result;
            // }
            // authorizationResponse = tokenValidatedContext.ProtocolMessage;
            // tokenEndpointResponse = tokenValidatedContext.TokenEndpointResponse;
            // user = tokenValidatedContext.Principal!;
            // properties = tokenValidatedContext.Properties;
            // jwt = tokenValidatedContext.SecurityToken;
            // nonce = tokenValidatedContext.Nonce;
            
            return HandleRequestResult.Success(new AuthenticationTicket(tokenEndpointUser, properties, Scheme.Name));
        }
        catch (Exception exception)
        {
            return HandleRequestResult.Fail(exception);
        }
    }

    // Note this modifies properties if Options.UseTokenLifetime
    private ClaimsPrincipal ValidateToken(
        string idToken, 
        string idpBaseUrl,
        string clientId,
        TokenValidationParameters validationParameters,
        out string issuer)
    {
        if (!Options.SecurityTokenValidator.CanReadToken(idToken))
        {
            // Logger.UnableToReadIdToken(idToken);
            throw new SecurityTokenException(string.Format(CultureInfo.InvariantCulture, "Unable to validate the 'id_token', no suitable ISecurityTokenValidator was found for: '{0}'.\"", idToken));
        }

        // if (_configuration != null)
        // {
        //     var issuer = new[] { _configuration.Issuer };
        //     validationParameters.ValidIssuers = validationParameters.ValidIssuers?.Concat(issuer) ?? issuer;
        //
        //     validationParameters.IssuerSigningKeys = validationParameters.IssuerSigningKeys?.Concat(_configuration.SigningKeys)
        //         ?? _configuration.SigningKeys;
        // }

        // no need to validate signature when token is received using "code flow" as per spec
        // [http://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation].
        validationParameters.ValidIssuers = new List<string>{ idpBaseUrl , idpBaseUrl.TrimEnd('/')};
        validationParameters.ValidAudience = clientId;
        validationParameters.ValidateIssuerSigningKey = false;
        
        var principal = Options.SecurityTokenValidator.ValidateToken(idToken, validationParameters, out SecurityToken validatedToken);

        if (validatedToken is JwtSecurityToken validatedJwt && !string.IsNullOrEmpty(validatedJwt.Issuer))
        {
            issuer = validatedJwt.Issuer;
        }
        else
        {
            // Logger.InvalidSecurityTokenType(validatedToken?.GetType().ToString());
            throw new SecurityTokenException(string.Format(CultureInfo.InvariantCulture, "The Validated Security Token must be of type JwtSecurityToken, but instead its type is: '{0}'.", validatedToken?.GetType()));
        }

        if (validatedToken == null)
        {
            // Logger.UnableToValidateIdToken(idToken);
            throw new SecurityTokenException(string.Format(CultureInfo.InvariantCulture, "Unable to validate the 'id_token', no suitable ISecurityTokenValidator was found for: '{0}'.", idToken));
        }

        // if (Options.UseTokenLifetime)
        // {
        //     var issued = validatedToken.ValidFrom;
        //     if (issued != DateTime.MinValue)
        //     {
        //         properties.IssuedUtc = issued;
        //     }
        //
        //     var expires = validatedToken.ValidTo;
        //     if (expires != DateTime.MinValue)
        //     {
        //         properties.ExpiresUtc = expires;
        //     }
        // }

        return principal;
    }

    // /// <summary>
    // /// Searches <see cref="HttpRequest.Cookies"/> for a matching nonce.
    // /// </summary>
    // /// <param name="nonce">the nonce that we are looking for.</param>
    // /// <returns>echos 'nonce' if a cookie is found that matches, null otherwise.</returns>
    // /// <remarks>Examine <see cref="IRequestCookieCollection.Keys"/> of <see cref="HttpRequest.Cookies"/> that start with the prefix: 'OpenIdConnectAuthenticationDefaults.Nonce'.
    // /// <see cref="M:ISecureDataFormat{TData}.Unprotect"/> of <see cref="OpenIdConnectOptions.StringDataFormat"/> is used to obtain the actual 'nonce'. If the nonce is found, then <see cref="M:IResponseCookies.Delete"/> of <see cref="HttpResponse.Cookies"/> is called.</remarks>
    // private string? ReadNonceCookie(string nonce)
    // {
    //     if (nonce == null)
    //     {
    //         return null;
    //     }
    //
    //     foreach (var nonceKey in Request.Cookies.Keys)
    //     {
    //         if (Options.NonceCookie.Name is string name && nonceKey.StartsWith(name, StringComparison.Ordinal))
    //         {
    //             try
    //             {
    //                 var nonceDecodedValue = Options.StringDataFormat.Unprotect(nonceKey.Substring(Options.NonceCookie.Name.Length, nonceKey.Length - Options.NonceCookie.Name.Length));
    //                 if (nonceDecodedValue == nonce)
    //                 {
    //                     var cookieOptions = Options.NonceCookie.Build(Context, Clock.UtcNow);
    //                     Response.Cookies.Delete(nonceKey, cookieOptions);
    //                     return nonce;
    //                 }
    //             }
    //             catch (Exception ex)
    //             {
    //                 Logger.UnableToProtectNonceCookie(ex);
    //             }
    //         }
    //     }
    //
    //     return null;
    // }

    /// <summary>Name of the authentication property that carries the client's <c>idp</c> to the callback.</summary>
    private const string TieredOAuthIdpItem = "udap_tiered_idp";

    /// <inheritdoc />
    protected override async Task<OAuthTokenResponse> ExchangeCodeAsync(OAuthCodeExchangeContext context)
    {
        Logger.LogInformation("UDAP exchanging authorization code.");
        Logger.LogDebug("{ReturnUrl}", context.Properties.Items["returnUrl"] ?? "~/");
        // Parameter names only: the callback query carries the authorization code.
        Logger.LogDebug("Callback query parameters: {QueryParameters}", string.Join(", ", Context.Request.Query.Keys));

        if (!context.Properties.Items.TryGetValue(TieredOAuthIdpItem, out var idp) || string.IsNullOrEmpty(idp))
        {
            var originalRequestParams = HttpUtility.ParseQueryString(context.Properties.Items["returnUrl"] ?? "~/");
            idp = (originalRequestParams.GetValues("idp") ?? throw new InvalidOperationException()).Last();
        }

        var idpUri = new Uri(idp);
        var communityParam = (HttpUtility.ParseQueryString(idpUri.Query).GetValues("community") ?? Array.Empty<string>()).LastOrDefault();

        var clientId = context.Properties.Items["client_id"] ?? throw new InvalidOperationException("client_id is null");
        var resourceHolderRedirectUrl = BuildCallbackUrl();

        var requestParams = Context.Request.Query;
        var code = requestParams["code"];
        var tieredClient = await FindStateTieredClient(context.Properties, clientId) ?? throw new InvalidOperationException($"client_id not found: {clientId}");
        var tieredClientId = tieredClient.ClientId;
            
        await _certificateStore.Resolve(Context.RequestAborted);

        var communityCertificates = communityParam == null
            ? _certificateStore.IssuedCertificates.ToList()
            : _certificateStore.IssuedCertificates.Where(ic => ic.Community == communityParam).ToList();

        // Sign with the certificate this server registered with: the IdP only accepts a client assertion
        // whose certificate carries the issuer (URI SAN) the client registered.
        var registeredCertificate = tieredClient.ClientUriSan == null
            ? null
            : communityCertificates.FirstOrDefault(c => c.Certificate.HasUriSubjectAltName(tieredClient.ClientUriSan));
        var signingCertificate = registeredCertificate ?? communityCertificates.First();

        // Sign request for token. The x5c header carries the signing certificate followed by its issuing intermediate.
        var tokenRequestBuilder = AccessTokenRequestForAuthorizationCodeBuilder.Create(
            tieredClientId,
            tieredClient.TokenEndpoint,
            signingCertificate.GetX5cCertificates(),

            resourceHolderRedirectUrl,
            code);

        //TODO algorithm selectable.
        var tokenRequest = tokenRequestBuilder.Build();

        // PKCE - send the code_verifier stored during BuildChallengeUrl
        if (context.Properties.Items.TryGetValue(OidcConstants.TokenRequest.CodeVerifier, out var codeVerifier))
        {
            tokenRequest.CodeVerifier = codeVerifier;
        }

        var authTokenResponse = await _udapClient.ExchangeCodeForAuthTokenResponse(tokenRequest, Context.RequestAborted);

        // The IdP no longer knows this client (it was reset, or the registration was removed). Disable the
        // registration so the next sign-in registers again through the normal UDAP checks; this sign-in still fails.
        // Only when the assertion was signed with the certificate this registration was made with: otherwise the
        // rejection says nothing about the registration, and a forged callback could disable it.
        if (registeredCertificate != null &&
            authTokenResponse.Error?.Data["error"] is string tokenError &&
            string.Equals(tokenError, OidcConstants.TokenErrors.InvalidClient, StringComparison.Ordinal))
        {
            Logger.LogWarning(
                "IdP {IdPBaseUrl} rejected client {ClientId} as invalid_client; the registration is disabled and the next sign-in registers again",
                tieredClient.IdPBaseUrl,
                tieredClient.ClientId);

            tieredClient.Enabled = false;
            await _udapClientRegistrationStore.UpsertTieredClient(tieredClient, Context.RequestAborted);
        }

        return  authTokenResponse.ToMSAuthTokenResponse();
    }

    /// <summary>
    /// Builds the callback URL from <see cref="TieredOAuthAuthenticationOptions.CallbackBaseUrl"/> and the callback path, not from the
    /// request's scheme and Host header: this URL is registered with the IdP and receives its authorization codes.
    /// </summary>
    protected string BuildCallbackUrl()
    {
        var baseUrl = Options.CallbackBaseUrl;

        if (string.IsNullOrEmpty(baseUrl) || !Uri.TryCreate(baseUrl, UriKind.Absolute, out _))
        {
            throw new InvalidOperationException(
                "TieredOAuthAuthenticationOptions.CallbackBaseUrl is not set to an absolute URL. " +
                "Pass baseUrl to AddUdapServer, set the UdapIdpBaseUrl environment variable, or set CallbackBaseUrl.");
        }

        return $"{baseUrl.TrimEnd('/')}{Options.CallbackPath}";
    }

    /// <inheritdoc />
    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        // After a Pushed Authorization Request the return URL holds only client_id and request_uri; the client's
        // idp, scope and redirect_uri are then in the request it pushed.
        var requestParams = await TieredOAuthHelpers.ReadAuthorizeParametersAsync(
            Context.RequestServices.GetService<IIdentityServerInteractionService>(),
            properties.Items["returnUrl"] ?? "~/",
            Context.RequestAborted);

        var idpParam = (requestParams.GetValues("idp") ?? throw new InvalidOperationException()).Last();
        // Kept for the callback, which has no other way to learn the idp of a pushed request once it is consumed.
        properties.Items[TieredOAuthIdpItem] = idpParam;
        var scope = (requestParams.GetValues("scope") ?? throw new InvalidOperationException()).First();

        _ = scope.FromSpaceSeparatedString().FirstOrDefault(s => s == UdapConstants.StandardScopes.Udap) ?? throw new Exception("Missing required udap scope from client for Tiered OAuth");
        var clientRedirectUrl = (requestParams.GetValues("redirect_uri") ?? throw new InvalidOperationException()).Last();

        // Fails before any IdP is contacted when the server's own base URL is not configured.
        var resourceHolderRedirectUrl = BuildCallbackUrl();

        // Validate idp Server; it comes from the anonymous request, so check it before contacting it.
        var idpUri = TieredOAuthHelpers.ValidateIdPUri(idpParam);

        if (!Options.IsIdPAllowed(idpUri.GetLeftPart(UriPartial.Path)))
        {
            Logger.LogWarning("Tiered OAuth IdP is not in AllowedIdPs: {Idp}", idpUri.GetLeftPart(UriPartial.Path));
            Response.StatusCode = StatusCodes.Status400BadRequest;
            await Response.WriteAsync("The requested idp is not allowed.");
            return;
        }

        var communityParam = (HttpUtility.ParseQueryString(idpUri.Query).GetValues("community") ?? Array.Empty<string>()).LastOrDefault();
        // One form per IdP: the registration is stored and looked up by this string, so a trailing slash or a
        // ?community= query must not produce a second registration for the same IdP. Base URLs carry no
        // trailing slash.
        var idp = idpUri.GetLeftPart(UriPartial.Path).TrimEnd('/');
        
        // Assign rather than Add: one validation can report the same kind of event more than once.
        _udapClient.Problem += element => properties.Parameters["Problem"] = element.Problems.Summarize(TrustChainValidator.DefaultProblemFlags);
        _udapClient.Untrusted += certificate2 => properties.Parameters["Untrusted"] = certificate2.Subject;
        _udapClient.TokenError += message => properties.Parameters["TokenError"] = message;
        
        // The upstream IdP's metadata is held to the same SSRAA version this server enforces.
        var discoveryPolicy = TieredOAuthHelpers.UpstreamIdPDiscoveryPolicy(
            Context.RequestServices.GetService<ServerSettings>(),
            Context.RequestServices.GetService<Udap.Client.DiscoveryPolicy>());
        var response = await _udapClient.ValidateResource(idp, communityParam, discoveryPolicy, Context.RequestAborted);

        if (response.IsError)
        {
            Logger.LogError("OAuth token exchange error: {Error}", response.Error);

            // TODO: investigate what this might have been used for.  
            // var untrustedContext = new UdapUntrustedContext(Context, Scheme, Options, properties);
            Response.StatusCode = 401;

            // await Response.WriteAsJsonAsync(_udapClient.UdapServerMetadata);

            foreach (var prop in properties.Parameters.Where(p => p.Key == "Untrusted").Select(p => p))
            {
                await Response.WriteAsync($"{prop.Key}: {prop.Value}"); 
            }

            await Response.Body.FlushAsync();

            return;
        }


        Logger.LogInformation("Validated UDAP signed_metadata from {Idp}", idp);
        Logger.LogDebug("UDAP Server Metadata: {Metadata}", JsonSerializer.Serialize(
            _udapClient.UdapServerMetadata,
            IndentedJsonOptions));

        //
        // if not registered with IdP, then register.
        //

        // A registration belongs to one IdP and one community, so look it up by both: a request for another
        // community must neither reuse this one nor be able to disable it.
        await _certificateStore.Resolve(Context.RequestAborted);
        var communityName = communityParam ?? _certificateStore.IssuedCertificates.First().Community; //TODO: query by
        var communityId = await _udapClientRegistrationStore.GetCommunityId(communityName, Context.RequestAborted);

        if (communityId == null)
        {
            Logger.LogInformation(
                "Tiered Oauth: Cannot find communityId for community: {communityName}",
                communityName);
            //Todo: return strategy?
            return;
        }

        var idpClient = await _udapClientRegistrationStore.FindTieredClient(idp, communityId.Value, Context.RequestAborted);

        var idpClientId = null as string;

        if (idpClient != null)
        {
            idpClientId = idpClient.ClientId;
        }

        // Register with the IdP only when this server has no enabled registration there yet. The request
        // cannot force a re-registration.
        if (idpClient == null || !idpClient.Enabled)
        {
            var document = await _udapClient.RegisterTieredClient(
                resourceHolderRedirectUrl,

                // Each signing certificate is followed by its issuing intermediate(s); UdapClient places the
                // intermediate after the signing certificate in the x5c header.
                communityParam == null
                    ?
                    _certificateStore.IssuedCertificates.First().GetX5cCertificates()
                    :
                    _certificateStore.IssuedCertificates.Where(ic => ic.Community == communityParam)
                        .SelectMany(ic => ic.GetX5cCertificates()),

                OptionsMonitor.CurrentValue.Scope.ToSpaceSeparatedString(),
                Context.RequestAborted);

            if (document.GetError() != null)
            {
                Logger.LogWarning(
                    "Tiered OAuth: registration at IdP {Idp} failed. Error: {Error}, Description: {Description}",
                    idp, document.GetError(), document.GetErrorDescription());

                // No client_id to use with this IdP, so there is nothing to send the user on to it with.
                await RejectWithInvalidIdp(
                    properties,
                    $"Registration at the identity provider failed: {document.GetError()}: {document.GetErrorDescription()}");
                return;
            }

            // Use the client_id the IdP just issued: after a reset it need not be the one stored before.
            idpClientId = document.ClientId;

            var tokenHandler = new JsonWebTokenHandler();
            var jsonWebToken = tokenHandler.ReadJsonWebToken(document.SoftwareStatement);
            var publicCert = jsonWebToken.GetPublicCertificate() ?? throw new MissingFieldException("Missing x5c public certificate");
            var tieredClient = new TieredClient
            {
                ClientName = document.ClientName,
                ClientId = document.ClientId,
                IdPBaseUrl = idp,
                RedirectUri = clientRedirectUrl,
                // The issuer the IdP registered: one of the certificate's URI SANs, which need not be the first SAN.
                ClientUriSan = jsonWebToken.Issuer,
                CommunityId = communityId.Value,
                Enabled = true,
                TokenEndpoint = properties.Parameters[UdapConstants.Discovery.TokenEndpoint] as string ?? throw new InvalidOperationException("Missing IdP token endpoint."),
            };
            
            await _udapClientRegistrationStore.UpsertTieredClient(tieredClient, Context.RequestAborted);
        }



        properties.SetString("client_id", idpClientId);
        // Kept in the protected state so the callback finds this IdP's registration, not another IdP's that was
        // issued the same client_id.
        properties.SetString(IdPBaseUrlItem, idp);

        await base.HandleChallengeAsync(properties);
    }

    private const string IdPBaseUrlItem = "idp_base_url";

    /// <summary>The <c>invalid_idp</c> extension error code of UDAP Tiered OAuth.</summary>
    private const string InvalidIdpError = "invalid_idp";

    private const int MaxErrorDetailLength = 300;

    /// <summary>
    /// Rejects the client app's authorization request with <c>invalid_idp</c>, as SSRAA allows when the data holder
    /// "does not have and cannot obtain a client_id to use with the IdP". The error goes to the client's
    /// redirect_uri as in RFC 6749 section 4.1.2.1, so the app can try another IdP or sign in without Tiered OAuth.
    /// The redirect_uri and state are taken from IdentityServer's validated authorization context; without one the
    /// answer is a 400 and nothing is redirected.
    /// </summary>
    private async Task RejectWithInvalidIdp(AuthenticationProperties properties, string detail)
    {
        if (detail.Length > MaxErrorDetailLength)
        {
            detail = detail[..MaxErrorDetailLength];
        }

        var description = $"The requested identity provider cannot be used to sign in to this system. {detail}";

        var interactionService = Context.RequestServices.GetService<IIdentityServerInteractionService>();
        var authorizationContext = interactionService == null
            ? null
            : await interactionService.GetAuthorizationContextAsync(properties.Items["returnUrl"], Context.RequestAborted);

        if (authorizationContext == null || string.IsNullOrEmpty(authorizationContext.RedirectUri))
        {
            Response.StatusCode = StatusCodes.Status400BadRequest;
            await Response.WriteAsJsonAsync(new Dictionary<string, string>
            {
                [OidcConstants.AuthorizeResponse.Error] = InvalidIdpError,
                [OidcConstants.AuthorizeResponse.ErrorDescription] = description
            }, Context.RequestAborted);
            return;
        }

        var parameters = new Dictionary<string, string?>
        {
            [OidcConstants.AuthorizeResponse.Error] = InvalidIdpError,
            [OidcConstants.AuthorizeResponse.ErrorDescription] = description
        };

        var state = authorizationContext.Parameters[OidcConstants.AuthorizeRequest.State];
        if (!string.IsNullOrEmpty(state))
        {
            parameters[OidcConstants.AuthorizeResponse.State] = state;
        }

        var useFragment = string.Equals(
            authorizationContext.Parameters[OidcConstants.AuthorizeRequest.ResponseMode],
            OidcConstants.ResponseModes.Fragment,
            StringComparison.Ordinal);

        Response.Redirect(useFragment
            ? authorizationContext.RedirectUri + "#" + QueryHelpers.AddQueryString(string.Empty, parameters).TrimStart('?')
            : QueryHelpers.AddQueryString(authorizationContext.RedirectUri, parameters));
    }

    /// <summary>
    /// The registration named by the protected state: by client_id and IdP base URL, or by client_id alone for a
    /// state issued before the IdP base URL was kept in it.
    /// </summary>
    private Task<TieredClient?> FindStateTieredClient(AuthenticationProperties properties, string clientId)
    {
        return properties.Items.TryGetValue(IdPBaseUrlItem, out var idpBaseUrl) && !string.IsNullOrEmpty(idpBaseUrl)
            ? _udapClientRegistrationStore.FindTieredClientById(clientId, idpBaseUrl, Context.RequestAborted)
            : _udapClientRegistrationStore.FindTieredClientById(clientId, Context.RequestAborted);
    }


    private static void AddQueryString<T>(
        IDictionary<string, string> queryStrings,
        AuthenticationProperties properties,
        string name,
        Func<T, string?> formatter,
        T defaultValue,
        bool retainAuthProperty = false)
    {
        string? value;
        var parameterValue = properties.GetParameter<T>(name);

        if (parameterValue != null)
        {
            value = formatter(parameterValue);
        }
        else if (!properties.Items.TryGetValue(name, out value))
        {
            value = formatter(defaultValue);
        }

        if (!retainAuthProperty)
        {
            // Remove the parameter from AuthenticationProperties so it won't be serialized into the state
            properties.Items.Remove(name);
        }
        
        if (value != null)
        {
            queryStrings[name] = value;
        }
    }

    private static void AddQueryString(
        IDictionary<string, string> queryStrings,
        AuthenticationProperties properties,
        string name,
        bool retainAuthProperty = false,
        string? defaultValue = null)
        => AddQueryString(queryStrings, properties, name, x => x, defaultValue, retainAuthProperty);
}