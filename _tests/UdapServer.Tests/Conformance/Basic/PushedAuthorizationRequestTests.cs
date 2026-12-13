#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Duende.IdentityModel.Client;
using Duende.IdentityServer.Models;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Udap.Client;
using Udap.Client.Extensions;
using Udap.Common.Models;
using Udap.Model;
using Udap.Model.Access;
using Udap.Model.Registration;
using Udap.Model.UdapAuthenticationExtensions;
using Udap.Server.Configuration;
using Udap.Server.Validation;
using UdapServer.Tests.Common;
using Xunit.Abstractions;

namespace UdapServer.Tests.Conformance.Basic;

/// <summary>
/// Pushed Authorization Requests (RFC 9126) from a UDAP client, in the "PAR without JAR" form of the
/// "UDAP JWT-Based Pushed Authorization Requests" working paper (2026-12-07): the authorization parameters
/// are pushed in the form body, the client authenticates with its UDAP Authentication Token, and the
/// Authorization Extension Objects ride in that token.
/// </summary>
[Collection("Udap.Auth.Server")]
public class PushedAuthorizationRequestTests
{
    private const string Community = "udap://fhirlabs.net";
    private const string ParEndpoint = IdentityServerPipeline.BaseUrl + "/connect/par";
    private const string RedirectUri = "https://code_client/callback";
    private const string TreatmentPurpose = "urn:oid:2.16.840.1.113883.5.8#TREAT";
    private readonly ITestOutputHelper _testOutputHelper;

    public PushedAuthorizationRequestTests(ITestOutputHelper testOutputHelper)
    {
        _testOutputHelper = testOutputHelper;
    }

    [Fact]
    public async Task Par_ThenAuthorize_ThenToken_Succeeds_AndCarriesExtensionsFromPar()
    {
        var pipeline = BuildPipeline();
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);
        var pkce = new Pkce();

        var parRequest = PushedAuthorizationRequestBuilder.Create(clientId, ParEndpoint, clientCert)
            .WithScope("openid")
            .WithRedirectUri(RedirectUri)
            .WithState(Guid.NewGuid().ToString())
            .WithCodeChallenge(pkce.CodeChallenge)
            .WithExtension(UdapConstants.UdapAuthorizationExtensions.Hl7B2B, B2B())
            .Build();

        var parResponse = await pipeline.BackChannelClient.PushAuthorizationAsync(parRequest);

        Assert.False(parResponse.IsError, parResponse.Raw);
        Assert.Equal(HttpStatusCode.Created, parResponse.HttpStatusCode);
        Assert.StartsWith("urn:ietf:params:oauth:request_uri:", parResponse.RequestUri);
        Assert.Equal(60, parResponse.ExpiresIn);

        // The authorization request carries only client_id and request_uri; state was pushed.
        var code = await AuthorizeWithRequestUri(pipeline, clientId, parResponse.RequestUri!);

        var tokenRequest = AccessTokenRequestForAuthorizationCodeBuilder
            .Create(clientId, IdentityServerPipeline.TokenEndpoint, clientCert, RedirectUri, code)
            .Build();
        tokenRequest.CodeVerifier = pkce.CodeVerifier;

        var tokenResponse = await pipeline.BackChannelClient.ExchangeCodeForTokenResponse(tokenRequest);

        Assert.False(tokenResponse.IsError, tokenResponse.Raw);
        Assert.NotNull(tokenResponse.AccessToken);

        // The token request had no extensions: purpose_of_use comes from the hl7-b2b object pushed with the PAR.
        Assert.Equal(TreatmentPurpose, ReadClaim(tokenResponse.AccessToken!, UdapConstants.JwtClaimTypes.PurposeOfUse));
    }

    [Theory]
    [InlineData(IdentityServerPipeline.BaseUrl)]
    [InlineData(IdentityServerPipeline.TokenEndpoint)]
    [InlineData(ParEndpoint)]
    public async Task Par_AcceptsBaseUrl_TokenEndpoint_OrParEndpoint_AsAudience(string audience)
    {
        var pipeline = BuildPipeline();
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parRequest = BasicParRequest(clientId, clientCert).WithAudience(audience).Build();
        var parResponse = await pipeline.BackChannelClient.PushAuthorizationAsync(parRequest);

        Assert.False(parResponse.IsError, parResponse.Raw);
    }

    [Fact]
    public async Task Par_RejectsAnAudienceThatIsNotThisServer()
    {
        var pipeline = BuildPipeline();
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parRequest = BasicParRequest(clientId, clientCert).WithAudience("https://other-server/connect/par").Build();
        var parResponse = await pipeline.BackChannelClient.PushAuthorizationAsync(parRequest);

        Assert.True(parResponse.IsError);
        Assert.Equal("invalid_client", parResponse.Error);
        Assert.Contains("error_description", parResponse.Raw);
    }

    [Fact]
    public async Task Par_WithoutState_IsRejected_WhenStateIsRequired()
    {
        var pipeline = BuildPipeline();
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parRequest = BasicParRequest(clientId, clientCert).WithState(null).Build();
        var parResponse = await pipeline.BackChannelClient.PushAuthorizationAsync(parRequest);

        Assert.True(parResponse.IsError);
        Assert.Equal("invalid_request", parResponse.Error);
        Assert.Contains("Missing state", parResponse.Raw);
    }

    [Fact]
    public async Task Par_MissingRequiredExtension_IsRejectedBeforeTheUserIsInvolved()
    {
        var pipeline = BuildPipeline(services =>
            services.AddSingleton<ICommunityTokenValidator>(new RequireB2BValidator()));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parRequest = BasicParRequest(clientId, clientCert).Build();
        var parResponse = await pipeline.BackChannelClient.PushAuthorizationAsync(parRequest);

        Assert.True(parResponse.IsError);
        Assert.Equal(HttpStatusCode.BadRequest, parResponse.HttpStatusCode);
        Assert.Equal("invalid_request", parResponse.Error);
        Assert.Contains(UdapConstants.UdapAuthorizationExtensions.Hl7B2B, parResponse.Raw);
    }

    [Fact]
    public async Task Token_AfterPar_SatisfiesARequiredExtension_WithoutSendingItAgain()
    {
        var pipeline = BuildPipeline(services =>
            services.AddSingleton<ICommunityTokenValidator>(new RequireB2BValidator()));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);
        var pkce = new Pkce();

        var parRequest = BasicParRequest(clientId, clientCert, pkce)
            .WithExtension(UdapConstants.UdapAuthorizationExtensions.Hl7B2B, B2B())
            .Build();
        var parResponse = await pipeline.BackChannelClient.PushAuthorizationAsync(parRequest);
        Assert.False(parResponse.IsError, parResponse.Raw);

        var code = await AuthorizeWithRequestUri(pipeline, clientId, parResponse.RequestUri!);

        var tokenRequest = AccessTokenRequestForAuthorizationCodeBuilder
            .Create(clientId, IdentityServerPipeline.TokenEndpoint, clientCert, RedirectUri, code)
            .Build();
        tokenRequest.CodeVerifier = pkce.CodeVerifier;

        var tokenResponse = await pipeline.BackChannelClient.ExchangeCodeForTokenResponse(tokenRequest);

        Assert.False(tokenResponse.IsError, tokenResponse.Raw);
    }

    [Fact]
    public async Task Token_AfterPar_RejectsExtensionsSentAgain()
    {
        var pipeline = BuildPipeline();
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);
        var pkce = new Pkce();

        var parRequest = BasicParRequest(clientId, clientCert, pkce)
            .WithExtension(UdapConstants.UdapAuthorizationExtensions.Hl7B2B, B2B())
            .Build();
        var parResponse = await pipeline.BackChannelClient.PushAuthorizationAsync(parRequest);
        Assert.False(parResponse.IsError, parResponse.Raw);

        var code = await AuthorizeWithRequestUri(pipeline, clientId, parResponse.RequestUri!);

        var tokenRequest = AccessTokenRequestForAuthorizationCodeBuilder
            .Create(clientId, IdentityServerPipeline.TokenEndpoint, clientCert, RedirectUri, code)
            .WithExtension(UdapConstants.UdapAuthorizationExtensions.Hl7B2B, B2B())
            .Build();
        tokenRequest.CodeVerifier = pkce.CodeVerifier;

        var tokenResponse = await pipeline.BackChannelClient.ExchangeCodeForTokenResponse(tokenRequest);

        Assert.True(tokenResponse.IsError);
        Assert.Equal("invalid_request", tokenResponse.Error);
        Assert.Contains("must not be sent again", tokenResponse.ErrorDescription);
    }

    [Fact]
    public async Task Token_RejectsTheAuthenticationTokenAlreadyUsedAtPar()
    {
        var pipeline = BuildPipeline();
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);
        var pkce = new Pkce();

        // aud is the token endpoint, which the PAR endpoint accepts, so only the reuse can fail the token request.
        var parRequest = BasicParRequest(clientId, clientCert, pkce)
            .WithAudience(IdentityServerPipeline.TokenEndpoint)
            .Build();
        var parResponse = await pipeline.BackChannelClient.PushAuthorizationAsync(parRequest);
        Assert.False(parResponse.IsError, parResponse.Raw);

        var code = await AuthorizeWithRequestUri(pipeline, clientId, parResponse.RequestUri!);

        var tokenRequest = AccessTokenRequestForAuthorizationCodeBuilder
            .Create(clientId, IdentityServerPipeline.TokenEndpoint, clientCert, RedirectUri, code)
            .Build();
        tokenRequest.CodeVerifier = pkce.CodeVerifier;
        tokenRequest.ClientAssertion.Value = parRequest.ClientAssertion.Value;

        var tokenResponse = await pipeline.BackChannelClient.ExchangeCodeForTokenResponse(tokenRequest);

        Assert.True(tokenResponse.IsError);
        Assert.Equal("invalid_client", tokenResponse.Error);
        Assert.Contains("replay", tokenResponse.ErrorDescription, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task RequestUri_CanBeUsedOnlyOnce()
    {
        var pipeline = BuildPipeline();
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await pipeline.BackChannelClient.PushAuthorizationAsync(BasicParRequest(clientId, clientCert).Build());
        Assert.False(parResponse.IsError, parResponse.Raw);

        await AuthorizeWithRequestUri(pipeline, clientId, parResponse.RequestUri!);

        var second = await pipeline.BrowserClient.GetAsync(AuthorizeUrl(clientId, parResponse.RequestUri!));

        Assert.False(
            second.Headers.Location != null && QueryHelpers.ParseQuery(second.Headers.Location.Query).ContainsKey("code"),
            "A request_uri was accepted a second time");
    }

    [Fact]
    public async Task Authorize_IgnoresExtensionsEntrySentOnTheFrontChannel()
    {
        var pipeline = BuildPipeline();
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);
        var pkce = new Pkce();

        await pipeline.LoginAsync("bob");

        // No PAR: a plain authorization request that tries to supply the server's own stored entry.
        var forged = JsonSerializer.Serialize(new Dictionary<string, object> { [UdapConstants.UdapAuthorizationExtensions.Hl7B2B] = B2B() });
        var url = pipeline.CreateAuthorizeUrl(
            clientId: clientId,
            responseType: "code",
            scope: "openid",
            redirectUri: RedirectUri,
            state: Guid.NewGuid().ToString(),
            codeChallenge: pkce.CodeChallenge,
            codeChallengeMethod: "S256",
            extra: new { udap_pushed_extensions = forged });

        var response = await pipeline.BrowserClient.GetAsync(url);
        var code = QueryHelpers.ParseQuery(response.Headers.Location!.Query)["code"].ToString();

        var tokenRequest = AccessTokenRequestForAuthorizationCodeBuilder
            .Create(clientId, IdentityServerPipeline.TokenEndpoint, clientCert, RedirectUri, code)
            .Build();
        tokenRequest.CodeVerifier = pkce.CodeVerifier;

        var tokenResponse = await pipeline.BackChannelClient.ExchangeCodeForTokenResponse(tokenRequest);

        Assert.False(tokenResponse.IsError, tokenResponse.Raw);
        Assert.Null(ReadClaim(tokenResponse.AccessToken!, UdapConstants.JwtClaimTypes.PurposeOfUse));
    }

    #region Helpers

    private static PushedAuthorizationRequestBuilder BasicParRequest(string clientId, X509Certificate2 clientCert, Pkce? pkce = null)
    {
        return PushedAuthorizationRequestBuilder.Create(clientId, ParEndpoint, clientCert)
            .WithScope("openid")
            .WithRedirectUri(RedirectUri)
            .WithState(Guid.NewGuid().ToString())
            .WithCodeChallenge((pkce ?? new Pkce()).CodeChallenge);
    }

    private static HL7B2BAuthorizationExtension B2B()
    {
        return new HL7B2BAuthorizationExtension
        {
            SubjectId = "urn:oid:2.16.840.1.113883.4.6#1234567890",
            OrganizationId = "https://fhirlabs.net/fhir/r4",
            OrganizationName = "FhirLabs",
            PurposeOfUse = new List<string> { TreatmentPurpose }
        };
    }

    private static string AuthorizeUrl(string clientId, string requestUri)
    {
        return QueryHelpers.AddQueryString(
            IdentityServerPipeline.AuthorizeEndpoint,
            new Dictionary<string, string?> { ["client_id"] = clientId, ["request_uri"] = requestUri });
    }

    private async Task<string> AuthorizeWithRequestUri(UdapAuthServerPipeline pipeline, string clientId, string requestUri)
    {
        await pipeline.LoginAsync("bob");

        pipeline.BrowserClient.AllowAutoRedirect = false;
        var response = await pipeline.BrowserClient.GetAsync(AuthorizeUrl(clientId, requestUri));

        if (response.Headers.Location == null)
        {
            _testOutputHelper.WriteLine(await response.Content.ReadAsStringAsync());
        }

        Assert.Equal(HttpStatusCode.SeeOther, response.StatusCode);
        Assert.StartsWith(RedirectUri, response.Headers.Location!.ToString());

        var query = QueryHelpers.ParseQuery(response.Headers.Location.Query);
        Assert.True(query.ContainsKey("code"), response.Headers.Location.ToString());
        Assert.True(query.ContainsKey("state"), "state pushed with the PAR must come back on the redirect");

        return query["code"].ToString();
    }

    private static async Task<string> RegisterAuthorizationCodeClient(UdapAuthServerPipeline pipeline, X509Certificate2 clientCert)
    {
        var signedSoftwareStatement = UdapDcrBuilderForAuthorizationCode
            .Create(clientCert)
            .WithAudience(UdapAuthServerPipeline.RegistrationEndpoint)
            .WithExpiration(TimeSpan.FromMinutes(5))
            .WithJwtId()
            .WithClientName("pushed authorization request test")
            .WithLogoUri("https://avatars.githubusercontent.com/u/77421324?s=48&v=4")
            .WithContacts(new HashSet<string> { "mailto:Joseph.Shook@Surescripts.com" })
            .WithTokenEndpointAuthMethod(UdapConstants.RegistrationDocumentValues.TokenEndpointAuthMethodValue)
            .WithScope("openid")
            .WithResponseTypes(new List<string> { "code" })
            .WithRedirectUrls(new List<string> { RedirectUri })
            .BuildSoftwareStatement();

        var requestBody = new UdapRegisterRequest(
            signedSoftwareStatement,
            UdapConstants.UdapVersionsSupportedValue,
            Array.Empty<string>());

        var response = await pipeline.BrowserClient.PostAsync(
            UdapAuthServerPipeline.RegistrationEndpoint,
            new StringContent(JsonSerializer.Serialize(requestBody), new MediaTypeHeaderValue("application/json")));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var resultDocument = await response.Content.ReadFromJsonAsync<UdapDynamicClientRegistrationDocument>();

        return resultDocument!.ClientId!;
    }

    private static X509Certificate2 LoadClientCert()
    {
#if NET9_0_OR_GREATER
        return X509CertificateLoader.LoadPkcs12FromFile("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");
#else
        return new X509Certificate2("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");
#endif
    }

    private static string? ReadClaim(string accessToken, string claimType)
    {
        var jwt = new JwtSecurityToken(accessToken);
        return jwt.Claims.FirstOrDefault(c => c.Type == claimType)?.Value;
    }

    private static UdapAuthServerPipeline BuildPipeline(Action<IServiceCollection>? configureServices = null)
    {
        var serverSettings = new ServerSettings
        {
            DefaultSystemScopes = "udap",
            DefaultUserScopes = "udap",
            RequireConsent = false
        };

        var pipeline = new UdapAuthServerPipeline();

#if NET9_0_OR_GREATER
        var sureFhirLabsAnchor = X509CertificateLoader.LoadCertificateFromFile("CertStore/anchors/SureFhirLabs_CA.cer");
        var intermediateCert = X509CertificateLoader.LoadCertificateFromFile("CertStore/intermediates/SureFhirLabs_Intermediate.cer");
#else
        var sureFhirLabsAnchor = new X509Certificate2("CertStore/anchors/SureFhirLabs_CA.cer");
        var intermediateCert = new X509Certificate2("CertStore/intermediates/SureFhirLabs_Intermediate.cer");
#endif

        pipeline.OnPostConfigureServices += services =>
        {
            services.AddSingleton(serverSettings);
            services.AddSingleton<IOptionsMonitor<ServerSettings>>(
                new OptionsMonitorForTests<ServerSettings>(serverSettings));

            configureServices?.Invoke(services);
        };

        pipeline.OnPreConfigureServices += (_, s) =>
        {
            s.AddSingleton(pipeline.Clients);
        };

        pipeline.Initialize(enableLogging: true);
        pipeline.BrowserClient.AllowAutoRedirect = false;

        // The working paper's example: a request_uri lives for 60 seconds.
        pipeline.Options.PushedAuthorization.Lifetime = 60;

        pipeline.Communities.Add(new Community
        {
            Name = Community,
            Enabled = true,
            Default = true,
            Anchors =
            [
                new Anchor(sureFhirLabsAnchor, Community)
                {
                    BeginDate = sureFhirLabsAnchor.NotBefore.ToUniversalTime(),
                    EndDate = sureFhirLabsAnchor.NotAfter.ToUniversalTime(),
                    Name = sureFhirLabsAnchor.Subject,
                    Enabled = true,
                    Intermediates = new List<Intermediate>
                    {
                        new Intermediate(intermediateCert)
                        {
                            BeginDate = intermediateCert.NotBefore.ToUniversalTime(),
                            EndDate = intermediateCert.NotAfter.ToUniversalTime(),
                            Name = intermediateCert.Subject,
                            Enabled = true
                        }
                    }
                }
            ]
        });

        pipeline.IdentityScopes.Add(new IdentityResources.OpenId());
        pipeline.IdentityScopes.Add(new IdentityResources.Profile());

        pipeline.Users.Add(new Duende.IdentityServer.Test.TestUser
        {
            SubjectId = "bob",
            Username = "bob",
            Claims =
            [
                new System.Security.Claims.Claim("name", "Bob Loblaw"),
                new System.Security.Claims.Claim("email", "bob@loblaw.com")
            ]
        });

        return pipeline;
    }

    private sealed class RequireB2BValidator : ICommunityTokenValidator
    {
        public bool AppliesToCommunity(string communityName) => communityName == Community;

        public CommunityValidationRules? GetValidationRules(string? grantType) => new()
        {
            RequiredExtensions = new HashSet<string> { UdapConstants.UdapAuthorizationExtensions.Hl7B2B }
        };

        public Task<AuthorizationExtensionValidationResult> ValidateAsync(UdapAuthorizationExtensionValidationContext context)
            => Task.FromResult(AuthorizationExtensionValidationResult.Success());
    }

    #endregion
}
