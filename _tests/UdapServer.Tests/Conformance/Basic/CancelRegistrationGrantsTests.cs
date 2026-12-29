#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Duende.IdentityModel;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Stores;
using Duende.IdentityServer.Test;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Udap.Client;
using Udap.Client.Configuration;
using Udap.Common.Models;
using Udap.Model;
using Udap.Model.Access;
using Udap.Model.Registration;
using Udap.Model.Statement;
using Udap.Server.Configuration;
using UdapServer.Tests.Common;

namespace UdapServer.Tests.Conformance.Basic;

/// <summary>
/// Cancelling a registration (empty grant_types) removes the client, which already stops its tokens at this
/// server, and removes the grants stored for it (RFC 7592 section 2.3).
/// </summary>
[Collection("Udap.Auth.Server")]
public class CancelRegistrationGrantsTests
{
    private const string TokenEndpoint = "https://server/connect/token";
    private const string UserInfoEndpoint = "https://server/connect/userinfo";
    private const string RedirectUri = "https://code_client/callback";
    private const string OtherClientId = "another_client";

    private readonly UdapAuthServerPipeline _mockPipeline = new UdapAuthServerPipeline();

    public CancelRegistrationGrantsTests()
    {
        var sureFhirLabsAnchor = X509CertificateLoader.LoadCertificateFromFile("CertStore/anchors/SureFhirLabs_CA.cer");
        var intermediateCert = X509CertificateLoader.LoadCertificateFromFile("CertStore/intermediates/SureFhirLabs_Intermediate.cer");

        _mockPipeline.OnPostConfigureServices += s =>
        {
            s.AddSingleton<ServerSettings>(new ServerSettings
            {
                DefaultUserScopes = "user/*.read",
                DefaultSystemScopes = "system/*.read",
                SsraaVersion = SsraaVersion.V2_0,
                RequireConsent = false
            });

            s.AddSingleton<UdapClientOptions>(new UdapClientOptions
            {
                ClientName = "Mock Client",
                Contacts = new HashSet<string> { "mailto:Joseph.Shook@Surescripts.com", "mailto:JoeShook@gmail.com" }
            });
        };

        _mockPipeline.OnPreConfigureServices += (_, s) =>
        {
            // Clients as List<Client>, so InMemoryUdapClientRegistrationStore can add and remove them.
            s.AddSingleton(_mockPipeline.Clients);

            s.AddScoped<IUdapClient>(sp => new UdapClient(
                _mockPipeline.BackChannelClient,
                sp.GetRequiredService<UdapClientDiscoveryValidator>(),
                sp.GetRequiredService<IOptionsMonitor<UdapClientOptions>>(),
                sp.GetRequiredService<ILogger<UdapClient>>()));
        };

        _mockPipeline.Initialize(enableLogging: true);
        _mockPipeline.BrowserClient.AllowAutoRedirect = false;

        _mockPipeline.Communities.Add(new Community
        {
            Name = "udap://fhirlabs.net",
            Enabled = true,
            Default = true,
            Anchors = [new Anchor(sureFhirLabsAnchor, "udap://fhirlabs.net")
            {
                BeginDate = sureFhirLabsAnchor.NotBefore.ToUniversalTime(),
                EndDate = sureFhirLabsAnchor.NotAfter.ToUniversalTime(),
                Name = sureFhirLabsAnchor.Subject,
                Enabled = true,
                Intermediates = new List<Intermediate>()
                {
                    new Intermediate(intermediateCert)
                    {
                        BeginDate = intermediateCert.NotBefore.ToUniversalTime(),
                        EndDate = intermediateCert.NotAfter.ToUniversalTime(),
                        Name = intermediateCert.Subject,
                        Enabled = true
                    }
                }
            }]
        });

        _mockPipeline.IdentityScopes.Add(new IdentityResources.OpenId());
        _mockPipeline.IdentityScopes.Add(new IdentityResources.Profile());
        _mockPipeline.ApiScopes.Add(new ApiScope("user/*.read"));
        _mockPipeline.ApiScopes.Add(new ApiScope("udap"));

        _mockPipeline.Users.Add(new TestUser
        {
            SubjectId = "bob",
            Username = "bob",
            Claims = [new Claim("name", "Bob Loblaw")]
        });
    }

    [Fact]
    public async Task CancelRegistration_StopsTheClientsTokens_AndRemovesItsPersistedGrants()
    {
        var clientCert = X509CertificateLoader.LoadPkcs12FromFile("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");
        var grantStore = _mockPipeline.Resolve<IPersistedGrantStore>();

        //
        // Register, sign in and get an access token and a refresh token
        //
        var signedSoftwareStatement = UdapDcrBuilderForAuthorizationCode
            .Create(clientCert)
            .WithAudience(UdapAuthServerPipeline.RegistrationEndpoint)
            .WithExpiration(TimeSpan.FromMinutes(5))
            .WithJwtId()
            .WithClientName("mock test")
            .WithLogoUri("https://avatars.githubusercontent.com/u/77421324?s=48&v=4")
            .WithContacts(new HashSet<string> { "mailto:Joseph.Shook@Surescripts.com" })
            .WithTokenEndpointAuthMethod(UdapConstants.RegistrationDocumentValues.TokenEndpointAuthMethodValue)
            .WithScope("openid")
            .WithResponseTypes(new List<string> { "code" })
            .WithRedirectUrls(new List<string> { RedirectUri })
            .WithGrantType("refresh_token")
            .BuildSoftwareStatement();

        var response = await Register(signedSoftwareStatement);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var clientId = (await response.Content.ReadFromJsonAsync<UdapDynamicClientRegistrationDocument>())!.ClientId!;

        await _mockPipeline.LoginAsync("bob");
        var udapClient = _mockPipeline.Resolve<IUdapClient>();
        var pkce = udapClient.GeneratePkce();

        var url = _mockPipeline.CreateAuthorizeUrl(
            clientId: clientId,
            responseType: "code",
            scope: "openid offline_access",
            redirectUri: RedirectUri,
            state: Guid.NewGuid().ToString(),
            nonce: Guid.NewGuid().ToString(),
            codeChallenge: pkce.CodeChallenge,
            codeChallengeMethod: OidcConstants.CodeChallengeMethods.Sha256);

        response = await _mockPipeline.BrowserClient.GetAsync(url);
        Assert.Equal(HttpStatusCode.SeeOther, response.StatusCode);
        var queryParams = QueryHelpers.ParseQuery(response.Headers.Location!.Query);

        var tokenRequest = AccessTokenRequestForAuthorizationCodeBuilder.Create(
                clientId,
                TokenEndpoint,
                clientCert,
                RedirectUri,
                queryParams.First(p => p.Key == "code").Value)
            .Build();
        tokenRequest.CodeVerifier = pkce.CodeVerifier;

        var tokenResponse = await udapClient.ExchangeCodeForTokenResponse(tokenRequest);
        Assert.False(tokenResponse.IsError, tokenResponse.Error);
        var accessToken = tokenResponse.AccessToken!;
        var refreshToken = tokenResponse.RefreshToken!;
        Assert.NotNull(refreshToken);

        // A grant of some other client, which the cancellation must leave alone.
        await grantStore.StoreAsync(new PersistedGrant
        {
            Key = "another_client_grant",
            Type = "refresh_token",
            ClientId = OtherClientId,
            SubjectId = "bob",
            CreationTime = DateTime.UtcNow,
            Expiration = DateTime.UtcNow.AddHours(1),
            Data = "{}"
        }, CancellationToken.None);

        //
        // Before cancellation the tokens work and the refresh token is stored
        //
        response = await RefreshAsync(clientId, clientCert, refreshToken);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using (var refreshed = JsonDocument.Parse(await response.Content.ReadAsStringAsync()))
        {
            // The refresh token may be rotated; carry on with the current one.
            if (refreshed.RootElement.TryGetProperty("refresh_token", out var rotated))
            {
                refreshToken = rotated.GetString()!;
            }
        }

        Assert.Equal(HttpStatusCode.OK, (await UserInfoAsync(accessToken)).StatusCode);
        Assert.NotEmpty(await GrantsOf(grantStore, clientId));

        //
        // Cancel the registration
        //
        var cancelDocument = UdapDcrBuilderForAuthorizationCode
            .Cancel(clientCert)
            .WithAudience(UdapAuthServerPipeline.RegistrationEndpoint)
            .WithExpiration(TimeSpan.FromMinutes(5))
            .WithJwtId()
            .WithClientName("mock test")
            .WithLogoUri("https://avatars.githubusercontent.com/u/77421324?s=48&v=4")
            .WithContacts(new HashSet<string> { "mailto:Joseph.Shook@Surescripts.com" })
            .WithTokenEndpointAuthMethod(UdapConstants.RegistrationDocumentValues.TokenEndpointAuthMethodValue)
            .WithScope("")
            .WithResponseTypes(new List<string> { "code" })
            .WithRedirectUrls(new List<string> { RedirectUri })
            .Build();

        response = await Register(
            SignedSoftwareStatementBuilder<UdapDynamicClientRegistrationDocument>
                .Create(clientCert, cancelDocument)
                .Build());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Empty(_mockPipeline.Clients);

        //
        // After cancellation: the refresh token and the access token are refused, and no grants are left
        //
        response = await RefreshAsync(clientId, clientCert, refreshToken);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using (var error = JsonDocument.Parse(await response.Content.ReadAsStringAsync()))
        {
            Assert.Equal(OidcConstants.TokenErrors.InvalidClient, error.RootElement.GetProperty("error").GetString());
        }

        Assert.Equal(HttpStatusCode.Unauthorized, (await UserInfoAsync(accessToken)).StatusCode);

        Assert.Empty(await GrantsOf(grantStore, clientId));
        Assert.Single(await GrantsOf(grantStore, OtherClientId));
    }

    private Task<HttpResponseMessage> Register(string signedSoftwareStatement)
    {
        var requestBody = new UdapRegisterRequest
        (
            signedSoftwareStatement,
            UdapConstants.UdapVersionsSupportedValue,
            Array.Empty<string>()
        );

        return _mockPipeline.BrowserClient.PostAsync(
            UdapAuthServerPipeline.RegistrationEndpoint,
            new StringContent(JsonSerializer.Serialize(requestBody), new MediaTypeHeaderValue("application/json")));
    }

    private Task<HttpResponseMessage> RefreshAsync(string clientId, X509Certificate2 clientCert, string refreshToken)
    {
        // Only the signed client assertion is taken from this request; the code and redirect URI are not sent.
        var assertion = AccessTokenRequestForAuthorizationCodeBuilder
            .Create(clientId, TokenEndpoint, clientCert, RedirectUri, "unused")
            .Build()
            .ClientAssertion;

        return _mockPipeline.BackChannelClient.PostAsync(TokenEndpoint,
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = OidcConstants.GrantTypes.RefreshToken,
                ["refresh_token"] = refreshToken,
                ["client_assertion_type"] = assertion.Type!,
                ["client_assertion"] = assertion.Value!,
                ["udap"] = UdapConstants.UdapVersionsSupportedValue
            }));
    }

    private Task<HttpResponseMessage> UserInfoAsync(string accessToken)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, UserInfoEndpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        return _mockPipeline.BackChannelClient.SendAsync(request);
    }

    private static async Task<List<PersistedGrant>> GrantsOf(IPersistedGrantStore grantStore, string clientId)
    {
        return (await grantStore.GetAllAsync(new PersistedGrantFilter { ClientId = clientId }, CancellationToken.None)).ToList();
    }
}
