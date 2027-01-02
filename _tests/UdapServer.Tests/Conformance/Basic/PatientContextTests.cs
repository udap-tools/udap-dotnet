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
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Duende.IdentityModel;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Test;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Udap.Client.Configuration;
using Udap.Common.Models;
using Udap.Model;
using Udap.Model.Access;
using Udap.Model.Registration;
using Udap.Server.Configuration;
using Udap.Server.Smart;
using UdapServer.Tests.Common;

namespace UdapServer.Tests.Conformance.Basic;

/// <summary>
/// SMART App Launch patient context: the authorization server names the patient in the access token and in the
/// token response, always the same one, and only when a user granted a patient-level scope.
/// See https://hl7.org/fhir/smart-app-launch/scopes-and-launch-context.html
/// </summary>
[Collection("Udap.Auth.Server")]
public class PatientContextTests
{
    private const string RedirectUri = "https://code_client/callback";
    private const string PatientId = "alice-1";

    private readonly X509Certificate2 _clientCert =
        X509CertificateLoader.LoadPkcs12FromFile("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");

    private readonly TestUser _alice = new() { SubjectId = "alice", Username = "alice" };

    [Theory]
    [InlineData("openid launch/patient")]
    [InlineData("openid patient/Observation.rs")]
    [InlineData("openid launch/patient patient/Observation.rs user/*.read")]
    public async Task UserWithAPatient_AndAPatientLevelScope_TokenAndResponseNameThePatient(string scope)
    {
        var pipeline = BuildPipeline();
        UserIsTiedTo(PatientId);

        var issued = await AuthorizeAsync(pipeline, await RegisterAppAsync(pipeline), scope);

        issued.ShouldNamePatient(PatientId);
    }

    [Fact]
    public async Task UserWithoutAPatient_NeitherNamesOne()
    {
        var pipeline = BuildPipeline();

        var issued = await AuthorizeAsync(pipeline, await RegisterAppAsync(pipeline), "openid launch/patient patient/Observation.rs");

        issued.ShouldNameNoPatient();
    }

    [Fact]
    public async Task NoPatientLevelScope_NeitherNamesOne()
    {
        var pipeline = BuildPipeline();
        UserIsTiedTo(PatientId);

        var issued = await AuthorizeAsync(pipeline, await RegisterAppAsync(pipeline), "openid user/*.read");

        issued.ShouldNameNoPatient();
    }

    [Theory]
    [InlineData("two words")]
    [InlineData("Patient/alice-1")]
    [InlineData("65-characters-012345678901234567890123456789012345678901234567890")]
    public async Task UsersPatientIsNotAFhirId_NeitherNamesOne(string notAnId)
    {
        var pipeline = BuildPipeline();
        UserIsTiedTo(notAnId);

        var issued = await AuthorizeAsync(pipeline, await RegisterAppAsync(pipeline), "openid patient/Observation.rs");

        issued.ShouldNameNoPatient();
    }

    [Fact]
    public async Task ClientCredentials_NeitherNamesOne()
    {
        var pipeline = BuildPipeline();
        var clientId = await RegisterAsync(pipeline, UdapDcrBuilderForClientCredentials
            .Create(_clientCert)
            .WithAudience(UdapAuthServerPipeline.RegistrationEndpoint)
            .WithExpiration(TimeSpan.FromMinutes(5))
            .WithJwtId()
            .WithClientName("patient context test")
            .WithContacts(new HashSet<string> { "mailto:Joseph.Shook@Surescripts.com" })
            .WithTokenEndpointAuthMethod(UdapConstants.RegistrationDocumentValues.TokenEndpointAuthMethodValue)
            .WithScope("system/*.read patient/Observation.rs")
            .BuildSoftwareStatement());

        // The least favorable client: allowed a patient-level scope, and with a patient claim of its own.
        var client = pipeline.Clients.Single(c => c.ClientId == clientId);
        client.AllowedScopes.Add("patient/Observation.rs");
        client.ClientClaimsPrefix = null;
        client.Claims.Add(new ClientClaim("patient", PatientId));

        var issued = await RequestTokenAsync(pipeline, clientId, new()
        {
            ["grant_type"] = OidcConstants.GrantTypes.ClientCredentials,
            ["scope"] = "system/*.read patient/Observation.rs"
        });

        issued.ShouldNameNoPatient();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Refresh_KeepsThePatient_WhenTheUsersClaimChanges(bool updateClaimsOnRefresh)
    {
        var pipeline = BuildPipeline();
        UserIsTiedTo(PatientId);
        var clientId = await RegisterAppAsync(pipeline);
        pipeline.Clients.Single(c => c.ClientId == clientId).UpdateAccessTokenClaimsOnRefresh = updateClaimsOnRefresh;
        var issued = await AuthorizeAsync(pipeline, clientId, "openid patient/Observation.rs offline_access");
        issued.ShouldNamePatient(PatientId);

        UserIsTiedTo("someone-else");
        var refreshed = await RefreshAsync(pipeline, clientId, issued);
        var refreshedAgain = await RefreshAsync(pipeline, clientId, refreshed);

        refreshed.AccessToken.ShouldNotBe(issued.AccessToken);
        refreshed.ShouldNamePatient(PatientId);
        refreshedAgain.ShouldNamePatient(PatientId);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Refresh_OfAnAuthorizationWithoutAPatient_DoesNotGainOne(bool updateClaimsOnRefresh)
    {
        var pipeline = BuildPipeline();
        var clientId = await RegisterAppAsync(pipeline);
        pipeline.Clients.Single(c => c.ClientId == clientId).UpdateAccessTokenClaimsOnRefresh = updateClaimsOnRefresh;
        var issued = await AuthorizeAsync(pipeline, clientId, "openid patient/Observation.rs offline_access");

        UserIsTiedTo(PatientId);
        var refreshed = await RefreshAsync(pipeline, clientId, issued);

        refreshed.ShouldNameNoPatient();
    }

    [Fact]
    public async Task ScopeThatIssuesTheUsersPatientClaim_DoesNotRepeatIt()
    {
        var pipeline = BuildPipeline();
        ScopeIssuesUsersPatientClaim(pipeline, "patient/Observation.rs");
        UserIsTiedTo(PatientId);

        var issued = await AuthorizeAsync(pipeline, await RegisterAppAsync(pipeline), "openid patient/Observation.rs");

        issued.ShouldNamePatient(PatientId);
    }

    [Fact]
    public async Task ScopeThatIssuesTheUsersPatientClaim_DoesNotReplaceTheResolversAnswer()
    {
        var pipeline = BuildPipeline(new FixedResolver("chosen-at-sign-in"));
        ScopeIssuesUsersPatientClaim(pipeline, "patient/Observation.rs");
        UserIsTiedTo(PatientId);

        var issued = await AuthorizeAsync(pipeline, await RegisterAppAsync(pipeline), "openid patient/Observation.rs");

        issued.ShouldNamePatient("chosen-at-sign-in");
    }

    [Fact]
    public async Task ScopeThatIssuesTheUsersPatientClaim_DoesNotNameOne_WhenTheResolverDoesNot()
    {
        var pipeline = BuildPipeline(new FixedResolver(null));
        ScopeIssuesUsersPatientClaim(pipeline, "patient/Observation.rs");
        UserIsTiedTo(PatientId);

        var issued = await AuthorizeAsync(pipeline, await RegisterAppAsync(pipeline), "openid patient/Observation.rs");

        issued.ShouldNameNoPatient();
    }

    [Fact]
    public async Task ScopeThatIssuesTheUsersPatientClaim_WithoutAPatientLevelScope_DoesNotNameOne()
    {
        var pipeline = BuildPipeline();
        ScopeIssuesUsersPatientClaim(pipeline, "user/*.read");
        UserIsTiedTo(PatientId);

        var issued = await AuthorizeAsync(pipeline, await RegisterAppAsync(pipeline), "openid user/*.read");

        issued.ShouldNameNoPatient();
    }

    private void UserIsTiedTo(string patient) => _alice.Claims = [new Claim("patient", patient)];

    private static void ScopeIssuesUsersPatientClaim(UdapAuthServerPipeline pipeline, string scope) =>
        pipeline.ApiScopes.Single(s => s.Name == scope).UserClaims.Add("patient");

    private Task<string> RegisterAppAsync(UdapAuthServerPipeline pipeline) =>
        RegisterAsync(pipeline, UdapDcrBuilderForAuthorizationCode
            .Create(_clientCert)
            .WithAudience(UdapAuthServerPipeline.RegistrationEndpoint)
            .WithExpiration(TimeSpan.FromMinutes(5))
            .WithJwtId()
            .WithClientName("patient context test")
            .WithLogoUri("https://avatars.githubusercontent.com/u/77421324?s=48&v=4")
            .WithContacts(new HashSet<string> { "mailto:Joseph.Shook@Surescripts.com" })
            .WithTokenEndpointAuthMethod(UdapConstants.RegistrationDocumentValues.TokenEndpointAuthMethodValue)
            .WithScope("openid launch/patient patient/Observation.rs user/*.read")
            .WithResponseTypes(new List<string> { "code" })
            .WithRedirectUrls(new List<string> { RedirectUri })
            .WithGrantType(OidcConstants.GrantTypes.RefreshToken)
            .BuildSoftwareStatement());

    private static async Task<string> RegisterAsync(UdapAuthServerPipeline pipeline, string softwareStatement)
    {
        var request = new UdapRegisterRequest(softwareStatement, UdapConstants.UdapVersionsSupportedValue, []);

        var response = await pipeline.BrowserClient.PostAsync(
            UdapAuthServerPipeline.RegistrationEndpoint,
            new StringContent(JsonSerializer.Serialize(request), new MediaTypeHeaderValue("application/json")));

        response.StatusCode.ShouldBe(HttpStatusCode.Created, await response.Content.ReadAsStringAsync());
        var registered = await response.Content.ReadFromJsonAsync<UdapDynamicClientRegistrationDocument>();

        return registered!.ClientId!;
    }

    /// <summary>Alice signs in, the app gets a code and exchanges it.</summary>
    private async Task<IssuedTokens> AuthorizeAsync(UdapAuthServerPipeline pipeline, string clientId, string scope)
    {
        await pipeline.LoginAsync(_alice.SubjectId);

        var response = await pipeline.BrowserClient.GetAsync(pipeline.CreateAuthorizeUrl(
            clientId: clientId,
            responseType: "code",
            scope: scope,
            redirectUri: RedirectUri,
            state: Guid.NewGuid().ToString(),
            nonce: Guid.NewGuid().ToString()));

        response.StatusCode.ShouldBe(HttpStatusCode.SeeOther);
        var callback = QueryHelpers.ParseQuery(response.Headers.Location!.Query);
        callback.ShouldContainKey("code", response.Headers.Location.ToString());

        return await RequestTokenAsync(pipeline, clientId, new()
        {
            ["grant_type"] = OidcConstants.GrantTypes.AuthorizationCode,
            ["code"] = callback["code"].ToString(),
            ["redirect_uri"] = RedirectUri
        });
    }

    private Task<IssuedTokens> RefreshAsync(UdapAuthServerPipeline pipeline, string clientId, IssuedTokens issued) =>
        RequestTokenAsync(pipeline, clientId, new()
        {
            ["grant_type"] = OidcConstants.GrantTypes.RefreshToken,
            ["refresh_token"] = issued.RefreshToken
        });

    private async Task<IssuedTokens> RequestTokenAsync(
        UdapAuthServerPipeline pipeline, string clientId, Dictionary<string, string> parameters)
    {
        // Only the signed client assertion is taken from this request.
        var assertion = AccessTokenRequestForAuthorizationCodeBuilder
            .Create(clientId, UdapAuthServerPipeline.TokenEndpoint, _clientCert, RedirectUri, "unused")
            .Build()
            .ClientAssertion;

        parameters["client_assertion_type"] = assertion.Type!;
        parameters["client_assertion"] = assertion.Value!;
        parameters["udap"] = UdapConstants.UdapVersionsSupportedValue;

        var response = await pipeline.BackChannelClient.PostAsync(
            UdapAuthServerPipeline.TokenEndpoint, new FormUrlEncodedContent(parameters));

        var body = await response.Content.ReadAsStringAsync();
        response.StatusCode.ShouldBe(HttpStatusCode.OK, body);

        return new IssuedTokens(JsonSerializer.Deserialize<JsonElement>(body));
    }

    private UdapAuthServerPipeline BuildPipeline(IPatientContextResolver? hostsResolver = null)
    {
        var pipeline = new UdapAuthServerPipeline();

        pipeline.OnPreConfigureServices += (_, services) =>
        {
            // Clients as List<Client>, so InMemoryUdapClientRegistrationStore can add to them.
            services.AddSingleton(pipeline.Clients);

            if (hostsResolver != null)
            {
                services.AddSingleton(hostsResolver);
            }
        };

        pipeline.OnPostConfigureServices += services =>
        {
            services.AddSingleton(new ServerSettings
            {
                SsraaVersion = SsraaVersion.V1_1,
                RequireConsent = false,
                RequirePkce = false
            });
            services.AddSingleton(new UdapClientOptions { ClientName = "Mock Client" });
        };

        pipeline.Initialize();
        pipeline.BrowserClient.AllowAutoRedirect = false;

        pipeline.Communities.Add(FhirLabsCommunity());
        pipeline.IdentityScopes.Add(new IdentityResources.OpenId());
        pipeline.ApiScopes.AddRange(
        [
            new ApiScope("launch/patient"),
            new ApiScope("patient/Observation.rs"),
            new ApiScope("user/*.read"),
            new ApiScope("system/*.read")
        ]);
        pipeline.Users.Add(_alice);

        return pipeline;
    }

    private static Community FhirLabsCommunity()
    {
        const string name = "udap://fhirlabs.net";
        var anchor = X509CertificateLoader.LoadCertificateFromFile("CertStore/anchors/SureFhirLabs_CA.cer");
        var intermediate = X509CertificateLoader.LoadCertificateFromFile("CertStore/intermediates/SureFhirLabs_Intermediate.cer");

        return new Community
        {
            Name = name,
            Enabled = true,
            Default = true,
            Anchors =
            [
                new Anchor(anchor, name)
                {
                    BeginDate = anchor.NotBefore.ToUniversalTime(),
                    EndDate = anchor.NotAfter.ToUniversalTime(),
                    Name = anchor.Subject,
                    Enabled = true,
                    Intermediates =
                    [
                        new Intermediate(intermediate)
                        {
                            BeginDate = intermediate.NotBefore.ToUniversalTime(),
                            EndDate = intermediate.NotAfter.ToUniversalTime(),
                            Name = intermediate.Subject,
                            Enabled = true
                        }
                    ]
                }
            ]
        };
    }

    /// <summary>A host's own way to choose the patient.</summary>
    private sealed class FixedResolver(string? patient) : IPatientContextResolver
    {
        public Task<string?> ResolveAsync(ClaimsPrincipal subject, Client client, CancellationToken ct = default) =>
            Task.FromResult(patient);
    }

    /// <summary>A token response, as the app receives it.</summary>
    private sealed record IssuedTokens(JsonElement Response)
    {
        public string AccessToken => Response.GetProperty("access_token").GetString()!;

        public string RefreshToken => Response.GetProperty("refresh_token").GetString()!;

        private string[] PatientsInAccessToken =>
            [.. new JwtSecurityToken(AccessToken).Claims.Where(c => c.Type == "patient").Select(c => c.Value)];

        public void ShouldNamePatient(string patient)
        {
            PatientsInAccessToken.ShouldBe([patient]);
            Response.EnumerateObject().Where(p => p.Name == "patient").Select(p => p.Value.GetString()).ShouldBe([patient]);
        }

        public void ShouldNameNoPatient()
        {
            PatientsInAccessToken.ShouldBeEmpty();
            Response.TryGetProperty("patient", out _).ShouldBeFalse();
        }
    }
}
