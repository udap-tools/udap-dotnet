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
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Duende.IdentityModel.Client;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Services;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Udap.Client;
using Udap.Client.Extensions;
using Udap.Common.Models;
using Udap.Model;
using Udap.Model.Access;
using Udap.Model.Registration;
using Udap.Model.UdapAuthenticationExtensions;
using Udap.Server.Configuration;
using Udap.Server.Storage.Stores;
using Udap.Server.Validation;
using Udap.Server.Validation.Default;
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

    // ---- udap-user-id-token: the ID token a client app brings from an identity service ----

    private const string AppClientIdAtIdentityService = "app-at-identity-service";

    [Fact]
    public async Task Par_WithUserIdToken_FromTrustedIssuer_StoresTheVerifiedIdentity()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService));

        Assert.False(parResponse.IsError, parResponse.Raw);

        var identity = await ReadPushedUserIdentity(pipeline, parResponse.RequestUri!);
        Assert.NotNull(identity);
        Assert.Equal(FakeIdentityService.Issuer, identity.Issuer);
        Assert.Equal("user-123", identity.Subject);
        Assert.Equal(clientId, identity.ClientId);
        Assert.True(identity.Expires > DateTimeOffset.UtcNow.ToUnixTimeSeconds());
    }

    [Fact]
    public async Task Par_WithUserIdToken_KeepsTheNameTheTokenGivesTheUser()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var named = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService, name: "Alice Newman"));
        var unnamed = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService));

        Assert.Equal("Alice Newman", (await ReadPushedUserIdentity(pipeline, named.RequestUri!))?.Name);
        Assert.Null((await ReadPushedUserIdentity(pipeline, unnamed.RequestUri!))?.Name);
    }

    [Fact]
    public async Task Par_WithUserIdToken_IsNotVerified_UnlessEnabled()
    {
        // The default: the object is carried like any other extension, and nothing is stored as an identity.
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline();
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService));

        Assert.False(parResponse.IsError, parResponse.Raw);
        Assert.Null(await ReadPushedUserIdentity(pipeline, parResponse.RequestUri!));
    }

    [Fact]
    public async Task Par_WithUserIdToken_FromAnIssuerThatIsNotTrusted_IsRejected()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService, trustedIssuer: "https://another-identity-service"));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService));

        AssertUserIdTokenRejected(parResponse, "issuer is not trusted");
    }

    [Fact]
    public async Task Par_WithUserIdToken_FromAnIssuerTrustedInTheStore_StoresTheVerifiedIdentity()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(services =>
        {
            // Nothing in configuration trusts the issuer; only the store does.
            identityService.Trust(AppClientIdAtIdentityService, trustedIssuer: "https://someone-else.example")(services);
            services.AddScoped<IUserIdTokenIssuerStore>(_ => new StoredIssuers(new Udap.Server.Storage.Entities.UserIdTokenIssuer
            {
                Issuer = FakeIdentityService.Issuer,
                Audiences = AppClientIdAtIdentityService,
                Enabled = true
            }));
        });
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var accepted = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService));

        Assert.False(accepted.IsError, accepted.Raw);
        Assert.Equal("user-123", (await ReadPushedUserIdentity(pipeline, accepted.RequestUri!))?.Subject);

        // The stored entry's audiences apply too.
        var refused = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", "another-app"));

        AssertUserIdTokenRejected(refused, "id_token is not valid");
    }

    private sealed class StoredIssuers(params Udap.Server.Storage.Entities.UserIdTokenIssuer[] issuers) : IUserIdTokenIssuerStore
    {
        public Task<Udap.Server.Storage.Entities.UserIdTokenIssuer?> FindEnabledByIssuerAsync(string issuer, CancellationToken ct = default)
        {
            return Task.FromResult(issuers.FirstOrDefault(i => i.Enabled && i.Issuer == issuer));
        }
    }

    [Fact]
    public async Task Par_WithUserIdToken_FromAnIssuerWithoutDiscovery_UsesItsJwksUri()
    {
        var identityService = new FakeIdentityService { HasDiscoveryDocument = false };
        var pipeline = BuildPipeline(services =>
        {
            identityService.Trust(AppClientIdAtIdentityService, trustedIssuer: "https://someone-else.example")(services);
            services.Configure<UserIdTokenOptions>(options => options.TrustedIssuers.Add(new TrustedUserIdTokenIssuer
            {
                Issuer = FakeIdentityService.Issuer,
                JwksUri = FakeIdentityService.Issuer + "/jwks",
                Audiences = [AppClientIdAtIdentityService]
            }));
        });
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService));

        Assert.False(parResponse.IsError, parResponse.Raw);
        Assert.Equal("user-123", (await ReadPushedUserIdentity(pipeline, parResponse.RequestUri!))?.Subject);
    }

    [Fact]
    public async Task Par_WithUserIdToken_SignedByAnotherKey_IsRejected()
    {
        var identityService = new FakeIdentityService();
        var impostor = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        // Same issuer name and key id, but not the key the identity service publishes.
        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            impostor.IssueIdToken("user-123", AppClientIdAtIdentityService, keyId: identityService.KeyId));

        AssertUserIdTokenRejected(parResponse, "id_token is not valid");
    }

    [Fact]
    public async Task Par_WithUserIdToken_ThatHasExpired_IsRejected()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService,
                issuedAt: DateTime.UtcNow.AddHours(-2), expires: DateTime.UtcNow.AddHours(-1)));

        AssertUserIdTokenRejected(parResponse, "id_token is not valid");
    }

    [Fact]
    public async Task Par_WithUserIdToken_IssuedToAnotherApp_IsRejected()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", "some-other-app"));

        AssertUserIdTokenRejected(parResponse, "id_token is not valid");
    }

    [Fact]
    public async Task Par_WithUserIdToken_OlderThanMaxTokenAge_IsRejected()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService, maxTokenAge: TimeSpan.FromMinutes(10)));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        // Still within its own lifetime, but issued an hour ago.
        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService,
                issuedAt: DateTime.UtcNow.AddHours(-1), expires: DateTime.UtcNow.AddHours(1)));

        AssertUserIdTokenRejected(parResponse, "too old");
    }

    private const string ProofedAcr = "urn:example:assurance:proofed";
    private const string UnproofedAcr = "urn:example:assurance:unproofed";

    [Fact]
    public async Task Par_WithUserIdToken_AtARequiredAcr_StoresTheVerifiedIdentity()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService, acceptedAcr: [ProofedAcr, "urn:example:assurance:other"]));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService, acr: ProofedAcr));

        Assert.False(parResponse.IsError, parResponse.Raw);
        Assert.Equal(ProofedAcr, (await ReadPushedUserIdentity(pipeline, parResponse.RequestUri!))?.AuthenticationContextClass);
    }

    [Theory]
    [InlineData(UnproofedAcr)]
    [InlineData("URN:EXAMPLE:ASSURANCE:PROOFED")] // compared exactly
    [InlineData(ProofedAcr + "/")]
    public async Task Par_WithUserIdToken_AtAnAcrThatIsNotRequired_IsRejected(string acr)
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService, acceptedAcr: [ProofedAcr]));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService, acr: acr));

        AssertUserIdTokenRejected(parResponse, "id_token acr is not accepted");
        Assert.Equal(HttpStatusCode.BadRequest, parResponse.HttpStatusCode);
        Assert.Equal("Authorization extension 'udap-user-id-token': id_token acr is not accepted", parResponse.Json?.GetProperty("error_description").GetString());
    }

    [Fact]
    public async Task Par_WithUserIdToken_WithoutAnAcr_IsRejected_WhenOneIsRequired()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService, acceptedAcr: [ProofedAcr]));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService));

        AssertUserIdTokenRejected(parResponse, "id_token acr is not accepted");
    }

    [Fact]
    public async Task Par_WithUserIdToken_AtAnyAcrOrNone_IsAccepted_WhenNoneIsRequired()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var withAcr = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService, acr: UnproofedAcr));
        var withoutAcr = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService));

        Assert.False(withAcr.IsError, withAcr.Raw);
        Assert.False(withoutAcr.IsError, withoutAcr.Raw);
        Assert.Equal(UnproofedAcr, (await ReadPushedUserIdentity(pipeline, withAcr.RequestUri!))?.AuthenticationContextClass);
        Assert.Null((await ReadPushedUserIdentity(pipeline, withoutAcr.RequestUri!))?.AuthenticationContextClass);
    }

    [Fact]
    public async Task Par_WithUserIdToken_FromAnIssuerTrustedInTheStore_AppliesItsRequiredAcr()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(services =>
        {
            identityService.Trust(AppClientIdAtIdentityService, trustedIssuer: "https://someone-else.example")(services);
            services.AddScoped<IUserIdTokenIssuerStore>(_ => new StoredIssuers(new Udap.Server.Storage.Entities.UserIdTokenIssuer
            {
                Issuer = FakeIdentityService.Issuer,
                AuthenticationContextClasses = ProofedAcr + "\n urn:example:assurance:other",
                Enabled = true
            }));
        });
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var accepted = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService, acr: ProofedAcr));
        var refused = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService, acr: UnproofedAcr));

        Assert.False(accepted.IsError, accepted.Raw);
        AssertUserIdTokenRejected(refused, "id_token acr is not accepted");
    }

    [Fact]
    public async Task Par_WithUserIdToken_AsAJsonObject_IsRejected()
    {
        // The working paper describes id_token as "formatted as a JSON Object". Decoded claims carry no signature.
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parRequest = BasicParRequest(clientId, clientCert)
            .WithExtension(UdapConstants.UdapAuthorizationExtensions.UdapUserIdToken,
                new Dictionary<string, object>
                {
                    ["version"] = 1,
                    ["id_token"] = new Dictionary<string, string> { ["iss"] = FakeIdentityService.Issuer, ["sub"] = "user-123" }
                })
            .Build();

        var parResponse = await pipeline.BackChannelClient.PushAuthorizationAsync(parRequest);

        Assert.True(parResponse.IsError);
        Assert.Equal("invalid_request", parResponse.Error);
        Assert.Contains("compact, signed JWT", parResponse.Raw);
    }

    [Fact]
    public async Task Par_ClientCannotPushAUserIdentityOfItsOwn()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parRequest = BasicParRequest(clientId, clientCert).Build();
        parRequest.Parameters.Add(Udap.Server.Constants.PushedAuthorization.UserIdentityParameter,
            JsonSerializer.Serialize(new PushedUserIdentity { Issuer = FakeIdentityService.Issuer, Subject = "someone-else", ClientId = clientId }));

        var parResponse = await pipeline.BackChannelClient.PushAuthorizationAsync(parRequest);

        Assert.False(parResponse.IsError, parResponse.Raw);
        Assert.Null(await ReadPushedUserIdentity(pipeline, parResponse.RequestUri!));
    }

    [Theory]
    [InlineData("at+jwt")]
    [InlineData("logout+jwt")]
    public async Task Par_WithUserIdToken_ThatIsAnotherKindOfToken_IsRejected(string type)
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService, type: type));

        AssertUserIdTokenRejected(parResponse, "id_token is not an ID token");
    }

    [Fact]
    public async Task Par_WithUserIdToken_ThatIsALogoutToken_IsRejected()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService, logoutToken: true));

        AssertUserIdTokenRejected(parResponse, "id_token is not an ID token");
    }

    [Fact]
    public async Task Par_WithUserIdToken_IssuedInTheFuture_IsRejected()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService,
                issuedAt: DateTime.UtcNow.AddHours(1), notBefore: DateTime.UtcNow, expires: DateTime.UtcNow.AddHours(2)));

        AssertUserIdTokenRejected(parResponse, "id_token iat is in the future");
    }

    [Fact]
    public async Task Par_WithUserIdToken_AuthenticatedInTheFuture_IsRejected()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService, authenticated: DateTime.UtcNow.AddHours(1)));

        AssertUserIdTokenRejected(parResponse, "id_token auth_time is in the future");
    }

    // ---- udap-user-id-token: signing the user in from the verified identity ----

    [Fact]
    public async Task Authorize_AfterParWithUserIdToken_DoesNotUseAnotherUsersSession()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService, signInUser: true));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);
        var pkce = new Pkce();
        var authenticated = DateTime.UtcNow.AddMinutes(-3);

        // Somebody else signed in at this server earlier, in the same browser.
        await pipeline.LoginAsync(new Duende.IdentityServer.IdentityServerUser("bob") { AuthenticationTime = DateTime.UtcNow.AddMinutes(-10) }.CreatePrincipal());
        pipeline.LoginWasCalled = false;

        var parResponse = await pipeline.BackChannelClient.PushAuthorizationAsync(BasicParRequest(clientId, clientCert, pkce)
            .WithExtension(UdapConstants.UdapAuthorizationExtensions.UdapUserIdToken,
                new UdapUserIdTokenAuthorizationExtension { IdToken = identityService.IssueIdToken("user-123", AppClientIdAtIdentityService, authenticated: authenticated) })
            .Build());
        Assert.False(parResponse.IsError, parResponse.Raw);

        var final = await FollowAuthorize(pipeline, clientId, parResponse.RequestUri!);

        Assert.True(pipeline.UserIdTokenSignInWasCalled);
        Assert.False(pipeline.LoginWasCalled);
        var code = QueryHelpers.ParseQuery(final.Query)["code"].ToString();

        var tokenRequest = AccessTokenRequestForAuthorizationCodeBuilder
            .Create(clientId, IdentityServerPipeline.TokenEndpoint, clientCert, RedirectUri, code)
            .Build();
        tokenRequest.CodeVerifier = pkce.CodeVerifier;
        var tokenResponse = await pipeline.BackChannelClient.ExchangeCodeForTokenResponse(tokenRequest);
        Assert.False(tokenResponse.IsError, tokenResponse.Raw);

        // The tokens are the pushed identity's, not bob's, and say when that user authenticated at the identity service.
        var user = pipeline.Resolve<Duende.IdentityServer.Test.TestUserStore>()
            .FindByExternalProvider(FakeIdentityService.Issuer, "user-123");
        Assert.Equal(user.SubjectId, ReadClaim(tokenResponse.IdentityToken!, "sub"));
        Assert.Equal(new DateTimeOffset(authenticated, TimeSpan.Zero).ToUnixTimeSeconds().ToString(), ReadClaim(tokenResponse.IdentityToken!, "auth_time"));
    }

    [Fact]
    public async Task Authorize_AfterParWithUserIdToken_UsesTheSessionMadeFromTheSameIdentity()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService, signInUser: true));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var first = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService, authenticated: DateTime.UtcNow.AddMinutes(-3)));
        await FollowAuthorize(pipeline, clientId, first.RequestUri!);
        Assert.True(pipeline.UserIdTokenSignInWasCalled);
        pipeline.UserIdTokenSignInWasCalled = false;

        var second = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService, authenticated: DateTime.UtcNow.AddMinutes(-3)));
        var final = await FollowAuthorize(pipeline, clientId, second.RequestUri!);

        Assert.True(QueryHelpers.ParseQuery(final.Query).ContainsKey("code"), final.ToString());
        Assert.False(pipeline.UserIdTokenSignInWasCalled);
        Assert.False(pipeline.LoginWasCalled);
    }

    [Fact]
    public async Task Authorize_AfterParWithUserIdToken_UsesASessionStartedAtTheLoginPageAfterThePush()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(services =>
        {
            identityService.Trust(AppClientIdAtIdentityService, signInUser: true)(services);
            services.Configure<UserIdTokenOptions>(options => options.AutoProvisionUsers = false);
        });
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService));

        // No local user is linked to the identity, so the user gets the login page and signs in there.
        await FollowAuthorize(pipeline, clientId, parResponse.RequestUri!);
        Assert.True(pipeline.LoginWasCalled);
        await pipeline.LoginAsync("bob");
        pipeline.UserIdTokenSignInWasCalled = false;

        var final = await FollowAuthorize(pipeline, clientId, parResponse.RequestUri!);

        Assert.True(QueryHelpers.ParseQuery(final.Query).ContainsKey("code"), final.ToString());
        Assert.False(pipeline.UserIdTokenSignInWasCalled);
    }

    [Fact]
    public async Task Authorize_AfterParWithUserIdToken_ShowsTheLoginPage_WhenTheUserAuthenticatedLongerAgoThanMaxAge()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService, signInUser: true));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await pipeline.BackChannelClient.PushAuthorizationAsync(BasicParRequest(clientId, clientCert)
            .WithParameter("max_age", "60")
            .WithExtension(UdapConstants.UdapAuthorizationExtensions.UdapUserIdToken,
                new UdapUserIdTokenAuthorizationExtension { IdToken = identityService.IssueIdToken("user-123", AppClientIdAtIdentityService, authenticated: DateTime.UtcNow.AddMinutes(-10)) })
            .Build());
        Assert.False(parResponse.IsError, parResponse.Raw);

        await FollowAuthorize(pipeline, clientId, parResponse.RequestUri!);

        // Signed in from the token once; that session is ten minutes old, so the user must sign in again here.
        Assert.True(pipeline.UserIdTokenSignInWasCalled);
        Assert.True(pipeline.LoginWasCalled);
    }

    [Fact]
    public async Task Authorize_AfterParWithUserIdToken_SignsTheUserIn_WithoutTheLoginPage()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService, signInUser: true));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService));
        Assert.False(parResponse.IsError, parResponse.Raw);

        var final = await FollowAuthorize(pipeline, clientId, parResponse.RequestUri!);

        Assert.True(pipeline.UserIdTokenSignInWasCalled);
        Assert.False(pipeline.LoginWasCalled);
        Assert.StartsWith(RedirectUri, final.ToString());
        Assert.True(QueryHelpers.ParseQuery(final.Query).ContainsKey("code"), final.ToString());

        var user = pipeline.Resolve<Duende.IdentityServer.Test.TestUserStore>()
            .FindByExternalProvider(FakeIdentityService.Issuer, "user-123");
        Assert.NotNull(user);
    }

    [Fact]
    public async Task Authorize_AfterParWithUserIdToken_SignsTheSameUserIn_EveryTime()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService, signInUser: true));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);
        var users = pipeline.Resolve<Duende.IdentityServer.Test.TestUserStore>();

        var first = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService));
        await FollowAuthorize(pipeline, clientId, first.RequestUri!);
        var subject = users.FindByExternalProvider(FakeIdentityService.Issuer, "user-123").SubjectId;

        pipeline.RemoveLoginCookie();
        pipeline.EventService = new TestEventService(); // it keeps one event of each type

        var second = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService));
        var final = await FollowAuthorize(pipeline, clientId, second.RequestUri!);

        Assert.True(QueryHelpers.ParseQuery(final.Query).ContainsKey("code"), final.ToString());
        Assert.False(pipeline.LoginWasCalled);
        Assert.Equal(subject, users.FindByExternalProvider(FakeIdentityService.Issuer, "user-123").SubjectId);
    }

    [Fact]
    public async Task Authorize_AfterParWithUserIdToken_ShowsTheLoginPage_UnlessSignInIsEnabled()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService));

        await FollowAuthorize(pipeline, clientId, parResponse.RequestUri!);

        Assert.True(pipeline.LoginWasCalled);
        Assert.False(pipeline.UserIdTokenSignInWasCalled);
    }

    [Fact]
    public async Task Authorize_AfterParWithUserIdToken_ShowsTheLoginPage_WhenTheClientAsksForLogin()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService, signInUser: true));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parRequest = BasicParRequest(clientId, clientCert)
            .WithExtension(UdapConstants.UdapAuthorizationExtensions.UdapUserIdToken,
                new UdapUserIdTokenAuthorizationExtension { IdToken = identityService.IssueIdToken("user-123", AppClientIdAtIdentityService) })
            .Build();
        parRequest.Parameters.Add("prompt", "login");
        var parResponse = await pipeline.BackChannelClient.PushAuthorizationAsync(parRequest);
        Assert.False(parResponse.IsError, parResponse.Raw);

        await FollowAuthorize(pipeline, clientId, parResponse.RequestUri!);

        Assert.True(pipeline.LoginWasCalled);
        Assert.False(pipeline.UserIdTokenSignInWasCalled);
    }

    [Fact]
    public async Task Authorize_AfterParWithUserIdToken_ShowsTheLoginPage_ForAnUnknownUser_WhenUsersAreNotProvisioned()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(services =>
        {
            identityService.Trust(AppClientIdAtIdentityService, signInUser: true)(services);
            services.Configure<UserIdTokenOptions>(options => options.AutoProvisionUsers = false);
        });
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var parResponse = await PushWithUserIdToken(pipeline, clientId, clientCert,
            identityService.IssueIdToken("user-123", AppClientIdAtIdentityService));

        await FollowAuthorize(pipeline, clientId, parResponse.RequestUri!);

        Assert.True(pipeline.UserIdTokenSignInWasCalled);
        Assert.True(pipeline.LoginWasCalled);
        Assert.Null(pipeline.Resolve<Duende.IdentityServer.Test.TestUserStore>()
            .FindByExternalProvider(FakeIdentityService.Issuer, "user-123"));
    }

    [Fact]
    public async Task SignInPath_IgnoresAUserIdentitySentOnTheFrontChannel()
    {
        var identityService = new FakeIdentityService();
        var pipeline = BuildPipeline(identityService.Trust(AppClientIdAtIdentityService, signInUser: true));
        var clientCert = LoadClientCert();
        var clientId = await RegisterAuthorizationCodeClient(pipeline, clientCert);

        var forged = JsonSerializer.Serialize(new PushedUserIdentity
        {
            Issuer = FakeIdentityService.Issuer,
            Subject = "someone-else",
            ClientId = clientId,
            Expires = DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds()
        });

        var authorizeUrl = QueryHelpers.AddQueryString(IdentityServerPipeline.AuthorizeEndpoint, new Dictionary<string, string?>
        {
            ["client_id"] = clientId,
            ["response_type"] = "code",
            ["scope"] = "openid",
            ["redirect_uri"] = RedirectUri,
            ["state"] = Guid.NewGuid().ToString(),
            ["code_challenge"] = new Pkce().CodeChallenge,
            ["code_challenge_method"] = "S256",
            [Udap.Server.Constants.PushedAuthorization.UserIdentityParameter] = forged
        });

        // The authorization endpoint itself sends this request to the login page.
        await Follow(pipeline, new Uri(authorizeUrl));
        Assert.True(pipeline.LoginWasCalled);
        Assert.False(pipeline.UserIdTokenSignInWasCalled);

        // Sent straight to the sign-in path, the same request is not signed in either.
        pipeline.LoginWasCalled = false;
        var returnUrl = new Uri(authorizeUrl).PathAndQuery.Replace("/connect/authorize", "/connect/authorize/callback");
        await Follow(pipeline, new Uri(QueryHelpers.AddQueryString(IdentityServerPipeline.BaseUrl + "/udapaccount/useridtoken", "returnUrl", returnUrl)));

        Assert.True(pipeline.LoginWasCalled);
        Assert.Null(pipeline.Resolve<Duende.IdentityServer.Test.TestUserStore>()
            .FindByExternalProvider(FakeIdentityService.Issuer, "someone-else"));
        Assert.Null(pipeline.BrowserClient.GetCookie(IdentityServerPipeline.BaseUrl, Duende.IdentityServer.IdentityServerConstants.DefaultCookieAuthenticationScheme));
    }

    private Task<Uri> FollowAuthorize(UdapAuthServerPipeline pipeline, string clientId, string requestUri)
    {
        return Follow(pipeline, new Uri(AuthorizeUrl(clientId, requestUri)));
    }

    /// <summary>Follows redirects inside the authorization server and returns the first URL that is outside it, or the last one inside.</summary>
    private async Task<Uri> Follow(UdapAuthServerPipeline pipeline, Uri url)
    {
        pipeline.BrowserClient.AllowAutoRedirect = false;

        for (var hop = 0; hop < 8; hop++)
        {
            var response = await pipeline.BrowserClient.GetAsync(url);
            _testOutputHelper.WriteLine($"{(int)response.StatusCode} {url}");

            if (response.Headers.Location == null)
            {
                return url;
            }

            var next = new Uri(url, response.Headers.Location);

            if (!next.ToString().StartsWith(IdentityServerPipeline.BaseUrl, StringComparison.OrdinalIgnoreCase))
            {
                return next;
            }

            url = next;
        }

        throw new InvalidOperationException("Too many redirects");
    }

    private static Task<PushedAuthorizationResponse> PushWithUserIdToken(
        UdapAuthServerPipeline pipeline, string clientId, X509Certificate2 clientCert, string idToken)
    {
        var parRequest = BasicParRequest(clientId, clientCert)
            .WithExtension(UdapConstants.UdapAuthorizationExtensions.UdapUserIdToken,
                new UdapUserIdTokenAuthorizationExtension { IdToken = idToken, UseCase = "patient-access" })
            .Build();

        return pipeline.BackChannelClient.PushAuthorizationAsync(parRequest);
    }

    private static void AssertUserIdTokenRejected(PushedAuthorizationResponse parResponse, string because)
    {
        Assert.True(parResponse.IsError);
        Assert.Equal("invalid_request", parResponse.Error);
        Assert.Contains("udap-user-id-token", parResponse.Raw);
        Assert.Contains(because, parResponse.Raw);
    }

    private static async Task<PushedUserIdentity?> ReadPushedUserIdentity(UdapAuthServerPipeline pipeline, string requestUri)
    {
        var reference = requestUri[Udap.Server.Constants.PushedAuthorization.RequestUriPrefix.Length..];
        var pushed = await pipeline.Resolve<IPushedAuthorizationService>().GetPushedAuthorizationRequestAsync(reference, CancellationToken.None);
        Assert.NotNull(pushed);

        var json = pushed.PushedParameters[Udap.Server.Constants.PushedAuthorization.UserIdentityParameter];

        return json == null ? null : JsonSerializer.Deserialize<PushedUserIdentity>(json);
    }

    /// <summary>
    /// An identity service that exists only as a signing key and the two documents an authorization server reads
    /// from it: OpenID Connect discovery and its key set.
    /// </summary>
    private sealed class FakeIdentityService : HttpMessageHandler
    {
        public const string Issuer = "https://identity-service.example";

        private readonly RSA _rsa = RSA.Create(2048);

        public string KeyId { get; } = Guid.NewGuid().ToString("N");

        /// <summary>False for an identity service that publishes keys and no OpenID Connect discovery document.</summary>
        public bool HasDiscoveryDocument { get; init; } = true;

        /// <summary>Server settings that trust this identity service for tokens issued to <paramref name="audience"/>.</summary>
        public Action<IServiceCollection> Trust(string audience, string trustedIssuer = Issuer, TimeSpan? maxTokenAge = null, bool signInUser = false, List<string>? acceptedAcr = null)
        {
            return services =>
            {
                services.Configure<UserIdTokenOptions>(options =>
                {
                    options.Enabled = true;
                    options.SignInUser = signInUser;
                    options.MaxTokenAge = maxTokenAge;
                    options.TrustedIssuers.Add(new TrustedUserIdTokenIssuer
                    {
                        Issuer = trustedIssuer,
                        Name = "test",
                        Audiences = [audience],
                        AuthenticationContextClasses = acceptedAcr ?? []
                    });
                });
                services.AddHttpClient(DefaultUserIdTokenValidator.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(() => this);
            };
        }

        public string IssueIdToken(string subject, string audience, DateTime? issuedAt = null, DateTime? expires = null, string? keyId = null, string? name = null, string? acr = null,
            string? type = null, DateTime? notBefore = null, DateTime? authenticated = null, bool logoutToken = false)
        {
            var key = new RsaSecurityKey(_rsa) { KeyId = keyId ?? KeyId };
            var now = issuedAt ?? DateTime.UtcNow;
            var claims = new List<Claim> { new("sub", subject) };

            if (authenticated != null)
            {
                claims.Add(new Claim("auth_time", new DateTimeOffset(authenticated.Value, TimeSpan.Zero).ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64));
            }

            if (logoutToken)
            {
                claims.Add(new Claim("events", """{"http://schemas.openid.net/event/backchannel-logout":{}}""", Microsoft.IdentityModel.JsonWebTokens.JsonClaimValueTypes.Json));
            }

            if (name != null)
            {
                claims.Add(new Claim("name", name));
            }

            if (acr != null)
            {
                claims.Add(new Claim("acr", acr));
            }

            return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = Issuer,
                Audience = audience,
                Subject = new ClaimsIdentity(claims),
                IssuedAt = now,
                NotBefore = notBefore ?? now,
                Expires = expires ?? now.AddMinutes(5),
                TokenType = type,
                SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.RsaSha256)
            });
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            string? json = null;

            if (path == "/.well-known/openid-configuration" && HasDiscoveryDocument)
            {
                json = JsonSerializer.Serialize(new { issuer = Issuer, jwks_uri = Issuer + "/jwks" });
            }
            else if (path == "/jwks")
            {
                var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(new RsaSecurityKey(_rsa.ExportParameters(false)) { KeyId = KeyId });
                json = JsonSerializer.Serialize(new { keys = new[] { new { kty = jwk.Kty, kid = jwk.Kid, use = "sig", alg = "RS256", n = jwk.N, e = jwk.E } } });
            }

            return Task.FromResult(json == null
                ? new HttpResponseMessage(HttpStatusCode.NotFound)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json") });
        }

        // The handler is shared by every HttpClient the factory makes for this name.
        protected override void Dispose(bool disposing)
        {
        }
    }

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
