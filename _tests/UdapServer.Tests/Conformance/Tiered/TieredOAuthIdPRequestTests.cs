#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Web;
using Duende.IdentityModel.Client;
using Duende.IdentityServer.Services;
using NSubstitute;
using Udap.Client;
using Udap.Model;
using Udap.Server.Configuration;
using Udap.Server.Security.Authentication.TieredOAuth;
using Xunit;

namespace UdapServer.Tests.Conformance.Tiered;

/// <summary>
/// The idp parameter comes from an anonymous authorize request, and the server sends requests to it.
/// </summary>
public class TieredOAuthIdPRequestTests
{
    [Theory]
    [InlineData("https://idp.example.com")]
    [InlineData("https://idp.example.com:8443/tenant?community=udap://community1")]
    [InlineData("http://localhost:5055")]
    [InlineData("http://127.0.0.1:5055")]
    public void ValidateIdPUri_AcceptsHttpsAndLoopbackHttp(string idp)
    {
        Assert.NotNull(TieredOAuthHelpers.ValidateIdPUri(idp));
    }

    [Theory]
    [InlineData("http://idp.example.com")]
    [InlineData("http://169.254.169.254/latest/meta-data")]
    [InlineData("https://user:secret@idp.example.com")]
    [InlineData("file:///etc/passwd")]
    [InlineData("/relative")]
    [InlineData("not a url")]
    public void ValidateIdPUri_RefusesEverythingElse(string idp)
    {
        Assert.Throws<InvalidOperationException>(() => TieredOAuthHelpers.ValidateIdPUri(idp));
    }

    [Theory]
    [InlineData("https://idp.example.com", true)]
    [InlineData("https://IDP.example.com/", true)]
    [InlineData("https://idp.example.com:443", true)]
    [InlineData("https://idp.example.com/other", false)]
    [InlineData("https://evil.example.com", false)]
    public void IsIdPAllowed_ComparesNormalizedBaseUrls(string idp, bool expected)
    {
        var options = new TieredOAuthAuthenticationOptions { AllowedIdPs = { "https://idp.example.com/" } };

        Assert.Equal(expected, options.IsIdPAllowed(idp));
    }

    [Fact]
    public void IsIdPAllowed_EmptyList_AllowsAny()
    {
        Assert.True(new TieredOAuthAuthenticationOptions().IsIdPAllowed("https://any.example.com"));
    }

    [Fact]
    public async Task Challenge_IdPNotAllowed_SendsNoRequest()
    {
        var interaction = Substitute.For<IIdentityServerInteractionService>();
        interaction.IsValidReturnUrl(Arg.Any<string>()).Returns(true);
        var udapClient = Substitute.For<IUdapClient>();
        var options = new TieredOAuthAuthenticationOptions { AllowedIdPs = { "https://idp.example.com" } };

        var returnUrl = "/connect/authorize/callback?client_id=c&idp=" + HttpUtility.UrlEncode("https://evil.example.com");

        await Assert.ThrowsAsync<InvalidOperationException>(() => TieredOAuthHelpers.BuildDynamicTieredOAuthOptions(
            interaction, udapClient, TieredOAuthAuthenticationDefaults.AuthenticationScheme, "/callback", returnUrl, options));

        await udapClient.DidNotReceiveWithAnyArgs().ResolveOpenIdConfig(default!, default);
    }

    [Theory]
    [InlineData(SsraaVersion.V1_1)]
    [InlineData(SsraaVersion.V2_0)]
    [InlineData(SsraaVersion.V3_0)]
    public void UpstreamIdPDiscoveryPolicy_FollowsServerSsraaVersion(SsraaVersion version)
    {
        var policy = TieredOAuthHelpers.UpstreamIdPDiscoveryPolicy(new ServerSettings { SsraaVersion = version });

        Assert.NotNull(policy);
        Assert.Equal(version, policy.SsraaVersion);
        Assert.False(policy.ValidateEndpoints);
    }

    [Fact]
    public void UpstreamIdPDiscoveryPolicy_NoServerSettings_KeepsClientDefaults()
    {
        Assert.Null(TieredOAuthHelpers.UpstreamIdPDiscoveryPolicy(null));
    }

    [Fact]
    public void UpstreamIdPDiscoveryPolicy_KeepsRegisteredPolicyRules_WithoutChangingIt()
    {
        var registered = new Udap.Client.DiscoveryPolicy
        {
            ValidateEndpoints = true,
            SsraaVersion = SsraaVersion.V1_1
        };
        registered.RequiredSigningCertificateOrganizationalUnits["udap://tefca/"] = ["RCE-FHIR"];

        var policy = TieredOAuthHelpers.UpstreamIdPDiscoveryPolicy(
            new ServerSettings { SsraaVersion = SsraaVersion.V3_0 }, registered);

        Assert.NotNull(policy);
        Assert.NotSame(registered, policy);
        Assert.Equal(SsraaVersion.V3_0, policy.SsraaVersion);
        Assert.True(policy.ValidateEndpoints);
        Assert.Equal(["RCE-FHIR"], policy.GetRequiredSigningCertificateOrganizationalUnits("udap://tefca/"));

        // The registered singleton is untouched.
        Assert.Equal(SsraaVersion.V1_1, registered.SsraaVersion);
    }

    [Fact]
    public void DiscoveryPolicy_Clone_CopiesCollections()
    {
        var original = new Udap.Client.DiscoveryPolicy();
        original.RequiredSigningCertificateOrganizationalUnits["c"] = ["OU-1"];
        original.EndpointValidationExcludeList.Add("a");
        original.AdditionalEndpointBaseAddresses.Add("https://b.example");

        var copy = original.Clone();
        copy.RequiredSigningCertificateOrganizationalUnits["c"].Add("OU-2");
        copy.RequiredSigningCertificateOrganizationalUnits["d"] = ["OU-3"];
        copy.EndpointValidationExcludeList.Add("x");
        copy.AdditionalEndpointBaseAddresses.Add("https://y.example");

        Assert.Equal(["OU-1"], original.RequiredSigningCertificateOrganizationalUnits["c"]);
        Assert.False(original.RequiredSigningCertificateOrganizationalUnits.ContainsKey("d"));
        Assert.Equal(["a"], original.EndpointValidationExcludeList);
        Assert.Equal(["https://b.example"], original.AdditionalEndpointBaseAddresses);
    }

    [Fact]
    public async Task Challenge_NonHttpsIdP_SendsNoRequest()
    {
        var interaction = Substitute.For<IIdentityServerInteractionService>();
        interaction.IsValidReturnUrl(Arg.Any<string>()).Returns(true);
        var udapClient = Substitute.For<IUdapClient>();

        var returnUrl = "/connect/authorize/callback?client_id=c&idp=" + HttpUtility.UrlEncode("http://10.0.0.5/internal");

        await Assert.ThrowsAsync<InvalidOperationException>(() => TieredOAuthHelpers.BuildDynamicTieredOAuthOptions(
            interaction, udapClient, TieredOAuthAuthenticationDefaults.AuthenticationScheme, "/callback", returnUrl));

        await udapClient.DidNotReceiveWithAnyArgs().ResolveOpenIdConfig(default!, default);
    }
}
