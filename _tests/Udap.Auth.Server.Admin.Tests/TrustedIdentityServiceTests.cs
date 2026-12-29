#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Udap.Auth.Server.Admin.UI.ViewModel;

namespace Udap.Auth.Server.Admin.Tests;

public class TrustedIdentityServiceTests
{
    [Theory]
    [InlineData("https://idp.example.com")]
    [InlineData("https://idp.example.com/")]
    [InlineData("https://idp.example.com/realms/one")]
    [InlineData("  https://idp.example.com  ")]
    public void HttpsIssuer_IsValid(string issuer)
    {
        new TrustedIdentityService { Issuer = issuer }.Validate().ShouldBeNull();
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("idp.example.com")]
    [InlineData("http://idp.example.com")]
    [InlineData("https://idp.example.com?x=1")]
    [InlineData("https://idp.example.com#frag")]
    public void OtherIssuer_IsRefused(string issuer)
    {
        new TrustedIdentityService { Issuer = issuer }.Validate().ShouldNotBeNull();
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("", true)]
    [InlineData("https://idp.example.com/.well-known/jwks.json", true)]
    [InlineData("http://idp.example.com/jwks", false)]
    [InlineData("/jwks", false)]
    public void JwksUri_IsOptional_AndHttps(string? jwksUri, bool valid)
    {
        var problem = new TrustedIdentityService { Issuer = "https://idp.example.com", JwksUri = jwksUri }.Validate();

        (problem == null).ShouldBe(valid);
    }

    [Fact]
    public void LongValues_AreRefused()
    {
        new TrustedIdentityService { Issuer = "https://idp.example.com/" + new string('a', 400) }.Validate().ShouldNotBeNull();
        new TrustedIdentityService { Issuer = "https://idp.example.com", Name = new string('a', 201) }.Validate().ShouldNotBeNull();
        new TrustedIdentityService { Issuer = "https://idp.example.com", Audiences = new string('a', 4001) }.Validate().ShouldNotBeNull();
    }

    [Fact]
    public void Audiences_AreSeparatedBySingleSpaces_WithoutRepeats()
    {
        new TrustedIdentityService { Audiences = " app-one\r\napp-two, app-one\tapp-three " }
            .NormalizedAudiences().ShouldBe("app-one app-two app-three");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" \n ")]
    public void NoAudiences_IsNull(string? audiences)
    {
        new TrustedIdentityService { Audiences = audiences }.NormalizedAudiences().ShouldBeNull();
    }

    [Fact]
    public void RequiredAssuranceLevels_AreSeparatedBySingleSpaces_WithoutRepeats_AndKeptAsTyped()
    {
        new TrustedIdentityService { AuthenticationContextClasses = " urn:example:two\r\nurn:example:a,b\turn:example:two " }
            .NormalizedAuthenticationContextClasses().ShouldBe("urn:example:two urn:example:a,b");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" \n ")]
    public void NoRequiredAssuranceLevels_IsNull(string? values)
    {
        new TrustedIdentityService { AuthenticationContextClasses = values }.NormalizedAuthenticationContextClasses().ShouldBeNull();
    }

    [Fact]
    public void LongRequiredAssuranceLevels_AreRefused()
    {
        new TrustedIdentityService { Issuer = "https://idp.example.com", AuthenticationContextClasses = new string('a', 4001) }
            .Validate().ShouldNotBeNull();
    }
}
