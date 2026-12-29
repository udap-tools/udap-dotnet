#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Udap.Auth.Server.Admin.Security;

namespace Udap.Auth.Server.Admin.Tests;

public class AdminAccessTests
{
    private const string Audience = "/projects/123456789012/locations/us-west1/services/udap-auth-admin";

    private static AdminAccessOptions Iap(params string[] allowedEmails) => new()
    {
        RequireIap = true,
        IapAudience = Audience,
        AllowedEmails = allowedEmails.ToList()
    };

    private static ClaimsPrincipal IapUser(string email, string scheme = IapDefaults.AuthenticationScheme) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.Email, email)], scheme, ClaimTypes.Email, ClaimTypes.Role));

    [Theory]
    [InlineData("admin@example.com")]
    [InlineData("ADMIN@Example.COM")]
    [InlineData(" admin@example.com ")]
    public void AllowedEmail_IsAllowed_WithoutRegardToCase(string email)
    {
        AdminAccessPolicy.IsAllowed(IapUser(email), Iap("other@example.com", "Admin@example.com")).ShouldBeTrue();
    }

    [Theory]
    [InlineData("stranger@example.com")]
    [InlineData("admin@example.com.evil.test")]
    [InlineData("xadmin@example.com")]
    [InlineData("")]
    public void OtherEmail_IsNotAllowed(string email)
    {
        AdminAccessPolicy.IsAllowed(IapUser(email), Iap("admin@example.com")).ShouldBeFalse();
    }

    [Fact]
    public void BlankAllowedEntry_MatchesNobody()
    {
        AdminAccessPolicy.IsAllowed(IapUser(" "), Iap(" ", "")).ShouldBeFalse();
    }

    [Fact]
    public void Anonymous_IsNotAllowed()
    {
        AdminAccessPolicy.IsAllowed(new ClaimsPrincipal(new ClaimsIdentity()), Iap("admin@example.com")).ShouldBeFalse();
    }

    [Fact]
    public void EmailFromAnotherScheme_IsNotAllowed()
    {
        AdminAccessPolicy.IsAllowed(IapUser("admin@example.com", "Cookies"), Iap("admin@example.com")).ShouldBeFalse();
    }

    [Fact]
    public async Task Policy_WithIap_AuthenticatesWithTheIapSchemeAndChecksTheList()
    {
        var policy = AdminAccessPolicy.Build(Iap("admin@example.com"));

        policy.AuthenticationSchemes.ShouldBe([IapDefaults.AuthenticationScheme]);
        (await Authorize(policy, IapUser("admin@example.com"))).ShouldBeTrue();
        (await Authorize(policy, IapUser("stranger@example.com"))).ShouldBeFalse();
        (await Authorize(policy, new ClaimsPrincipal(new ClaimsIdentity()))).ShouldBeFalse();
    }

    [Fact]
    public async Task Policy_WithoutIap_LetsAnyoneIn()
    {
        var policy = AdminAccessPolicy.Build(new AdminAccessOptions { RequireIap = false });

        (await Authorize(policy, new ClaimsPrincipal(new ClaimsIdentity()))).ShouldBeTrue();
    }

    [Fact]
    public void Defaults_RequireIap_AndDoNotStart()
    {
        var options = new AdminAccessOptions();

        options.RequireIap.ShouldBeTrue();
        options.Validate(isDevelopment: false).ShouldNotBeEmpty();
        options.Validate(isDevelopment: true).ShouldNotBeEmpty();
    }

    [Fact]
    public void IapWithAudienceAndEmails_Starts()
    {
        Iap("admin@example.com").Validate(isDevelopment: false).ShouldBeEmpty();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public void IapWithoutAudience_DoesNotStart(string? audience)
    {
        var options = Iap("admin@example.com");
        options.IapAudience = audience;

        options.Validate(isDevelopment: false).ShouldHaveSingleItem().ShouldContain("IapAudience");
    }

    [Fact]
    public void IapWithoutEmails_DoesNotStart()
    {
        Iap().Validate(isDevelopment: false).ShouldHaveSingleItem().ShouldContain("AllowedEmails");
        Iap(" ").Validate(isDevelopment: false).ShouldHaveSingleItem().ShouldContain("AllowedEmails");
    }

    [Fact]
    public void IapWithPlainHttpKeysUrl_DoesNotStart()
    {
        var options = Iap("admin@example.com");
        options.IapKeysUrl = "http://www.gstatic.com/iap/verify/public_key-jwk";

        options.Validate(isDevelopment: false).ShouldHaveSingleItem().ShouldContain("IapKeysUrl");
    }

    [Fact]
    public void NoIap_StartsOnlyInDevelopmentOrByOptIn()
    {
        new AdminAccessOptions { RequireIap = false }.Validate(isDevelopment: true).ShouldBeEmpty();
        new AdminAccessOptions { RequireIap = false }.Validate(isDevelopment: false).ShouldHaveSingleItem().ShouldContain("RequireIap");
        new AdminAccessOptions { RequireIap = false, AllowAnonymousLocal = true }.Validate(isDevelopment: false).ShouldBeEmpty();
    }

    [Fact]
    public void AllowAnonymousLocal_DoesNotExcuseAnEmptyIapConfiguration()
    {
        new AdminAccessOptions { RequireIap = true, AllowAnonymousLocal = true }.Validate(isDevelopment: false).ShouldNotBeEmpty();
    }

    private static async Task<bool> Authorize(AuthorizationPolicy policy, ClaimsPrincipal user)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthorization();

        await using var provider = services.BuildServiceProvider();
        var result = await provider.GetRequiredService<IAuthorizationService>().AuthorizeAsync(user, null, policy);

        return result.Succeeded;
    }
}
