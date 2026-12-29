#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Xunit.Abstractions;

namespace UdapServer.Tests.UI;

/// <summary>Signing in to the running <see cref="Udap.Auth.Server"/> with one of its demo users.</summary>
[Collection("Udap.Auth.Server")]
public class AuthServerSignInTests : IClassFixture<Hl7ApiTestFixture>
{
    private readonly Hl7ApiTestFixture _fixture;

    public AuthServerSignInTests(Hl7ApiTestFixture fixture, ITestOutputHelper output)
    {
        fixture.Output = output;
        _fixture = fixture;
    }

    [Theory]
    [InlineData("bob", "bob", HttpStatusCode.Redirect)]
    [InlineData("alicenewman@example.com", "alice", HttpStatusCode.Redirect)]
    [InlineData("bob", "wrong", HttpStatusCode.OK)]
    public async Task DemoUser_SignsIn_WithThePasswordOnly(string username, string password, HttpStatusCode expected)
    {
        using var client = _fixture.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var page = await client.GetStringAsync("/Account/Login?returnUrl=%2F");
        var token = Regex.Match(page, "name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"").Groups[1].Value;
        Assert.NotEmpty(token);

        var response = await client.PostAsync("/Account/Login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Input.ReturnUrl"] = "/",
            ["Input.Username"] = username,
            ["Input.Password"] = password,
            ["Input.Button"] = "login",
            ["Input.RememberLogin"] = "false",
            ["__RequestVerificationToken"] = token
        }));

        Assert.Equal(expected, response.StatusCode);
        Assert.Equal(
            expected == HttpStatusCode.Redirect,
            response.Headers.TryGetValues("Set-Cookie", out var cookies) && cookies.Any(c => c.StartsWith("idsrv=")));
    }
}
