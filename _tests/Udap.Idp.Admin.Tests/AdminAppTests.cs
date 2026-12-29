#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Shouldly;
using Udap.Idp.Admin.Security;

namespace Udap.Idp.Admin.Tests;

/// <summary>
/// The whole app, started the way Program.cs starts it, on a loopback port with an in-memory database:
/// what it refuses to start on, what it turns away, and that every page renders.
/// </summary>
public class AdminAppTests : IDisposable
{
    private const string Audience = "/projects/123456789012/locations/us-west1/services/udap-idp-admin";
    private const string KeyId = "test-key-1";

    private readonly ECDsa _googleKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public void Dispose() => _googleKey.Dispose();

    private static Dictionary<string, string?> Iap(params string[] allowedEmails)
    {
        var settings = new Dictionary<string, string?>
        {
            ["AdminAccess:RequireIap"] = "true",
            ["AdminAccess:IapAudience"] = Audience
        };

        for (var i = 0; i < allowedEmails.Length; i++)
        {
            settings[$"AdminAccess:AllowedEmails:{i}"] = allowedEmails[i];
        }

        return settings;
    }

    private static readonly Dictionary<string, string?> NoIap = new() { ["AdminAccess:RequireIap"] = "false" };

    [Fact]
    public void WithoutADatabase_DoesNotStart()
    {
        var builder = Builder("Development", NoIap);
        builder.Configuration["ConnectionStrings:DefaultConnection"] = "";

        Should.Throw<InvalidOperationException>(() => builder.AddIdpAdmin())
            .Message.ShouldContain("ConnectionStrings:DefaultConnection");
    }

    [Fact]
    public void AsShipped_DoesNotStart()
    {
        // appsettings.json alone: IAP required, no audience, nobody allowed.
        var builder = Builder("Production", []);

        Should.Throw<InvalidOperationException>(() => builder.AddIdpAdmin(InMemory()))
            .Message.ShouldContain("IapAudience");
    }

    [Fact]
    public void WithoutIap_StartsOnlyInDevelopmentOrByOptIn()
    {
        Should.Throw<InvalidOperationException>(() => Builder("Production", NoIap).AddIdpAdmin(InMemory()))
            .Message.ShouldContain("RequireIap");

        Should.NotThrow(() => Builder("Development", NoIap).AddIdpAdmin(InMemory()));

        var optIn = new Dictionary<string, string?>(NoIap) { ["AdminAccess:AllowAnonymousLocal"] = "true" };
        Should.NotThrow(() => Builder("Production", optIn).AddIdpAdmin(InMemory()));
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/Users")]
    [InlineData("/Sessions")]
    [InlineData("/Grants")]
    [InlineData("/Clients")]
    [InlineData("/Communities")]
    [InlineData("/SigningKeys")]
    [InlineData("/_content/Udap.Idp.Admin.UI/css/look.css")]
    [InlineData("/_content/Udap.Idp.Admin.UI/fonts/ibm-plex-sans-latin-400.woff2")]
    [InlineData("/favicon.ico")]
    [InlineData("/_blazor")]
    [InlineData("/no-such-page")]
    public async Task WithIap_AnonymousRequest_IsTurnedAway(string path)
    {
        await using var app = await Start("Production", Iap("admin@example.com"));
        using var client = Client(app);

        (await client.GetAsync(path)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task WithIap_BlazorNegotiate_IsTurnedAway()
    {
        await using var app = await Start("Production", Iap("admin@example.com"));
        using var client = Client(app);

        (await client.PostAsync("/_blazor/negotiate?negotiateVersion=1", null)).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task WithIap_UnsignedIapHeaders_AreTurnedAway()
    {
        await using var app = await Start("Production", Iap("admin@example.com"));
        using var client = Client(app);
        client.DefaultRequestHeaders.Add("x-goog-authenticated-user-email", "accounts.google.com:admin@example.com");

        (await client.GetAsync("/Users")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task WithIap_AssertionSignedByAnotherKey_IsTurnedAway()
    {
        await using var app = await Start("Production", Iap("admin@example.com"));
        using var client = Client(app);
        using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        client.DefaultRequestHeaders.Add(IapDefaults.HeaderName, Sign("admin@example.com", otherKey));

        (await client.GetAsync("/Users")).StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task WithIap_SignedInUserNotOnTheList_IsForbidden()
    {
        await using var app = await Start("Production", Iap("admin@example.com"));
        using var client = Client(app);
        client.DefaultRequestHeaders.Add(IapDefaults.HeaderName, Sign("stranger@example.com"));

        (await client.GetAsync("/Users")).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await client.GetAsync("/_content/Udap.Idp.Admin.UI/css/look.css")).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        (await client.GetAsync("/favicon.ico")).StatusCode.ShouldBe(HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task WithIap_AllowedUser_GetsThePagesAndIsNamed()
    {
        await using var app = await Start("Production", Iap("admin@example.com"));
        using var client = Client(app);
        client.DefaultRequestHeaders.Add(IapDefaults.HeaderName, Sign("Admin@Example.com"));

        var response = await client.GetAsync("/Users");

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        var html = await response.Content.ReadAsStringAsync();
        html.ShouldContain("alice@example.com");
        html.ShouldContain("Admin@Example.com");
        html.ShouldNotContain("No sign-in");

        (await client.GetAsync("/favicon.ico")).StatusCode.ShouldBe(HttpStatusCode.OK);
    }

    /// <summary>
    /// The users' context comes from a library that also carries the identity provider's sign-in pages.
    /// </summary>
    [Theory]
    [InlineData("/Account/Login")]
    [InlineData("/Account/Create")]
    [InlineData("/Account/Logout")]
    [InlineData("/Consent")]
    [InlineData("/Diagnostics")]
    [InlineData("/ServerSideSessions")]
    [InlineData("/ExternalLogin/Challenge")]
    public async Task TheIdentityProvidersOwnPages_AreNotServed(string path)
    {
        await using var app = await Start("Development", NoIap);
        using var client = Client(app);

        var response = await client.GetAsync(path);

        // The Blazor router answers an address it does not know with its own "Nothing at this address" page.
        var html = await response.Content.ReadAsStringAsync();
        html.ShouldContain("Nothing at this address");
        html.ShouldNotContain("password", Case.Insensitive);
    }

    [Fact]
    public async Task Version_IsTheOneAnonymousEndpoint()
    {
        await using var app = await Start("Production", Iap("admin@example.com"));
        using var client = Client(app);

        var response = await client.GetAsync("/version");

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync()).ShouldContain("Udap.Idp.Admin");
    }

    [Theory]
    [InlineData("/", "One thing needs a look", "1 enabled community has no anchor", "1 user is locked out", "1 active, 1 ended", "InMemory")]
    [InlineData("/Users", "Alice Newman", "Signs in with another provider", "Locked out", "2026-12-20 12:04 UTC")]
    [InlineData("/Sessions", "A3F1E0D9C8B7A695", "Bob Smith", "Ended")]
    [InlineData("/Grants", "Consent", "Refresh token", "Consumed", "c7d1f0e2a9b84c53")]
    [InlineData("/Clients", "Example Auth Server", "udap://Provider1", "ECDSA P-384", "Disabled")]
    [InlineData("/Communities", "udap://Provider1", "CN=Example Issuing CA, O=Example", "Expired", "No anchors")]
    [InlineData("/SigningKeys", "6E1A2B3C4D5E6F708192A3B4C5D6E7F8", "RS256")]
    public async Task EveryPage_RendersItsData(string path, params string[] expected)
    {
        await using var app = await Start("Development", NoIap, new TestData.FixedTime());
        using var client = Client(app);

        var response = await client.GetAsync(path);

        var html = WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());
        response.StatusCode.ShouldBe(HttpStatusCode.OK, html);
        html.ShouldContain("No sign-in");
        html.ShouldContain("Kappi Admin");
        html.ShouldNotContain("could not be read", Case.Insensitive);

        // Nothing is fetched from another site: fonts, styles and scripts are all served from here.
        html.ShouldNotContain("src=\"http");
        html.ShouldNotContain("href=\"http");
        html.ShouldNotContain("url(http");
        html.ShouldNotContain("MudBlazor");
        html.ShouldContain("_content/Udap.Idp.Admin.UI/css/look.css");
        html.ShouldContain("_content/Udap.Idp.Admin.UI/js/theme-preload.js");

        foreach (var text in expected)
        {
            html.ShouldContain(text);
        }

        // Nothing a page shows comes from a column that holds a secret or a token.
        html.ShouldNotContain("not read");
        html.ShouldNotContain("placeholder, never shown");
        html.ShouldNotContain("session-key-");
        html.ShouldNotContain("grant-key-");
    }

    /// <summary>
    /// The look and the fonts come from the UI library, and the page asks for them where a host serves a
    /// library's files.
    /// </summary>
    [Theory]
    [InlineData("/_content/Udap.Idp.Admin.UI/css/look.css", "--sg-accent")]
    [InlineData("/_content/Udap.Idp.Admin.UI/js/theme-preload.js", "fluentui-blazor:theme-settings")]
    [InlineData("/_content/Udap.Idp.Admin.UI/fonts/LICENSE.txt", "SIL OPEN FONT LICENSE")]
    [InlineData("/_content/Microsoft.FluentUI.AspNetCore.Components/css/reboot.css", "")]
    [InlineData("/_content/Microsoft.FluentUI.AspNetCore.Components/Microsoft.FluentUI.AspNetCore.Components.lib.module.js", "")]
    [InlineData("/Udap.Idp.Admin.styles.css", "Microsoft.FluentUI.AspNetCore.Components")]
    [InlineData("/_framework/blazor.server.js", "")]
    public async Task TheLibrarysFiles_AreServed(string path, string expected)
    {
        await using var app = await Start("Development", NoIap);
        using var client = Client(app);

        var response = await client.GetAsync(path);

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync()).ShouldContain(expected, Case.Insensitive);
    }

    private static WebApplicationBuilder Builder(string environment, Dictionary<string, string?> settings)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = environment,
            ApplicationName = typeof(Program).Assembly.GetName().Name,
            ContentRootPath = AppFolder()
        });

        builder.Configuration.AddInMemoryCollection(settings);
        builder.WebHost.UseUrls("http://127.0.0.1:0");

        return builder;
    }

    /// <summary>The app's project folder, for its appsettings.json and wwwroot as they are in the repository.</summary>
    private static string AppFolder()
    {
        var folder = new DirectoryInfo(AppContext.BaseDirectory);

        while (folder != null && !File.Exists(Path.Combine(folder.FullName, "Udap.sln")))
        {
            folder = folder.Parent;
        }

        folder.ShouldNotBeNull("Udap.sln was not found above the test's folder.");

        return Path.Combine(folder.FullName, "examples", "Udap.Idp.Admin");
    }

    private static Action<DbContextOptionsBuilder> InMemory()
    {
        var database = Guid.NewGuid().ToString();

        return b => b.UseInMemoryDatabase(database);
    }

    private async Task<WebApplication> Start(string environment, Dictionary<string, string?> settings, TimeProvider? clock = null)
    {
        var builder = Builder(environment, settings);

        if (clock != null)
        {
            builder.Services.AddSingleton(clock);
        }

        builder.AddIdpAdmin(InMemory());

        // Google's keys are this test's key: nothing is fetched.
        builder.Services.AddSingleton<IIapSigningKeyProvider>(new StaticKeyProvider(PublicJwk(_googleKey)));

        var app = builder.Build().ConfigurePipeline();
        await TestData.SeedAsync(app.Services);
        await app.StartAsync();

        return app;
    }

    private static HttpClient Client(WebApplication app)
    {
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();

        return new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { BaseAddress = new Uri(address) };
    }

    /// <summary>An assertion as IAP signs one.</summary>
    private string Sign(string email, ECDsa? signingKey = null)
    {
        var claims = new Dictionary<string, object>
        {
            ["iss"] = IapDefaults.Issuer,
            ["aud"] = Audience,
            ["sub"] = "accounts.google.com:1234567890",
            ["email"] = email,
            ["iat"] = EpochTime.GetIntDate(DateTime.UtcNow.AddSeconds(-5)),
            ["exp"] = EpochTime.GetIntDate(DateTime.UtcNow.AddMinutes(10))
        };

        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Claims = claims,
            SigningCredentials = new SigningCredentials(
                new ECDsaSecurityKey(signingKey ?? _googleKey) { KeyId = KeyId }, SecurityAlgorithms.EcdsaSha256)
        });
    }

    private static SecurityKey PublicJwk(ECDsa key)
    {
        var parameters = key.ExportParameters(includePrivateParameters: false);

        return new JsonWebKey
        {
            Kty = JsonWebAlgorithmsKeyTypes.EllipticCurve,
            Crv = JsonWebKeyECTypes.P256,
            Alg = SecurityAlgorithms.EcdsaSha256,
            Use = JsonWebKeyUseNames.Sig,
            Kid = KeyId,
            X = Base64UrlEncoder.Encode(parameters.Q.X),
            Y = Base64UrlEncoder.Encode(parameters.Q.Y)
        };
    }

    private sealed class StaticKeyProvider(params SecurityKey[] keys) : IIapSigningKeyProvider
    {
        public Task<IReadOnlyCollection<SecurityKey>> GetKeysAsync(bool refresh, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<SecurityKey>>(keys);
    }
}
