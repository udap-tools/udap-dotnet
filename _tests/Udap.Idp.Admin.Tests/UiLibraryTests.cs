#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.JSInterop;
using Shouldly;
using Udap.Idp.Admin.UI;
using Udap.Idp.Admin.UI.Layout;
using Udap.Idp.Admin.UI.ViewModel;
using UiPages = Udap.Idp.Admin.UI.Pages;

namespace Udap.Idp.Admin.Tests;

/// <summary>
/// Udap.Idp.Admin.UI on its own: its pages rendered with no web host, no database and no HttpContext, only
/// the two interfaces a host implements. What a Blazor Hybrid host will rely on.
/// </summary>
public class UiLibraryTests
{
    private readonly FakeIdpAdminData _data = new();

    [Fact]
    public void TheLibrary_ReferencesNothingServerSide()
    {
        var references = typeof(Routes).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToList();

        references.ShouldContain("Microsoft.FluentUI.AspNetCore.Components");

        string[] serverOnly =
        [
            "Microsoft.EntityFrameworkCore", "Npgsql", "Duende", "Udap.", "Microsoft.AspNetCore.Identity",
            "Microsoft.AspNetCore.Http", "Microsoft.AspNetCore.Mvc", "Microsoft.AspNetCore.Authentication",
            "Microsoft.AspNetCore.Components.Server", "Microsoft.AspNetCore.Hosting"
        ];

        references.Where(name => serverOnly.Any(prefix => name.StartsWith(prefix, StringComparison.Ordinal))).ShouldBeEmpty();
    }

    [Fact]
    public async Task Overview_SaysWhatNeedsALook_AndWhatIsHeld()
    {
        _data.Overview.ExpiringCertificates = 1;

        var html = await Render<UiPages.Index>();

        html.ShouldContain("One thing needs a look");
        html.ShouldContain("1 certificate expires within 30 days");
        html.ShouldContain("Kappi holds 2 users, 1 registered client and 1 trusted community.");
        html.ShouldContain("newest made 3 days ago");
        html.ShouldContain("nowhere");
        html.ShouldContain("A test");
    }

    [Fact]
    public async Task Users_ListWithoutReadingAnyonesDetails()
    {
        var html = await Render<UiPages.Users>();

        html.ShouldContain("Dana Reyes");
        html.ShouldContain("Signs in with a password");
        html.ShouldContain("eli@example.com");
        html.ShouldContain("Locked out");
        html.ShouldContain("2 users");
        _data.UserDetailCalls.ShouldBe(0);
    }

    [Fact]
    public async Task EveryOtherPage_RendersWhatTheHostGaveIt()
    {
        (await Render<UiPages.Sessions>()).ShouldContain("SESSION-1");
        (await Render<UiPages.SigningKeys>()).ShouldContain("ES384");

        var grants = await Render<UiPages.Grants>();
        grants.ShouldContain("Refresh token");
        grants.ShouldContain("Showing the newest 1 of 2500 grants.");

        var clients = await Render<UiPages.Clients>();
        clients.ShouldContain("Clinic Auth Server");
        clients.ShouldContain("no use on record");

        var communities = await Render<UiPages.Communities>();
        communities.ShouldContain("udap://Clinics");
        communities.ShouldContain("Expiring");
    }

    [Theory]
    [InlineData(typeof(UiPages.Index))]
    [InlineData(typeof(UiPages.Users))]
    [InlineData(typeof(UiPages.Sessions))]
    [InlineData(typeof(UiPages.Grants))]
    [InlineData(typeof(UiPages.Clients))]
    [InlineData(typeof(UiPages.Communities))]
    [InlineData(typeof(UiPages.SigningKeys))]
    public async Task APageWhoseReadFails_SaysSo(Type page)
    {
        _data.Failure = "The server did not answer.";

        var html = await Render(page);

        html.ShouldContain("could not be read");
        html.ShouldContain("The server did not answer.");
    }

    [Theory]
    [InlineData("admin@example.com", "admin@example.com")]
    [InlineData(null, "No sign-in")]
    public async Task Layout_NamesTheApp_ThePages_AndWhoIsSignedIn(string? admin, string expected)
    {
        var html = await Render<MainLayout>(admin, new() { [nameof(MainLayout.Body)] = (RenderFragment)(b => b.AddContent(0, "The page")) });

        html.ShouldContain("Kappi Admin");
        html.ShouldContain(expected);
        html.ShouldContain("The page");
        html.ShouldContain("Switch to dark mode");

        foreach (var link in new[] { "Users", "Sessions", "Grants", "Clients", "Communities", "SigningKeys" })
        {
            html.ShouldContain($"href=\"{link}\"");
        }

        // Links relative to the host's base address, so they work wherever a host puts the app.
        html.ShouldNotContain("href=\"/");
    }

    private Task<string> Render<TComponent>(string? admin = null, Dictionary<string, object?>? parameters = null)
        where TComponent : IComponent => Render(typeof(TComponent), admin, parameters);

    private async Task<string> Render(Type component, string? admin = null, Dictionary<string, object?>? parameters = null)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(new TestData.FixedTime());
        services.AddIdpAdminUI();
        services.AddSingleton<IIdpAdminData>(_data);
        services.AddSingleton<ICurrentAdmin>(new Admin(admin));
        services.AddSingleton<NavigationManager, Navigation>();
        services.AddSingleton<IJSRuntime, NoBrowser>();

        await using var provider = services.BuildServiceProvider();
        await using var renderer = new HtmlRenderer(provider, provider.GetRequiredService<ILoggerFactory>());

        return WebUtility.HtmlDecode(await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync(component, ParameterView.FromDictionary(parameters ?? []))).ToHtmlString()));
    }

    private sealed class Admin(string? name) : ICurrentAdmin
    {
        public Task<string?> GetNameAsync() => Task.FromResult(name);
    }

    private sealed class Navigation : NavigationManager
    {
        public Navigation() => Initialize("https://app.example/", "https://app.example/");
    }

    /// <summary>Rendering to a string runs no script, as a prerender does not.</summary>
    private sealed class NoBrowser : IJSRuntime
    {
        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, object?[]? args) =>
            throw new InvalidOperationException($"No browser: {identifier}");

        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, CancellationToken cancellationToken, object?[]? args) =>
            throw new InvalidOperationException($"No browser: {identifier}");
    }
}
