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
using Udap.Auth.Server.Admin.UI;
using Udap.Auth.Server.Admin.UI.Layout;
using UiPages = Udap.Auth.Server.Admin.UI.Pages;

namespace Udap.Auth.Server.Admin.Tests;

/// <summary>
/// Udap.Auth.Server.Admin.UI on its own: its pages rendered with no web host, no database and no HttpContext,
/// only the two interfaces a host implements. What a Blazor Hybrid host will rely on.
/// </summary>
public class UiLibraryTests
{
    private readonly FakeAuthAdminData _data = new();

    [Fact]
    public void TheLibrary_ReferencesNothingServerSide()
    {
        var references = typeof(Routes).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToList();

        references.ShouldContain("Microsoft.FluentUI.AspNetCore.Components");

        string[] serverOnly =
        [
            "Microsoft.EntityFrameworkCore", "Npgsql", "Duende", "Udap.", "Microsoft.AspNetCore.Identity",
            "Microsoft.AspNetCore.Http", "Microsoft.AspNetCore.Mvc", "Microsoft.AspNetCore.Authentication",
            "Microsoft.AspNetCore.Components.Server", "Microsoft.AspNetCore.Hosting", "MudBlazor"
        ];

        references.Where(name => serverOnly.Any(prefix => name.StartsWith(prefix, StringComparison.Ordinal))).ShouldBeEmpty();
    }

    [Fact]
    public async Task Overview_SaysNothingNeedsAttention_AndWhatIsHeld()
    {
        var html = await Render<UiPages.Index>();

        html.ShouldContain("Nothing needs attention");
        html.ShouldContain("2 communities");
        html.ShouldContain("memory");
        html.ShouldContain("9.9.9");
    }

    [Fact]
    public async Task Overview_NamesATableThatCouldNotBeRead()
    {
        _data.Overview.Clients = null;
        _data.Overview.Problems = ["Clients: relation does not exist"];

        var html = await Render<UiPages.Index>();

        html.ShouldContain("One table could not be read");
        html.ShouldContain("Clients: relation does not exist");
        html.ShouldContain("Not read");
    }

    [Fact]
    public async Task Communities_ShowEachWithItsAnchorsAndWhatNeedsALook()
    {
        var html = await Render<UiPages.CommunityList>();

        html.ShouldContain("udap://Clinics");
        html.ShouldContain("Clinics root");
        html.ShouldContain("Default");
        html.ShouldContain("Expired");
        html.ShouldContain("No anchors");
        html.ShouldContain("Disabled");
        html.ShouldContain("href=\"CAEdit/1\"");
        html.ShouldContain("Add community");
    }

    [Fact]
    public async Task CommunityCertificates_ListAnchorsAndIntermediates_WithAPathBack()
    {
        var html = await Render<UiPages.CAEdit>(parameters: new() { [nameof(UiPages.CAEdit.CommunityId)] = 1L });

        html.ShouldContain("href=\"CommunityList\"");
        html.ShouldContain("udap://Clinics");
        html.ShouldContain("Clinics root");
        html.ShouldContain("Clinics issuing");
        html.ShouldContain("Expiring");
        html.ShouldContain("Add anchor");
        html.ShouldContain("Add intermediate");
        html.ShouldNotContain("Labs root");
    }

    [Fact]
    public async Task CommunityCertificates_SayWhenTheCommunityIsGone()
    {
        var html = await Render<UiPages.CAEdit>(parameters: new() { [nameof(UiPages.CAEdit.CommunityId)] = 99L });

        html.ShouldContain("That community is not there any more");
    }

    [Fact]
    public async Task ReadOnlyPages_RenderWhatTheHostGaveThem()
    {
        var clients = await Render<UiPages.Clients>();
        clients.ShouldContain("Clinic Portal");
        clients.ShouldContain("no use on record");
        clients.ShouldContain("user/Patient.read");
        clients.ShouldContain("1 client");

        var tiered = await Render<UiPages.TieredClients>();
        tiered.ShouldContain("https://idp.example.com");
        tiered.ShouldContain("tiered-1");
    }

    [Fact]
    public async Task TrustedIdentityServices_ListWithoutWaitingForTheirKeys()
    {
        var html = await Render<UiPages.TrustedIdentityServices>();

        html.ShouldContain("Example identity provider");
        html.ShouldContain("https://login.example.org");
        html.ShouldContain("Add identity service");
        html.ShouldContain("Disabled");
    }

    [Fact]
    public async Task Users_ListWithThePatientRecordEachIsTiedTo()
    {
        var html = await Render<UiPages.Users>();

        html.ShouldContain("Alice Newman");
        html.ShouldContain("patient-alice-1");
        html.ShouldContain("Patient set");
        html.ShouldContain("No patient");
        html.ShouldContain("Signs in with another provider");
        html.ShouldContain("Set patient record");
    }

    [Theory]
    [InlineData(typeof(UiPages.CommunityList))]
    [InlineData(typeof(UiPages.Clients))]
    [InlineData(typeof(UiPages.TieredClients))]
    [InlineData(typeof(UiPages.TrustedIdentityServices))]
    [InlineData(typeof(UiPages.Users))]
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

        html.ShouldContain("UDAP Auth");
        html.ShouldContain(expected);
        html.ShouldContain("The page");
        html.ShouldContain("Switch to dark mode");

        foreach (var link in new[] { "CommunityList", "Clients", "TieredClients", "TrustedIdentityServices" })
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
        services.AddSingleton<TimeProvider>(new FakeAuthAdminData.FixedTime());
        services.AddAuthAdminUI();
        services.AddSingleton<IAuthAdminData>(_data);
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
