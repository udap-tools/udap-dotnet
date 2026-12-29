#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Udap.Server.Storage.DbContexts;
using Udap.Server.Storage.Entities;
using Udap.Server.Storage.Options;
using Udap.Server.Storage.Stores;
using Xunit;

namespace UdapServer.Tests.EntityFramework.Stores;

public class UserIdTokenIssuerStoreTests : IClassFixture<TestDatabaseProvider<UdapDbContext>>
{
    private static readonly DbContextOptions<UdapDbContext> Options =
        DatabaseProviderBuilder.BuildSqlite<UdapDbContext, UdapConfigurationStoreOptions>(
            nameof(UserIdTokenIssuerStoreTests), new UdapConfigurationStoreOptions());

    public UserIdTokenIssuerStoreTests(TestDatabaseProvider<UdapDbContext> fixture)
    {
        // The fixture deletes the database after the last test of the class.
        fixture.Options = [Options];

        using var context = new UdapDbContext(Options, true);
        context.Database.EnsureCreated();
    }

    private static async Task Add(string issuer, bool enabled = true, string? audiences = null)
    {
        await using var context = new UdapDbContext(Options);
        context.UserIdTokenIssuers.Add(new UserIdTokenIssuer { Issuer = issuer, Name = "test", Enabled = enabled, Audiences = audiences });
        await context.SaveChangesAsync();
    }

    private static async Task<UserIdTokenIssuer?> Find(string issuer)
    {
        await using var context = new UdapDbContext(Options);
        return await new UserIdTokenIssuerStore(context).FindEnabledByIssuerAsync(issuer);
    }

    [Fact]
    public async Task FindsAnEnabledIssuer_WithItsAudiences()
    {
        await Add("https://found.example", audiences: "app-one  app-two\napp-one");

        var issuer = await Find("https://found.example");

        Assert.NotNull(issuer);
        Assert.Equal(["app-one", "app-two"], issuer.GetAudiences());
    }

    [Fact]
    public async Task FindsAnEnabledIssuer_WithItsAuthenticationContextClasses()
    {
        await using (var context = new UdapDbContext(Options))
        {
            context.UserIdTokenIssuers.Add(new UserIdTokenIssuer
            {
                Issuer = "https://assured.example",
                Enabled = true,
                AuthenticationContextClasses = "urn:example:two  urn:example:three\r\nurn:example:two"
            });
            await context.SaveChangesAsync();
        }

        await Add("https://any.example");

        Assert.Equal(["urn:example:two", "urn:example:three"], (await Find("https://assured.example"))!.GetAuthenticationContextClasses());
        Assert.Empty((await Find("https://any.example"))!.GetAuthenticationContextClasses());
    }

    [Fact]
    public async Task DoesNotFind_ADisabledIssuer()
    {
        await Add("https://disabled.example", enabled: false);

        Assert.Null(await Find("https://disabled.example"));
    }

    [Fact]
    public async Task MatchesTheIssuerExactly()
    {
        await Add("https://exact.example");

        Assert.Null(await Find("https://exact.example/"));
        Assert.Null(await Find("https://EXACT.example"));
        Assert.Null(await Find("https://unknown.example"));
    }

    [Fact]
    public async Task AnIssuerIsListedOnce()
    {
        await Add("https://once.example");

        await Assert.ThrowsAsync<DbUpdateException>(() => Add("https://once.example"));
    }
}
