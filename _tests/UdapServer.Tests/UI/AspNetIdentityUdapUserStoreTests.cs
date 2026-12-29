#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Duende.IdentityModel;
using Duende.IdentityServer;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Services;
using Duende.IdentityServer.Test;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Udap.UI.AspNetIdentity;
using Udap.UI.Services;

namespace UdapServer.Tests.UI;

/// <summary>Udap.UI users kept in ASP.NET Core Identity.</summary>
public sealed class AspNetIdentityUdapUserStoreTests : IDisposable
{
    private readonly SqliteConnection _connection = new("DataSource=:memory:");
    private readonly ServiceProvider _services;

    private static List<TestUser> TestUsers =>
    [
        new TestUser
        {
            SubjectId = "idp-1-1",
            Username = "alicenewman@example.com",
            Password = "alice",
            Claims =
            {
                new Claim(JwtClaimTypes.Name, "Alice Smith"),
                new Claim(JwtClaimTypes.Email, "AliceSmith@email.com"),
                new Claim(JwtClaimTypes.EmailVerified, "true", ClaimValueTypes.Boolean),
                new Claim(JwtClaimTypes.Address, """{"locality":"Heidelberg"}""", IdentityServerConstants.ClaimValueTypes.Json)
            }
        },
        new TestUser { SubjectId = "idp-1-2", Username = "bob", Password = "bob" }
    ];

    public AspNetIdentityUdapUserStoreTests()
    {
        _connection.Open();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddUdapAspNetIdentity(b => b.UseSqlite(_connection));
        _services = services.BuildServiceProvider();

        _services.SeedUdapTestUsersAsync(TestUsers, createTablesIfMissing: true).GetAwaiter().GetResult();
    }

    public void Dispose()
    {
        _services.Dispose();
        _connection.Dispose();
    }

    [Fact]
    public async Task SeededUser_SignsIn_WithTheSameSubjectAndClaims()
    {
        using var scope = _services.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IUdapUserStore>();

        var user = await store.ValidateCredentialsAsync("alicenewman@example.com", "alice");

        Assert.NotNull(user);
        Assert.Equal("idp-1-1", user.SubjectId);
        Assert.Equal("alicenewman@example.com", user.Username);
        Assert.Equal("Alice Smith", user.Claims.Single(c => c.Type == JwtClaimTypes.Name).Value);
        Assert.Equal(ClaimValueTypes.Boolean, user.Claims.Single(c => c.Type == JwtClaimTypes.EmailVerified).ValueType);
        Assert.Equal(IdentityServerConstants.ClaimValueTypes.Json, user.Claims.Single(c => c.Type == JwtClaimTypes.Address).ValueType);
    }

    [Fact]
    public async Task WrongPassword_Or_UnknownUser_IsRejected()
    {
        using var scope = _services.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IUdapUserStore>();

        Assert.Null(await store.ValidateCredentialsAsync("bob", "alice"));
        Assert.Null(await store.ValidateCredentialsAsync("nobody", "bob"));
    }

    [Fact]
    public async Task Password_IsStoredHashed()
    {
        using var scope = _services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();

        var bob = await users.FindByIdAsync("idp-1-2");

        Assert.NotNull(bob);
        Assert.NotEqual("bob", bob.PasswordHash);
        Assert.False(string.IsNullOrEmpty(bob.PasswordHash));
    }

    [Fact]
    public async Task Seeding_Twice_AddsNothing()
    {
        await _services.SeedUdapTestUsersAsync(TestUsers);

        using var scope = _services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();

        Assert.Equal(2, await users.Users.CountAsync());
        Assert.Equal(0, await users.EnsureTestUsersAsync(TestUsers));
    }

    [Fact]
    public async Task ExternalUser_IsProvisionedOnce_AndFoundAgain()
    {
        using var scope = _services.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<IUdapUserStore>();

        Assert.Null(await store.FindByExternalProviderAsync("idp1", "ext-1"));

        var created = await store.AutoProvisionAsync("idp1", "ext-1",
        [
            new Claim(ClaimTypes.GivenName, "Carol"),
            new Claim(ClaimTypes.Surname, "Jones"),
            new Claim(ClaimTypes.Email, "carol@example.com")
        ]);

        Assert.Equal("Carol Jones", created.Username);
        Assert.Equal("carol@example.com", created.Claims.Single(c => c.Type == JwtClaimTypes.Email).Value);

        var found = await store.FindByExternalProviderAsync("idp1", "ext-1");

        Assert.NotNull(found);
        Assert.Equal(created.SubjectId, found.SubjectId);
        Assert.Equal(created.SubjectId, (await store.FindBySubjectAsync(created.SubjectId))?.SubjectId);
    }

    [Fact]
    public async Task ProfileService_ReturnsRequestedClaims_AndKnowsTheUser()
    {
        using var scope = _services.CreateScope();
        var profile = scope.ServiceProvider.GetRequiredService<IProfileService>();

        var alice = new IdentityServerUser("idp-1-1").CreatePrincipal();
        var data = new ProfileDataRequestContext(alice, new Client { ClientId = "c" }, "test", [JwtClaimTypes.Email]);
        await profile.GetProfileDataAsync(data, CancellationToken.None);

        Assert.Equal("AliceSmith@email.com", Assert.Single(data.IssuedClaims).Value);

        var known = new IsActiveContext(alice, new Client { ClientId = "c" }, "test");
        await profile.IsActiveAsync(known, CancellationToken.None);
        Assert.True(known.IsActive);

        var gone = new IsActiveContext(new IdentityServerUser("no-such-user").CreatePrincipal(), new Client { ClientId = "c" }, "test");
        await profile.IsActiveAsync(gone, CancellationToken.None);
        Assert.False(gone.IsActive);
    }
}
