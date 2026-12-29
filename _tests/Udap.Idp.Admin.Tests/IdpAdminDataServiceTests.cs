#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityServer.EntityFramework.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Udap.Idp.Admin.Services;
using Udap.Server.Storage.DbContexts;

namespace Udap.Idp.Admin.Tests;

/// <summary>
/// The data service over the identity provider's three contexts, on an in-memory database with
/// <see cref="TestData"/> in it and the clock fixed at <see cref="TestData.Now"/>.
/// </summary>
public class IdpAdminDataServiceTests : IAsyncLifetime
{
    private ServiceProvider _provider = null!;
    private IdpAdminDataService _service = null!;

    public async Task InitializeAsync()
    {
        var database = Guid.NewGuid().ToString();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(new TestData.FixedTime());
        services.AddIdpAdminData(b => b.UseInMemoryDatabase(database));

        _provider = services.BuildServiceProvider();
        await TestData.SeedAsync(_provider);
        _service = _provider.GetRequiredService<IdpAdminDataService>();
    }

    public async Task DisposeAsync() => await _provider.DisposeAsync();

    [Fact]
    public async Task Overview_CountsEveryTable_AndWhatNeedsALook()
    {
        var overview = await _service.GetOverview();

        overview.Users.ShouldBe(3);
        overview.LockedOutUsers.ShouldBe(1);
        overview.Sessions.ShouldBe(2);
        overview.ActiveSessions.ShouldBe(1);
        overview.Grants.ShouldBe(3);
        overview.Clients.ShouldBe(2);
        overview.DisabledClients.ShouldBe(1);
        overview.Communities.ShouldBe(3);
        overview.Anchors.ShouldBe(2);
        overview.Intermediates.ShouldBe(1);
        overview.SigningKeys.ShouldBe(2);
        overview.NewestSigningKey.ShouldBe(TestData.Now.AddDays(-20));
        overview.Problems.ShouldBeEmpty();

        // The expired anchor belongs to a disabled community, so it is nobody's problem.
        overview.ExpiredCertificates.ShouldBe(0);
        overview.ExpiringCertificates.ShouldBe(0);
        overview.CommunitiesWithoutAnchors.ShouldBe(1);

        overview.Server.Select(s => s.Key).ShouldContain("Runtime");
    }

    [Fact]
    public async Task Overview_CountsEnabledCertificatesThatExpiredOrSoonWill()
    {
        await using (var scope = _provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<UdapDbContext>();
            var community = await db.Communities.SingleAsync(c => c.Name == "udap://Provider1");
            var anchor = await db.Anchors.SingleAsync(a => a.CommunityId == community.Id);
            anchor.EndDate = TestData.Now.AddDays(10);
            var intermediate = await db.IntermediateCertificates.SingleAsync(i => i.AnchorId == anchor.Id);
            intermediate.EndDate = TestData.Now.AddMinutes(-1);
            await db.SaveChangesAsync();
        }

        var overview = await _service.GetOverview();

        overview.ExpiredCertificates.ShouldBe(1);
        overview.ExpiringCertificates.ShouldBe(1);
        (await _service.GetCommunities()).Single(c => c.Name == "udap://Provider1").Status(TestData.Now).ShouldBe("Expired");
    }

    [Fact]
    public async Task Users_ListInNameOrder_WithNameClaimAndHowTheySignIn()
    {
        var users = await _service.GetUsers();

        users.Select(u => u.UserName).ShouldBe(["alice@example.com", "carol@example.com", "external-0a1b2c3d"]);

        var alice = users.Single(u => u.Id == TestData.AliceId);
        alice.Name.ShouldBe("Alice Newman");
        alice.Email.ShouldBe("alice@example.com");
        alice.EmailConfirmed.ShouldBeTrue();
        alice.HasPassword.ShouldBeTrue();
        alice.ExternalLogins.ShouldBe(0);
        alice.IsLockedOut(TestData.Now).ShouldBeFalse();

        var bob = users.Single(u => u.Id == TestData.BobId);
        bob.Name.ShouldBe("Bob Smith");
        bob.HasPassword.ShouldBeFalse();
        bob.ExternalLogins.ShouldBe(1);

        var carol = users.Single(u => u.Id == TestData.CarolId);
        carol.Name.ShouldBeNull();
        carol.AccessFailedCount.ShouldBe(5);
        carol.IsLockedOut(TestData.Now).ShouldBeTrue();
        carol.IsLockedOut(TestData.Now.AddMinutes(5)).ShouldBeFalse();
    }

    [Fact]
    public async Task UserDetail_HasThatUsersClaimsAndLoginsOnly()
    {
        var alice = await _service.GetUserDetail(TestData.AliceId);

        alice.Claims.Select(c => c.Key).ShouldBe(["family_name", "given_name", "hl7_identifier", "name"]);
        alice.Claims.Single(c => c.Key == "name").Value.ShouldBe("Alice Newman");
        alice.Logins.ShouldBeEmpty();

        var bob = await _service.GetUserDetail(TestData.BobId);

        bob.Claims.ShouldHaveSingleItem().Value.ShouldBe("Bob Smith");
        var login = bob.Logins.ShouldHaveSingleItem();
        login.Provider.ShouldBe("ExampleCloud");
        login.ProviderDisplayName.ShouldBe("Example Cloud");
        login.ProviderSubject.ShouldBe("example-cloud-subject-42");

        var nobody = await _service.GetUserDetail("no-such-user");

        nobody.Claims.ShouldBeEmpty();
        nobody.Logins.ShouldBeEmpty();
    }

    [Fact]
    public async Task Sessions_ListMostRecentlyUsedFirst_AndKnowWhenTheyExpired()
    {
        var sessions = await _service.GetSessions();

        sessions.Total.ShouldBe(2);
        sessions.Truncated.ShouldBeFalse();
        sessions.Items.Select(s => s.DisplayName).ShouldBe(["Alice Newman", "Bob Smith"]);
        sessions.Items[0].SubjectId.ShouldBe(TestData.AliceId);
        sessions.Items[0].SessionId.ShouldBe("A3F1E0D9C8B7A695");
        sessions.Items[0].IsActive(TestData.Now).ShouldBeTrue();
        sessions.Items[1].IsActive(TestData.Now).ShouldBeFalse();
    }

    [Fact]
    public async Task Grants_ListNewestFirst_WithTheirStatus()
    {
        var grants = await _service.GetGrants();

        grants.Total.ShouldBe(3);
        grants.Items.Select(g => g.Type).ShouldBe(["authorization_code", "user_consent", "refresh_token"]);
        grants.Items.Select(g => g.Status(TestData.Now)).ShouldBe(["Consumed", "Active", "Expired"]);
        grants.Items[0].ClientId.ShouldBe("c7d1f0e2a9b84c53");
        grants.Items[0].SubjectId.ShouldBe(TestData.AliceId);
    }

    [Fact]
    public async Task Grants_BeyondTheLimit_AreCutOffAndCounted()
    {
        await using (var scope = _provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<NpgsqlPersistedGrantDbContext>();
            db.PersistedGrants.AddRange(Enumerable.Range(0, IdpAdminDataService.MaxRows).Select(i => new PersistedGrant
            {
                Key = $"bulk-{i}",
                Type = "refresh_token",
                ClientId = "bulk",
                CreationTime = TestData.Now.AddYears(-1).AddSeconds(i),
                Data = "not read"
            }));
            await db.SaveChangesAsync();
        }

        var grants = await _service.GetGrants();

        grants.Total.ShouldBe(IdpAdminDataService.MaxRows + 3);
        grants.Items.Count.ShouldBe(IdpAdminDataService.MaxRows);
        grants.Truncated.ShouldBeTrue();
        grants.Items[0].Type.ShouldBe("authorization_code");
    }

    [Fact]
    public async Task SigningKeys_ListNewestFirst()
    {
        var keys = await _service.GetSigningKeys();

        keys.Select(k => k.Id).ShouldBe(["6E1A2B3C4D5E6F708192A3B4C5D6E7F8", "0A9B8C7D6E5F40312233445566778899"]);
        keys[0].Algorithm.ShouldBe("RS256");
        keys[0].Use.ShouldBe("signing");
        keys[0].DataProtected.ShouldBeTrue();
        keys[0].Created.ShouldBe(TestData.Now.AddDays(-20));
    }

    [Fact]
    public async Task Communities_CarryTheirAnchorsAndIntermediates_WithStatus()
    {
        var communities = await _service.GetCommunities();

        communities.Select(c => c.Name).ShouldBe(["udap://Empty", "udap://Provider1", "udap://Retired"]);

        communities[0].Anchors.ShouldBeEmpty();
        communities[0].Status(TestData.Now).ShouldBe("No anchors");

        var provider1 = communities[1];
        provider1.Enabled.ShouldBeTrue();
        provider1.Default.ShouldBeTrue();
        var anchor = provider1.Anchors.ShouldHaveSingleItem();
        anchor.Name.ShouldBe("CN=Example Root CA, O=Example");
        anchor.Thumbprint.ShouldBe("A1B2C3D4E5F60718293A4B5C6D7E8F9001122334");
        anchor.Status(TestData.Now).ShouldBe("Valid");
        provider1.Status(TestData.Now).ShouldBe("Healthy");
        var intermediate = anchor.Intermediates.ShouldHaveSingleItem();
        intermediate.Name.ShouldBe("CN=Example Issuing CA, O=Example");
        intermediate.Status(TestData.Now).ShouldBe("Valid");

        var retired = communities[2];
        retired.Enabled.ShouldBeFalse();
        retired.Anchors.ShouldHaveSingleItem().Status(TestData.Now).ShouldBe("Expired");
        retired.Status(TestData.Now).ShouldBe("Disabled");
    }

    [Fact]
    public async Task Clients_CarryCommunityIssuerAndCertificates_CurrentFirst()
    {
        var clients = await _service.GetClients();

        clients.Select(c => c.ClientName).ShouldBe(["Disabled Auth Server", "Example Auth Server"]);

        var disabled = clients[0];
        disabled.Enabled.ShouldBeFalse();
        disabled.Community.ShouldBeNull();
        disabled.Certificates.ShouldBeEmpty();
        disabled.LastAccessed.ShouldBeNull();

        var client = clients[1];
        client.ClientId.ShouldBe("c7d1f0e2a9b84c53");
        client.Enabled.ShouldBeTrue();
        client.Community.ShouldBe("udap://Provider1");
        client.Issuer.ShouldBe("https://auth.example.com");
        client.GrantTypes.ShouldBe(["authorization_code"]);
        client.Scopes.ShouldBe(["fhirUser", "openid", "udap"]);
        client.RedirectUris.ShouldBe(["https://auth.example.com/federation/udap-tiered/signin"]);
        client.Updated.ShouldBe(TestData.Now.AddDays(-3));
        // Its own last-accessed date, which is newer than the newest of its three stored grants.
        client.LastAccessed.ShouldBe(TestData.Now.AddHours(-2));
        client.CertificateProblem.ShouldBeNull();
        client.Certificates.Select(c => c.KeyAlgorithm).ShouldBe(["ECDSA P-384", "RSA 2048"]);
        client.Certificates[0].IsCurrent.ShouldBeTrue();
        client.Certificates[1].RetiredUtc.ShouldBe(TestData.Now.AddDays(-3));
    }
}
