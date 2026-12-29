#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Udap.Auth.Server.Admin.Services;
using Udap.Auth.Server.Admin.UI;
using Udap.Auth.Server.Admin.UI.ViewModel;
using Udap.Server.Storage.DbContexts;

namespace Udap.Auth.Server.Admin.Tests;

/// <summary>
/// The web host's answer to <see cref="IAuthAdminData"/>, over the authorization server's own context on a
/// relational database in memory: what the pages' writes do to the tables.
/// </summary>
public class AdminDataServiceTests : IAsyncLifetime
{
    private static readonly DateTimeOffset Now = FakeAuthAdminData.Now;

    private SqliteConnection _connection = null!;
    private ServiceProvider _provider = null!;
    private IAuthAdminData _data = null!;

    public async Task InitializeAsync()
    {
        // One open connection keeps the in-memory database for the whole test.
        _connection = new SqliteConnection("Data Source=:memory:");
        await _connection.OpenAsync();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthAdminData(b => b.UseSqlite(_connection));

        _provider = services.BuildServiceProvider();

        await using var scope = _provider.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<UdapDbContext>().Database.EnsureCreatedAsync();

        _data = _provider.GetRequiredService<IAuthAdminData>();
    }

    public async Task DisposeAsync()
    {
        await _provider.DisposeAsync();
        await _connection.DisposeAsync();
    }

    [Fact]
    public void ThePagesGetTheSameServiceTheHostUses()
    {
        _data.ShouldBeSameAs(_provider.GetRequiredService<AdminDataService>());
    }

    [Fact]
    public async Task Community_IsAdded_Changed_AndDeleted()
    {
        var added = await _data.Save(new Community { Name = "udap://One", Enabled = false });
        added.Id.ShouldBeGreaterThan(0);

        await _data.Update(new Community { Id = added.Id, Name = "udap://Two", Enabled = true, Default = true });

        var read = (await _data.GetCommunities()).Single();
        read.Name.ShouldBe("udap://Two");
        read.Enabled.ShouldBeTrue();
        read.Default.ShouldBeTrue();

        (await _data.DeleteCommunity(added.Id)).ShouldBeTrue();
        (await _data.GetCommunities()).ShouldBeEmpty();
        (await _data.DeleteCommunity(added.Id)).ShouldBeFalse();
    }

    [Fact]
    public async Task Anchor_IsAddedWithItsCertificate_Renamed_Replaced_AndDeleted()
    {
        var community = await _data.Save(new Community { Name = "udap://One", Enabled = true });
        var first = FakeAuthAdminData.Certificate("CN=First Root", Now.AddYears(-1), Now.AddYears(5));

        var added = await _data.Save(NewAnchor(community, first, "First"));
        added.Id.ShouldBeGreaterThan(0);

        var read = (await _data.GetCommunities()).Single().Anchors.Single();
        read.Name.ShouldBe("First");
        read.Thumbprint.ShouldBe(first.Thumbprint);
        read.Certificate!.Thumbprint.ShouldBe(first.Thumbprint);
        read.Enabled.ShouldBeFalse();

        var renamed = NewAnchor(community, first, "Renamed");
        renamed.Id = added.Id;
        renamed.Enabled = true;
        await _data.Update(renamed);

        read = (await _data.GetCommunities()).Single().Anchors.Single();
        read.Name.ShouldBe("Renamed");
        read.Enabled.ShouldBeTrue();

        var second = FakeAuthAdminData.Certificate("CN=Second Root", Now.AddYears(-1), Now.AddYears(8));
        var replaced = NewAnchor(community, second, "Renamed");
        replaced.Id = added.Id;
        await _data.Update(replaced);

        read = (await _data.GetCommunities()).Single().Anchors.Single();
        read.Thumbprint.ShouldBe(second.Thumbprint);
        read.Certificate!.Subject.ShouldBe("CN=Second Root");

        (await _data.DeleteAnchor(added.Id)).ShouldBeTrue();
        (await _data.GetCommunities()).Single().Anchors.ShouldBeEmpty();
    }

    [Fact]
    public async Task Anchor_WithTheSameCertificate_IsRefused()
    {
        var community = await _data.Save(new Community { Name = "udap://One", Enabled = true });
        var certificate = FakeAuthAdminData.Certificate("CN=Root", Now.AddYears(-1), Now.AddYears(5));
        await _data.Save(NewAnchor(community, certificate, "First"));

        var refused = await Should.ThrowAsync<Exception>(() => _data.Save(NewAnchor(community, certificate, "Again")));

        refused.Message.ShouldContain("Duplicate anchor");
        (await _data.GetCommunities()).Single().Anchors.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Anchor_WhoseDatesAreNotTheCertificates_IsRefused()
    {
        var community = await _data.Save(new Community { Name = "udap://One", Enabled = true });
        var anchor = NewAnchor(community, FakeAuthAdminData.Certificate("CN=Root", Now.AddYears(-1), Now.AddYears(5)), "Root");
        anchor.BeginDate = anchor.BeginDate!.Value.AddDays(1);

        var refused = await Should.ThrowAsync<Exception>(() => _data.Save(anchor));

        refused.Message.ShouldBe("Invalid begin date.");
    }

    [Fact]
    public async Task Intermediate_IsAddedUnderItsAnchor_Changed_AndDeleted()
    {
        var community = await _data.Save(new Community { Name = "udap://One", Enabled = true });
        var anchor = await _data.Save(NewAnchor(community, FakeAuthAdminData.Certificate("CN=Root", Now.AddYears(-1), Now.AddYears(5)), "Root"));
        var first = FakeAuthAdminData.Certificate("CN=Issuing One", Now.AddYears(-1), Now.AddYears(2));

        var added = await _data.Save(NewIntermediate(anchor.Id, first, "Issuing"));
        added.Id.ShouldBeGreaterThan(0);

        var read = (await _data.GetCommunities()).Single().Anchors.Single().Intermediates.Single();
        read.Name.ShouldBe("Issuing");
        read.AnchorId.ShouldBe(anchor.Id);
        read.Thumbprint.ShouldBe(first.Thumbprint);

        var second = FakeAuthAdminData.Certificate("CN=Issuing Two", Now.AddYears(-1), Now.AddYears(3));
        var changed = NewIntermediate(anchor.Id, second, "Issuing renamed");
        changed.Id = added.Id;
        changed.Enabled = true;
        await _data.Update(changed);

        read = (await _data.GetCommunities()).Single().Anchors.Single().Intermediates.Single();
        read.Name.ShouldBe("Issuing renamed");
        read.Enabled.ShouldBeTrue();
        read.Thumbprint.ShouldBe(second.Thumbprint);
        read.AnchorId.ShouldBe(anchor.Id);

        (await _data.DeleteIntermediateCertificate(added.Id)).ShouldBeTrue();
        (await _data.GetCommunities()).Single().Anchors.Single().Intermediates.ShouldBeEmpty();
    }

    [Fact]
    public async Task TrustedIdentityService_IsAdded_Changed_AndDeleted()
    {
        var added = await _data.Save(new TrustedIdentityService { Issuer = " https://idp.example.com ", Name = "One", Audiences = "a\nb" });
        added.Id.ShouldBeGreaterThan(0);
        added.Issuer.ShouldBe("https://idp.example.com");
        added.Audiences.ShouldBe("a b");

        await Should.ThrowAsync<InvalidOperationException>(() => _data.Save(new TrustedIdentityService { Issuer = "https://IDP.example.com" }));
        await Should.ThrowAsync<InvalidOperationException>(() => _data.Save(new TrustedIdentityService { Issuer = "http://other.example.com" }));

        added.AuthenticationContextClasses.ShouldBeNull();

        added.Name = "Two";
        added.Enabled = false;
        added.AuthenticationContextClasses = "urn:example:two\n urn:example:three";
        (await _data.Save(added)).AuthenticationContextClasses.ShouldBe("urn:example:two urn:example:three");

        var read = (await _data.GetTrustedIdentityServices()).Single();
        read.Name.ShouldBe("Two");
        read.Enabled.ShouldBeFalse();
        read.AuthenticationContextClasses.ShouldBe("urn:example:two urn:example:three");

        (await _data.DeleteTrustedIdentityService(added.Id)).ShouldBeTrue();
        (await _data.GetTrustedIdentityServices()).ShouldBeEmpty();
    }

    [Fact]
    public async Task Overview_CountsTheTables_NamesOneItCannotRead_AndAboutNamesTheBuild()
    {
        var community = await _data.Save(new Community { Name = "udap://One", Enabled = true });
        await _data.Save(NewAnchor(community, FakeAuthAdminData.Certificate("CN=Root", Now.AddYears(-1), Now.AddYears(5)), "Root"));

        var overview = await _data.GetOverview();
        overview.Communities.ShouldBe(1);
        overview.Anchors.ShouldBe(1);
        overview.Intermediates.ShouldBe(0);

        // IdentityServer's client tables are not part of this context's own schema, so this database has
        // none: the count is left empty and the reason given, and the page still shows the rest.
        overview.Clients.ShouldBeNull();
        overview.Problems.ShouldHaveSingleItem().ShouldStartWith("Clients:");

        var about = await _data.GetAbout();
        about.Version.ShouldNotBeNullOrWhiteSpace();
        about.Runtime.ShouldStartWith(".NET");
    }

    private static Anchor NewAnchor(Community community, System.Security.Cryptography.X509Certificates.X509Certificate2 certificate, string name) => new()
    {
        CommunityId = community.Id,
        Community = community.Name,
        Name = name,
        Certificate = certificate,
        Thumbprint = certificate.Thumbprint,
        BeginDate = certificate.NotBefore.ToUniversalTime(),
        EndDate = certificate.NotAfter.ToUniversalTime()
    };

    private static IntermediateCertificate NewIntermediate(long anchorId, System.Security.Cryptography.X509Certificates.X509Certificate2 certificate, string name) => new()
    {
        AnchorId = anchorId,
        Name = name,
        Certificate = certificate,
        Thumbprint = certificate.Thumbprint,
        BeginDate = certificate.NotBefore.ToUniversalTime(),
        EndDate = certificate.NotAfter.ToUniversalTime()
    };
}
