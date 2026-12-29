#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Udap.Server.Storage;
using Udap.Server.Storage.DbContexts;
using Udap.Server.Storage.Extensions;
using Udap.Server.Storage.Options;
using Udap.Server.Storage.Stores;
using UdapServer.Tests.Stores;
using Xunit;

namespace UdapServer.Tests.EntityFramework.Stores;

/// <summary>
/// <see cref="ClientCertificateStoreContract"/> against <see cref="UdapClientRegistrationStore"/> on SQLite, and
/// the batch conversion of legacy clients.
/// </summary>
public class UdapClientCertificateStoreTests : ClientCertificateStoreContract, IClassFixture<TestDatabaseProvider<UdapDbContext>>, IDisposable
{
    private static readonly DbContextOptions<UdapDbContext> Options =
        DatabaseProviderBuilder.BuildSqlite<UdapDbContext, UdapConfigurationStoreOptions>(
            nameof(UdapClientCertificateStoreTests), new UdapConfigurationStoreOptions());

    private readonly List<UdapDbContext> _contexts = [];

    public UdapClientCertificateStoreTests(TestDatabaseProvider<UdapDbContext> fixture)
    {
        // The fixture deletes the database after the last test of the class.
        fixture.Options = [Options];

        using var context = new UdapDbContext(Options, true);
        context.Database.EnsureCreated();
    }

    // A new context for each store, as each request gets its own.
    protected override IUdapClientRegistrationStore NewStore()
    {
        return new UdapClientRegistrationStore(NewContext(), Substitute.For<ILogger<UdapClientRegistrationStore>>());
    }

    private UdapDbContext NewContext()
    {
        var context = new UdapDbContext(Options);
        _contexts.Add(context);

        return context;
    }

    public void Dispose()
    {
        foreach (var context in _contexts)
        {
            context.Dispose();
        }
    }

    [Fact]
    public async Task ThumbprintIsUniquePerClient()
    {
        var issuer = NewIssuer();
        using var certificate = CreateCertificate(issuer);
        var context = NewContext();
        context.ClientCertificates.Add(certificate.ToClientCertificate("unique_client", null, DateTime.UtcNow));
        context.ClientCertificates.Add(certificate.ToClientCertificate("unique_client", null, DateTime.UtcNow));

        await Assert.ThrowsAsync<DbUpdateException>(() => context.SaveChangesAsync());
    }

    [Fact]
    public async Task LayoutMigrator_ConvertsLegacyClients_AndCanRunAgain()
    {
        var issuer = NewIssuer();
        using var certificate = CreateCertificate(issuer);
        var legacy = LegacyLayoutClient(issuer, certificate, expired: true);
        await NewStore().UpsertClient(legacy);

        // Registered before the certificate secret existed: there is no certificate to take a thumbprint from.
        var withoutCertificateIssuer = NewIssuer();
        var withoutCertificate = LegacyLayoutClient(withoutCertificateIssuer, null);
        await NewStore().UpsertClient(withoutCertificate);

        var currentIssuer = NewIssuer();
        using var currentCertificate = CreateCertificate(currentIssuer);
        var current = CurrentLayoutClient(currentIssuer, currentCertificate);
        await NewStore().UpsertClient(current);
        await NewStore().RecordClientCertificate(current.ClientId, currentCertificate, null);

        var converted = await new UdapClientRegistrationLayoutMigrator(NewContext()).MigrateAsync();

        Assert.True(converted >= 1);

        AssertCurrentLayout((await NewStore().GetClient(legacy))!, issuer, certificate);
        var row = Assert.Single(await NewStore().GetClientCertificates(legacy.ClientId));
        Assert.True(row.IsCurrent);
        Assert.Equal(certificate.GetUdapThumbprint(), row.Thumbprint);
        Assert.Equal(int.Parse(CommunityId), row.CommunityId);
        Assert.Equal("RSA 2048", row.KeyAlgorithm);

        // No certificate: it gets the properties and keeps its secrets, so Duende still sees a secret.
        var kept = (await NewStore().GetClient(withoutCertificate))!;
        Assert.Equal(withoutCertificateIssuer, kept.Properties[UdapServerConstants.ClientPropertyConstants.Issuer]);
        Assert.Equal(CommunityId, kept.Properties[UdapServerConstants.ClientPropertyConstants.CommunityId]);
        Assert.Equal(2, kept.ClientSecrets.Count);
        Assert.True(kept.HasLegacyUdapSecrets());
        Assert.Empty(await NewStore().GetClientCertificates(withoutCertificate.ClientId));

        // A client already in the current layout is left alone.
        AssertCurrentLayout((await NewStore().GetClient(current))!, currentIssuer, currentCertificate);
        Assert.Single(await NewStore().GetClientCertificates(current.ClientId));

        // Again: nothing left to convert, nothing duplicated.
        Assert.Equal(0, await new UdapClientRegistrationLayoutMigrator(NewContext()).MigrateAsync());
        AssertCurrentLayout((await NewStore().GetClient(legacy))!, issuer, certificate);
        Assert.Single(await NewStore().GetClientCertificates(legacy.ClientId));
        Assert.Equal(2, (await NewStore().GetClient(withoutCertificate))!.ClientSecrets.Count);

        // The client that kept its legacy secrets is converted when it presents a certificate.
        using var presented = CreateCertificate(withoutCertificateIssuer);
        Assert.True(await NewStore().RecordClientCertificate(withoutCertificate.ClientId, presented, null));
        AssertCurrentLayout((await NewStore().GetClient(withoutCertificate))!, withoutCertificateIssuer, presented);
    }

    [Fact]
    public async Task LayoutMigrator_OnADatabaseWithoutLegacyClients_DoesNothing()
    {
        // Whatever earlier tests of this class left behind is converted first.
        await new UdapClientRegistrationLayoutMigrator(NewContext()).MigrateAsync();

        Assert.Equal(0, await new UdapClientRegistrationLayoutMigrator(NewContext()).MigrateAsync());
    }
}
