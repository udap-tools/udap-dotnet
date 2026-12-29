#region (c) 2023-2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Duende.IdentityServer.Models;
using Xunit;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Udap.Server.Storage;
using Udap.Server.Storage.DbContexts;
using Udap.Server.Storage.Extensions;
using Udap.Server.Storage.Options;
using Udap.Server.Storage.Stores;

namespace UdapServer.Tests.EntityFramework.Stores;

public class UdapClientRegistrationStoreTests : StorageFixture<UdapClientRegistrationStoreTests, UdapDbContext, UdapConfigurationStoreOptions>
{
     public UdapClientRegistrationStoreTests(TestDatabaseProvider<UdapDbContext> fixture) : base(fixture)
    {
        foreach (var options in TestDatabaseProviders)
        {
            using var context = new UdapDbContext(options, true);
            context.Database.EnsureCreated();
        }
    }
    
    [Theory]
    [MemberData(nameof(TestDatabaseProviders))]
    public async Task RegisterWithUrlRedirectAndRegisterWithDifferentUrlRedirect(DbContextOptions<UdapDbContext> options)
    {
        var testClient = new Client
        {
            ClientId = "test_client",
            ClientName = "Test Client",
            RedirectUris = ["http://localhost"],
            PostLogoutRedirectUris = ["http://localhost/signed-out"],
            AllowedGrantTypes = new List<string>
            {
                GrantType.AuthorizationCode
            },
            Properties = new Dictionary<string, string>
            {
                {UdapServerConstants.ClientPropertyConstants.Issuer, "http://localhost"},
                {UdapServerConstants.ClientPropertyConstants.CommunityId, "http://community_1"},
                {UdapServerConstants.ClientPropertyConstants.Organization, UdapServerConstants.ClientPropertyConstants.DefaultOrgMap},
                {UdapServerConstants.ClientPropertyConstants.DataHolder, UdapServerConstants.ClientPropertyConstants.DefaultOrgMap}
            }
        };

        await using var context = new UdapDbContext(options);
        var store = new UdapClientRegistrationStore(context, Substitute.For<ILogger<UdapClientRegistrationStore>>());
        var result = await store.UpsertClient(testClient);
        Assert.False(result);

        var client = await store.GetClient(testClient);
        Assert.NotNull(client);
        Assert.Equal(testClient.ClientId, client.ClientId);
        Assert.Equal("http://localhost", client.RedirectUris.Single());
        // Updated is the last time the client registered again: none yet.
        Assert.Null(await context.Clients.Where(c => c.ClientId == testClient.ClientId).Select(c => c.Updated).SingleAsync());

        //
        // Re-register with different RedirectUrl
        //
        var before = DateTime.UtcNow;
        testClient.RedirectUris = ["http://localhost2"];
        testClient.PostLogoutRedirectUris = ["http://localhost2/signed-out"];
        result = await store.UpsertClient(testClient);
        Assert.True(result);
        Assert.Equal("http://localhost2/signed-out", await context.Clients
            .Where(c => c.ClientId == testClient.ClientId)
            .SelectMany(c => c.PostLogoutRedirectUris)
            .Select(u => u.PostLogoutRedirectUri)
            .SingleAsync());
        var updated = await context.Clients.Where(c => c.ClientId == testClient.ClientId).Select(c => c.Updated).SingleAsync();
        Assert.NotNull(updated);
        Assert.InRange(updated.Value, before.AddSeconds(-1), DateTime.UtcNow.AddSeconds(1));
        client = await store.GetClient(testClient);
        Assert.NotNull(client);
        Assert.Equal(testClient.ClientId, client.ClientId);
        Assert.Equal("http://localhost2", client.RedirectUris.Single());
    }

    [Theory]
    [MemberData(nameof(TestDatabaseProviders))]
    public async Task RecordClientUse_StampsLastAccessed_AtMostOnceAnHour(DbContextOptions<UdapDbContext> options)
    {
        var clientId = $"used_client_{Guid.NewGuid():N}";

        await using var context = new UdapDbContext(options);
        var store = new UdapClientRegistrationStore(context, Substitute.For<ILogger<UdapClientRegistrationStore>>());
        await store.UpsertClient(new Client
        {
            ClientId = clientId,
            ClientName = "Used Client",
            AllowedGrantTypes = [GrantType.ClientCredentials],
            Properties = new Dictionary<string, string>
            {
                {UdapServerConstants.ClientPropertyConstants.Issuer, $"https://{clientId}.example.com"},
                {UdapServerConstants.ClientPropertyConstants.CommunityId, "http://community_1"}
            }
        });

        Task<DateTime?> LastAccessed() =>
            context.Clients.AsNoTracking().Where(c => c.ClientId == clientId).Select(c => c.LastAccessed).SingleAsync();

        Assert.Null(await LastAccessed());

        var before = DateTime.UtcNow;
        await store.RecordClientUse(clientId);
        var first = await LastAccessed();
        Assert.NotNull(first);
        Assert.InRange(first.Value, before.AddSeconds(-1), DateTime.UtcNow.AddSeconds(1));

        // Used again right away: nothing is written.
        await store.RecordClientUse(clientId);
        Assert.Equal(first, await LastAccessed());

        // Another server instance wrote it long ago: this one writes again.
        await context.Clients.Where(c => c.ClientId == clientId)
            .ExecuteUpdateAsync(set => set.SetProperty(c => c.LastAccessed, DateTime.UtcNow.AddHours(-2)));
        await new UdapClientRegistrationStore(context, Substitute.For<ILogger<UdapClientRegistrationStore>>())
            .RecordClientUse(clientId);
        // The process-wide note of the first write still holds, so the stale value stays until the hour is up.
        Assert.True(await LastAccessed() < before);

        await store.RecordClientUse("no_such_client");
    }

    [Theory]
    [MemberData(nameof(TestDatabaseProviders))]
    public async Task UpsertTieredClient_DisableThenReRegister_StoresTheIdPsCurrentRegistration(DbContextOptions<UdapDbContext> options)
    {
        var idpBaseUrl = $"https://idp-{Guid.NewGuid():N}.example.com";

        await using var context = new UdapDbContext(options);
        var community = new Udap.Server.Storage.Entities.Community { Name = $"udap://{Guid.NewGuid():N}/", Enabled = true };
        context.Communities.Add(community);
        await context.SaveChangesAsync();

        var store = new UdapClientRegistrationStore(context, Substitute.For<ILogger<UdapClientRegistrationStore>>());

        Udap.Common.Models.TieredClient Registration(string clientId, string tokenEndpoint, bool enabled) => new()
        {
            ClientName = "AuthServer Client",
            ClientId = clientId,
            IdPBaseUrl = idpBaseUrl,
            RedirectUri = "https://client.example.com/callback",
            ClientUriSan = "https://auth.example.com",
            CommunityId = community.Id,
            Enabled = enabled,
            TokenEndpoint = tokenEndpoint
        };

        Assert.False(await store.UpsertTieredClient(Registration("first", "https://idp.example.com/connect/token", true)));

        // Disabled after invalid_client: everything else is kept.
        var disabled = (await store.FindTieredClientByIdPBaseUrl(idpBaseUrl))!;
        disabled.Enabled = false;
        Assert.True(await store.UpsertTieredClient(disabled));

        var stored = (await store.FindTieredClientByIdPBaseUrl(idpBaseUrl))!;
        Assert.False(stored.Enabled);
        Assert.Equal("first", stored.ClientId);
        Assert.Equal("https://idp.example.com/connect/token", stored.TokenEndpoint);

        // Registered again: the IdP issued a new client_id and token endpoint, and the row is enabled.
        var reRegistration = Registration("second", "https://idp.example.com/oauth/token", true);
        Assert.True(await store.UpsertTieredClient(reRegistration));
        Assert.Equal("second", reRegistration.ClientId);

        stored = (await store.FindTieredClientByIdPBaseUrl(idpBaseUrl))!;
        Assert.True(stored.Enabled);
        Assert.Equal("second", stored.ClientId);
        Assert.Equal("https://idp.example.com/oauth/token", stored.TokenEndpoint);
        Assert.Null(await store.FindTieredClientById("first"));
    }

    [Theory]
    [MemberData(nameof(TestDatabaseProviders))]
    public async Task ConcurrentRegistrationsOfTheSameClient_CreateOneClient(DbContextOptions<UdapDbContext> options)
    {
        var issuer = $"https://client.example.com/{Guid.NewGuid():N}";

        // Each registration request gets a new client_id, a new DbContext and a new store, as the endpoint does.
        var results = await Task.WhenAll(Enumerable.Range(0, 4).Select(i => Task.Run(async () =>
        {
            await using var context = new UdapDbContext(options);
            var store = new UdapClientRegistrationStore(context, Substitute.For<ILogger<UdapClientRegistrationStore>>());

            return await store.UpsertClient(new Client
            {
                ClientId = $"concurrent_{Guid.NewGuid():N}",
                ClientName = "Concurrent Client",
                AllowedGrantTypes = new List<string> { GrantType.ClientCredentials },
                Properties = new Dictionary<string, string>
                {
                    {UdapServerConstants.ClientPropertyConstants.Issuer, issuer},
                    {UdapServerConstants.ClientPropertyConstants.CommunityId, "http://community_1"},
                    { UdapServerConstants.ClientPropertyConstants.Organization, UdapServerConstants.ClientPropertyConstants.DefaultOrgMap },
                    { UdapServerConstants.ClientPropertyConstants.DataHolder, UdapServerConstants.ClientPropertyConstants.DefaultOrgMap }
                }
            });
        })));

        Assert.Single(results, created => !created);

        await using var verify = new UdapDbContext(options);
        Assert.Equal(1, await verify.Clients.CountAsync(c => c.Properties.Any(p =>
            p.Key == UdapServerConstants.ClientPropertyConstants.Issuer && p.Value == issuer)));
    }

    [Theory]
    [MemberData(nameof(TestDatabaseProviders))]
    public async Task RegisterTwoCommunitiesWithSameISS_AndCancelOne(DbContextOptions<UdapDbContext> options)
    {
        var testClient_community1 = new Client
        {
            ClientId = "test_client_1",
            ClientName = "Test Client_1",
            RedirectUris = ["http://localhost"],
            AllowedGrantTypes = new List<string>
            {
                GrantType.AuthorizationCode
            },
            Properties = new Dictionary<string, string>
            {
                {UdapServerConstants.ClientPropertyConstants.Issuer, "http://localhost"},
                {UdapServerConstants.ClientPropertyConstants.CommunityId, "http://community_1"},
                {UdapServerConstants.ClientPropertyConstants.Organization, UdapServerConstants.ClientPropertyConstants.DefaultOrgMap},
                {UdapServerConstants.ClientPropertyConstants.DataHolder, UdapServerConstants.ClientPropertyConstants.DefaultOrgMap}
            }
        };

        var testClient_community2 = new Client
        {
            ClientId = "test_client_2",
            ClientName = "Test Client_2",
            RedirectUris = ["http://localhost2"],
            AllowedGrantTypes = new List<string>
            {
                GrantType.AuthorizationCode
            },
            Properties = new Dictionary<string, string>
            {
                {UdapServerConstants.ClientPropertyConstants.Issuer, "http://localhost"},
                {UdapServerConstants.ClientPropertyConstants.CommunityId, "http://community_2"},
                {UdapServerConstants.ClientPropertyConstants.Organization, UdapServerConstants.ClientPropertyConstants.DefaultOrgMap},
                {UdapServerConstants.ClientPropertyConstants.DataHolder, UdapServerConstants.ClientPropertyConstants.DefaultOrgMap}
            }
        };

        // First Register
        await using (var context = new UdapDbContext(options))
        {
            var store = new UdapClientRegistrationStore(context,
                Substitute.For<ILogger<UdapClientRegistrationStore>>());
            var result = await store.UpsertClient(testClient_community1);
            Assert.False(result);

            var client = await store.GetClient(testClient_community1);
            Assert.NotNull(client);
            Assert.Equal(testClient_community1.ClientId, client.ClientId);
            Assert.Equal("http://localhost", client.RedirectUris.Single());
        }

        // Second Register
        await using (var context = new UdapDbContext(options))
        {
            var store = new UdapClientRegistrationStore(context, Substitute.For<ILogger<UdapClientRegistrationStore>>());
            var result = await store.UpsertClient(testClient_community2);
            Assert.False(result);

            var client = await store.GetClient(testClient_community2);
            Assert.NotNull(client);
            Assert.Equal(testClient_community2.ClientId, client.ClientId);
            Assert.Equal("http://localhost2", client.RedirectUris.Single());
        }


        // Cancel Client 1
        await using (var context = new UdapDbContext(options))
        {
            testClient_community1.AllowedGrantTypes = new List<string>();

            var store = new UdapClientRegistrationStore(context,
                Substitute.For<ILogger<UdapClientRegistrationStore>>());
            var result = await store.CancelRegistrationWithClientIds(testClient_community1);
            Assert.Equal(1, result.Count);
            Assert.Equal(testClient_community1.ClientId, Assert.Single(result.ClientIds));

            // Nothing left to cancel
            Assert.Equal(0, await store.CancelRegistration(testClient_community1));

            // Client 1 is deleted
            var client = await store.GetClient(testClient_community1);
            Assert.Null(client);

            // Client 2 still exists
            client = await store.GetClient(testClient_community2);
            Assert.NotNull(client);
        }
    }

    [Theory]
    [MemberData(nameof(TestDatabaseProviders))]
    public async Task RegisterWithCertificateAndUpdateOnReRegistration(DbContextOptions<UdapDbContext> options)
    {
        using var cert1 = CreateSelfSignedCert("CN=TestClient1");

        Client Registration(X509Certificate2 certificate) => new()
        {
            ClientId = "test_client_cert",
            ClientName = "Test Client With Cert",
            AllowedGrantTypes = new List<string> { GrantType.ClientCredentials },
            ClientSecrets = new List<Secret>
            {
                new Secret(certificate.GetUdapThumbprint()) { Type = UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT, Expiration = certificate.NotAfter.ToUniversalTime() }
            },
            Properties = new Dictionary<string, string>
            {
                { UdapServerConstants.ClientPropertyConstants.Issuer, "http://localhost/cert" },
                { UdapServerConstants.ClientPropertyConstants.CommunityId, "1" },
                { UdapServerConstants.ClientPropertyConstants.Organization, UdapServerConstants.ClientPropertyConstants.DefaultOrgMap },
                { UdapServerConstants.ClientPropertyConstants.DataHolder, UdapServerConstants.ClientPropertyConstants.DefaultOrgMap }
            }
        };

        var testClient = Registration(cert1);

        // Initial registration
        await using (var context = new UdapDbContext(options))
        {
            var store = new UdapClientRegistrationStore(context, Substitute.For<ILogger<UdapClientRegistrationStore>>());
            var result = await store.UpsertClient(testClient);
            Assert.False(result);
            Assert.True(await store.RecordClientCertificate(testClient.ClientId, cert1, 1));
        }

        // Verify certificate was stored: its thumbprint as the secret, the certificate as a row
        await using (var context = new UdapDbContext(options))
        {
            var entity = await context.Clients
                .Include(c => c.ClientSecrets)
                .SingleAsync(c => c.ClientId == testClient.ClientId);

            var thumbprintSecret = Assert.Single(entity.ClientSecrets);
            Assert.Equal(UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT, thumbprintSecret.Type);
            Assert.Equal(cert1.GetUdapThumbprint(), thumbprintSecret.Value);

            var row = await context.ClientCertificates.SingleAsync(c => c.ClientId == testClient.ClientId);
            Assert.True(row.IsCurrent);
            Assert.Equal(cert1.RawData, X509Certificate2.CreateFromPem(row.Certificate).RawData);
        }

        // Re-register with a new certificate
        using var cert2 = CreateSelfSignedCert("CN=TestClient2");

        await using (var context = new UdapDbContext(options))
        {
            var store = new UdapClientRegistrationStore(context, Substitute.For<ILogger<UdapClientRegistrationStore>>());
            var result = await store.UpsertClient(Registration(cert2));
            Assert.True(result);
            Assert.True(await store.RecordClientCertificate(testClient.ClientId, cert2, 1));
        }

        // Verify certificate was updated, and the first one kept as history
        await using (var context = new UdapDbContext(options))
        {
            var entity = await context.Clients
                .Include(c => c.ClientSecrets)
                .SingleAsync(c => c.ClientId == testClient.ClientId);

            var thumbprintSecret = Assert.Single(entity.ClientSecrets);
            Assert.Equal(cert2.GetUdapThumbprint(), thumbprintSecret.Value);
            Assert.Equal(cert2.NotAfter.ToUniversalTime(), thumbprintSecret.Expiration);

            var rows = await context.ClientCertificates.Where(c => c.ClientId == testClient.ClientId).ToListAsync();
            Assert.Equal(2, rows.Count);
            Assert.Equal(cert2.GetUdapThumbprint(), Assert.Single(rows, r => r.IsCurrent).Thumbprint);

            var retired = Assert.Single(rows, r => !r.IsCurrent);
            Assert.Equal(cert1.GetUdapThumbprint(), retired.Thumbprint);
            Assert.NotNull(retired.RetiredUtc);
        }
    }

    private static X509Certificate2 CreateSelfSignedCert(string subject)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(1));
    }
}