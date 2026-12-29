#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Duende.IdentityServer.Models;
using Udap.Common.Models;
using Udap.Server.Storage;
using Udap.Server.Storage.Extensions;
using Udap.Server.Storage.Stores;
using Udap.Server.Stores.InMemory;
using Xunit;

namespace UdapServer.Tests.Stores;

/// <summary>
/// <see cref="ClientCertificateStoreContract"/> against <see cref="InMemoryUdapClientRegistrationStore"/>.
/// </summary>
public class InMemoryClientCertificateStoreTests : ClientCertificateStoreContract
{
    // The server registers the store scoped over a singleton client list: every NewStore() is a new instance
    // over the same list, and must see the certificate history the earlier instances wrote.
    private readonly List<Client> _clients = [];
    private readonly List<TieredClient> _tieredClients = [];

    protected override IUdapClientRegistrationStore NewStore()
    {
        return new InMemoryUdapClientRegistrationStore(_clients, _tieredClients, new List<Community>());
    }

    [Fact]
    public async Task CertificateHistory_BelongsToTheClientList()
    {
        var issuer = NewIssuer();
        using var certificate = CreateCertificate(issuer);
        var client = CurrentLayoutClient(issuer, certificate);
        await NewStore().UpsertClient(client);
        await NewStore().RecordClientCertificate(client.ClientId, certificate, null);

        var otherList = new InMemoryUdapClientRegistrationStore([], _tieredClients, new List<Community>());

        Assert.Single(await NewStore().GetClientCertificates(client.ClientId));
        Assert.Empty(await otherList.GetClientCertificates(client.ClientId));
    }
}

/// <summary>
/// A store written against an earlier release implements none of the members added for the certificate
/// history. The default implementations must keep it working.
/// </summary>
public class EarlierReleaseStoreTests
{
    [Fact]
    public async Task DefaultImplementations_ReadTheRegistrationThroughGetClient_AndRecordNothing()
    {
        using var certificate = CreateCertificate();
        IUdapClientRegistrationStore store = new EarlierReleaseStore(new Client
        {
            ClientId = "earlier",
            ClientSecrets =
            [
                new Secret("https://client.example.com/fhir") { Type = UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME, Expiration = DateTime.UtcNow.AddDays(-1) },
                new Secret("3") { Type = UdapServerConstants.SecretTypes.UDAP_COMMUNITY, Expiration = DateTime.UtcNow.AddDays(-1) }
            ]
        });

        var registration = (await store.GetUdapRegistration("earlier"))!;
        Assert.Equal("https://client.example.com/fhir", registration.Issuer);
        Assert.Equal(3, registration.CommunityId);
        Assert.True(registration.IsLegacyLayout);

        Assert.Null(await store.GetUdapRegistration("unknown"));
        Assert.False(await store.RecordClientCertificate("earlier", certificate, 3));
        Assert.Empty(await store.GetClientCertificates("earlier"));
    }

    [Fact]
    public async Task DefaultGetUdapRegistration_ReturnsNull_WhenGetClientIsNotImplemented()
    {
        IUdapClientRegistrationStore store = new EarlierReleaseStore(null);

        Assert.Null(await store.GetUdapRegistration("earlier"));
    }

    [Fact]
    public void KeyAlgorithmName_IsReadable()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(3072);
        using var rsaCertificate = new CertificateRequest("CN=rsa", rsa, System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.RSASignaturePadding.Pkcs1).CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
        using var ec = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        using var ecCertificate = new CertificateRequest("CN=ec", ec, System.Security.Cryptography.HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));

        Assert.Equal("RSA 3072", rsaCertificate.GetKeyAlgorithmName());
        Assert.Equal("ECDSA P-256", ecCertificate.GetKeyAlgorithmName());
    }

    private static X509Certificate2 CreateCertificate()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        return new CertificateRequest("CN=earlier", rsa, System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.RSASignaturePadding.Pkcs1).CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
    }

    /// <summary>
    /// Implements only the members the interface had before the certificate history.
    /// </summary>
    private sealed class EarlierReleaseStore(Client? client) : IUdapClientRegistrationStore
    {
        public Task<Client?> GetClient(Client lookup, CancellationToken token = default)
        {
            if (client == null)
            {
                throw new NotImplementedException();
            }

            return Task.FromResult(lookup.ClientId == client.ClientId ? client : null);
        }

        public Task<bool> UpsertClient(Client c, CancellationToken token = default) => throw new NotImplementedException();
        public Task<bool> UpsertTieredClient(TieredClient c, CancellationToken token = default) => throw new NotImplementedException();
        public Task<TieredClient?> FindTieredClientById(string clientId, CancellationToken token = default) => throw new NotImplementedException();
        public Task<TieredClient?> FindTieredClientByIdPBaseUrl(string idpBaseUrl, CancellationToken token = default) => throw new NotImplementedException();
        public Task<int> CancelRegistration(Client c, CancellationToken token = default) => throw new NotImplementedException();
        public Task<IEnumerable<Anchor>> GetAnchors(string? community, CancellationToken token = default) => throw new NotImplementedException();
        public Task<IEnumerable<X509Certificate2>?> GetCommunityCertificates(long communityId, CancellationToken token = default) => throw new NotImplementedException();
        public Task<X509Certificate2Collection?> GetIntermediateCertificates(CancellationToken token = default) => throw new NotImplementedException();
        public Task<X509Certificate2Collection?> GetAnchorsCertificates(string? community, CancellationToken token = default) => throw new NotImplementedException();
        public Task<int?> GetCommunityId(string community, CancellationToken token = default) => throw new NotImplementedException();
        public Task<string?> GetCommunityName(string communityId, CancellationToken token = default) => throw new NotImplementedException();
        public Task<ICollection<Secret>?> RolloverClientSecrets(Udap.Common.Models.ParsedSecret secret, CancellationToken token = default) => throw new NotImplementedException();
    }
}
