#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Duende.IdentityServer.Models;
using Microsoft.IdentityModel.Tokens;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Udap.Server.Storage;
using Udap.Server.Storage.Extensions;
using Udap.Server.Storage.Stores;
using Xunit;

namespace UdapServer.Tests.Stores;

/// <summary>
/// How a store keeps a UDAP client registration: issuer and community as client properties, the certificate
/// thumbprint as the only secret, the certificates as history rows, and clients of the legacy three-secret
/// layout read and converted. Run against every <see cref="IUdapClientRegistrationStore"/> the SDK ships.
/// </summary>
public abstract class ClientCertificateStoreContract
{
    protected const string CommunityId = "7";

    /// <summary>
    /// A store over the same data as every other store this test created, the way each request gets its own.
    /// </summary>
    protected abstract IUdapClientRegistrationStore NewStore();

    [Fact]
    public async Task Registration_WritesPropertiesThumbprintSecretAndOneCurrentCertificate()
    {
        var issuer = NewIssuer();
        using var certificate = CreateCertificate(issuer);
        var client = CurrentLayoutClient(issuer, certificate);

        Assert.False(await NewStore().UpsertClient(client));
        Assert.True(await NewStore().RecordClientCertificate(client.ClientId, certificate, int.Parse(CommunityId)));

        var stored = (await NewStore().GetClient(client))!;
        Assert.Equal(issuer, stored.Properties[UdapServerConstants.ClientPropertyConstants.Issuer]);
        Assert.Equal(CommunityId, stored.Properties[UdapServerConstants.ClientPropertyConstants.CommunityId]);
        Assert.Equal(issuer, stored.GetUdapIssuer());
        Assert.Equal(CommunityId, stored.GetUdapCommunityId());
        Assert.True(stored.IsUdapClient());
        Assert.False(stored.HasLegacyUdapSecrets());

        var secret = Assert.Single(stored.ClientSecrets);
        Assert.Equal(UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT, secret.Type);
        Assert.Equal(certificate.GetCertHashString(HashAlgorithmName.SHA256), secret.Value);
        Assert.Equal(64, secret.Value.Length);
        Assert.Equal(certificate.NotAfter.ToUniversalTime(), secret.Expiration);

        var row = Assert.Single(await NewStore().GetClientCertificates(client.ClientId));
        Assert.True(row.IsCurrent);
        Assert.Null(row.RetiredUtc);
        Assert.Equal(client.ClientId, row.ClientId);
        Assert.Equal(secret.Value, row.Thumbprint);
        Assert.Equal(certificate.Subject, row.Subject);
        Assert.Equal(certificate.Issuer, row.Issuer);
        Assert.Equal(certificate.SerialNumber, row.SerialNumber);
        Assert.Equal("RSA 2048", row.KeyAlgorithm);
        Assert.Equal(certificate.NotBefore.ToUniversalTime(), row.NotBefore);
        Assert.Equal(certificate.NotAfter.ToUniversalTime(), row.NotAfter);
        Assert.Equal(int.Parse(CommunityId), row.CommunityId);
        Assert.Equal(certificate.RawData, X509Certificate2.CreateFromPem(row.Certificate).RawData);

        var registration = (await NewStore().GetUdapRegistration(client.ClientId))!;
        Assert.Equal(issuer, registration.Issuer);
        Assert.Equal(int.Parse(CommunityId), registration.CommunityId);
        Assert.Equal(secret.Value, registration.CertificateThumbprint);
        Assert.Equal(certificate.NotAfter.ToUniversalTime(), registration.CertificateExpiration);
        Assert.False(registration.IsLegacyLayout);
    }

    [Fact]
    public async Task ReRegistration_WithRenewedCertificate_RetiresThePreviousCertificate()
    {
        var issuer = NewIssuer();
        using var first = CreateCertificate(issuer);
        using var renewed = CreateCertificate(issuer, ecdsa: true);
        var client = CurrentLayoutClient(issuer, first);

        await NewStore().UpsertClient(client);
        await NewStore().RecordClientCertificate(client.ClientId, first, null);

        // The registration endpoint builds a new client with a new client_id; the store finds the existing one.
        var again = CurrentLayoutClient(issuer, renewed);
        Assert.True(await NewStore().UpsertClient(again));
        Assert.Equal(client.ClientId, again.ClientId);
        Assert.True(await NewStore().RecordClientCertificate(again.ClientId, renewed, null));

        var rows = await NewStore().GetClientCertificates(client.ClientId);
        Assert.Equal(2, rows.Count);

        var current = Assert.Single(rows, r => r.IsCurrent);
        Assert.Equal(renewed.GetUdapThumbprint(), current.Thumbprint);
        Assert.Equal("ECDSA P-384", current.KeyAlgorithm);
        Assert.Null(current.RetiredUtc);

        var retired = Assert.Single(rows, r => !r.IsCurrent);
        Assert.Equal(first.GetUdapThumbprint(), retired.Thumbprint);
        Assert.NotNull(retired.RetiredUtc);

        var secret = Assert.Single((await NewStore().GetClient(client))!.ClientSecrets);
        Assert.Equal(renewed.GetUdapThumbprint(), secret.Value);
        Assert.Equal(renewed.NotAfter.ToUniversalTime(), secret.Expiration);

        // The same certificate again changes nothing.
        Assert.True(await NewStore().UpsertClient(CurrentLayoutClient(issuer, renewed)));
        Assert.False(await NewStore().RecordClientCertificate(client.ClientId, renewed, null));
        Assert.Equal(2, (await NewStore().GetClientCertificates(client.ClientId)).Count);
    }

    [Fact]
    public async Task GoingBackToAnEarlierCertificate_MakesItsRowCurrentAgain()
    {
        var issuer = NewIssuer();
        using var first = CreateCertificate(issuer);
        using var second = CreateCertificate(issuer);
        var client = CurrentLayoutClient(issuer, first);

        await NewStore().UpsertClient(client);
        await NewStore().RecordClientCertificate(client.ClientId, first, null);
        await NewStore().RecordClientCertificate(client.ClientId, second, null);
        Assert.True(await NewStore().RecordClientCertificate(client.ClientId, first, null));

        var rows = await NewStore().GetClientCertificates(client.ClientId);
        Assert.Equal(2, rows.Count);

        var current = Assert.Single(rows, r => r.IsCurrent);
        Assert.Equal(first.GetUdapThumbprint(), current.Thumbprint);
        Assert.Null(current.RetiredUtc);
    }

    [Fact]
    public async Task ReRegistration_OfALegacyClient_FindsItByItsSecretsAndConvertsIt()
    {
        var issuer = NewIssuer();
        using var first = CreateCertificate(issuer);
        using var renewed = CreateCertificate(issuer);
        var legacy = LegacyLayoutClient(issuer, first);
        await NewStore().UpsertClient(legacy);

        var again = CurrentLayoutClient(issuer, renewed);
        Assert.True(await NewStore().UpsertClient(again));
        Assert.Equal(legacy.ClientId, again.ClientId);
        Assert.True(await NewStore().RecordClientCertificate(again.ClientId, renewed, int.Parse(CommunityId)));

        var stored = (await NewStore().GetClient(legacy))!;
        AssertCurrentLayout(stored, issuer, renewed);

        // The certificate the legacy secret held is kept as history.
        var rows = await NewStore().GetClientCertificates(legacy.ClientId);
        Assert.Equal(2, rows.Count);
        Assert.Equal(renewed.GetUdapThumbprint(), Assert.Single(rows, r => r.IsCurrent).Thumbprint);
        var retired = Assert.Single(rows, r => !r.IsCurrent);
        Assert.Equal(first.GetUdapThumbprint(), retired.Thumbprint);
        Assert.NotNull(retired.RetiredUtc);
    }

    [Fact]
    public async Task RecordClientCertificate_ForALegacyClient_ConvertsIt()
    {
        var issuer = NewIssuer();
        using var certificate = CreateCertificate(issuer);
        var legacy = LegacyLayoutClient(issuer, certificate, expired: true);
        await NewStore().UpsertClient(legacy);

        // What the secret validator does after it validated the certificate of a legacy client.
        var registration = (await NewStore().GetUdapRegistration(legacy.ClientId))!;
        Assert.True(registration.IsLegacyLayout);
        Assert.Equal(issuer, registration.Issuer);
        Assert.Equal(int.Parse(CommunityId), registration.CommunityId);
        Assert.Null(registration.CertificateThumbprint);

        Assert.True(await NewStore().RecordClientCertificate(legacy.ClientId, certificate, registration.CommunityId));

        AssertCurrentLayout((await NewStore().GetClient(legacy))!, issuer, certificate);
        var row = Assert.Single(await NewStore().GetClientCertificates(legacy.ClientId));
        Assert.True(row.IsCurrent);
        Assert.Equal(certificate.GetUdapThumbprint(), row.Thumbprint);
        Assert.Equal(int.Parse(CommunityId), row.CommunityId);

        Assert.False((await NewStore().GetUdapRegistration(legacy.ClientId))!.IsLegacyLayout);
        Assert.False(await NewStore().RecordClientCertificate(legacy.ClientId, certificate, registration.CommunityId));
    }

    [Fact]
    public async Task RolloverClientSecrets_WritesTheCurrentLayout()
    {
        var issuer = NewIssuer();
        using var first = CreateCertificate(issuer);
        using var renewed = CreateCertificate(issuer);
        var client = CurrentLayoutClient(issuer, first);
        await NewStore().UpsertClient(client);
        await NewStore().RecordClientCertificate(client.ClientId, first, null);

        var secrets = await NewStore().RolloverClientSecrets(ClientAssertion(client.ClientId, renewed));

        var secret = Assert.Single(secrets!);
        Assert.Equal(UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT, secret.Type);
        Assert.Equal(renewed.GetUdapThumbprint(), secret.Value);
        Assert.Equal(renewed.NotAfter.ToUniversalTime(), secret.Expiration);

        var rows = await NewStore().GetClientCertificates(client.ClientId);
        Assert.Equal(renewed.GetUdapThumbprint(), Assert.Single(rows, r => r.IsCurrent).Thumbprint);
        Assert.Equal(first.GetUdapThumbprint(), Assert.Single(rows, r => !r.IsCurrent).Thumbprint);
    }

    [Fact]
    public async Task RolloverClientSecrets_WithACertificateOfAnotherIssuer_ChangesNothing()
    {
        var issuer = NewIssuer();
        using var certificate = CreateCertificate(issuer);
        using var other = CreateCertificate(NewIssuer());
        var client = CurrentLayoutClient(issuer, certificate);
        await NewStore().UpsertClient(client);
        await NewStore().RecordClientCertificate(client.ClientId, certificate, null);

        var secrets = await NewStore().RolloverClientSecrets(ClientAssertion(client.ClientId, other));

        Assert.Equal(certificate.GetUdapThumbprint(), Assert.Single(secrets!).Value);
        var row = Assert.Single(await NewStore().GetClientCertificates(client.ClientId));
        Assert.Equal(certificate.GetUdapThumbprint(), row.Thumbprint);
        Assert.True(row.IsCurrent);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CancelRegistration_FindsTheClientInEitherLayout_AndRetiresItsCertificates(bool legacy)
    {
        var issuer = NewIssuer();
        using var certificate = CreateCertificate(issuer);
        var client = legacy ? LegacyLayoutClient(issuer, certificate) : CurrentLayoutClient(issuer, certificate);
        await NewStore().UpsertClient(client);
        await NewStore().RecordClientCertificate(client.ClientId, certificate, null);

        // Another client of the same issuer in another community stays.
        using var otherCertificate = CreateCertificate(issuer);
        var otherCommunity = CurrentLayoutClient(issuer, otherCertificate, communityId: "8");
        await NewStore().UpsertClient(otherCommunity);
        await NewStore().RecordClientCertificate(otherCommunity.ClientId, otherCertificate, null);

        // A cancellation is a registration with no grant types: a current-layout client with a new client_id.
        var cancellation = CurrentLayoutClient(issuer, certificate);
        cancellation.AllowedGrantTypes = [];

        var cancelled = await NewStore().CancelRegistrationWithClientIds(cancellation);

        Assert.Equal(1, cancelled.Count);
        Assert.Equal(client.ClientId, Assert.Single(cancelled.ClientIds));
        Assert.Null(await NewStore().GetClient(client));
        Assert.Null(await NewStore().GetUdapRegistration(client.ClientId));
        Assert.Equal(0, await NewStore().CancelRegistration(cancellation));

        // The history outlives the client, with nothing current.
        var row = Assert.Single(await NewStore().GetClientCertificates(client.ClientId));
        Assert.False(row.IsCurrent);
        Assert.NotNull(row.RetiredUtc);

        Assert.NotNull(await NewStore().GetClient(otherCommunity));
        Assert.True(Assert.Single(await NewStore().GetClientCertificates(otherCommunity.ClientId)).IsCurrent);
    }

    [Fact]
    public async Task GetUdapRegistration_ReadsALegacyClientWhoseSecretsExpired()
    {
        var issuer = NewIssuer();
        using var certificate = CreateCertificate(issuer);
        var legacy = LegacyLayoutClient(issuer, certificate, expired: true);
        await NewStore().UpsertClient(legacy);

        var registration = (await NewStore().GetUdapRegistration(legacy.ClientId))!;

        Assert.Equal(legacy.ClientId, registration.ClientId);
        Assert.Equal(issuer, registration.Issuer);
        Assert.Equal(int.Parse(CommunityId), registration.CommunityId);
        Assert.True(registration.IsLegacyLayout);
    }

    [Fact]
    public async Task UnknownClient_HasNoRegistrationAndRecordsNothing()
    {
        var clientId = $"unknown_{Guid.NewGuid():N}";
        using var certificate = CreateCertificate(NewIssuer());

        Assert.Null(await NewStore().GetUdapRegistration(clientId));
        Assert.False(await NewStore().RecordClientCertificate(clientId, certificate, null));
        Assert.Empty(await NewStore().GetClientCertificates(clientId));
    }

    /// <summary>
    /// The reason the certificate left the secrets table: Duende limits a secret value to 4000 characters.
    /// </summary>
    [Fact]
    public async Task PostQuantumCertificate_IsStoredWhole()
    {
        var issuer = NewIssuer();
        using var certificate = CreateMlDsa87Certificate(issuer);
        Assert.True(Convert.ToBase64String(certificate.RawData).Length > 4000);

        var client = CurrentLayoutClient(issuer, certificate);
        await NewStore().UpsertClient(client);
        Assert.True(await NewStore().RecordClientCertificate(client.ClientId, certificate, null));

        var row = Assert.Single(await NewStore().GetClientCertificates(client.ClientId));
        Assert.Equal("ML-DSA-87", row.KeyAlgorithm);
        Assert.Equal(certificate.GetUdapThumbprint(), row.Thumbprint);
        Assert.Equal(
            Convert.ToBase64String(certificate.RawData),
            row.Certificate
                .Replace("-----BEGIN CERTIFICATE-----", string.Empty)
                .Replace("-----END CERTIFICATE-----", string.Empty)
                .ReplaceLineEndings(string.Empty));

        Assert.Equal(64, Assert.Single((await NewStore().GetClient(client))!.ClientSecrets).Value.Length);
    }

    protected static string NewIssuer()
    {
        return $"https://client.example.com/fhir/{Guid.NewGuid():N}";
    }

    protected static Client CurrentLayoutClient(string issuer, X509Certificate2 certificate, string communityId = CommunityId)
    {
        return new Client
        {
            ClientId = $"client_{Guid.NewGuid():N}",
            ClientName = "Test Client",
            AllowedGrantTypes = [GrantType.ClientCredentials],
            ClientSecrets =
            [
                new Secret
                {
                    Type = UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT,
                    Value = certificate.GetUdapThumbprint(),
                    Expiration = certificate.NotAfter.ToUniversalTime()
                }
            ],
            Properties = new Dictionary<string, string>
            {
                { UdapServerConstants.ClientPropertyConstants.Organization, UdapServerConstants.ClientPropertyConstants.DefaultOrgMap },
                { UdapServerConstants.ClientPropertyConstants.DataHolder, UdapServerConstants.ClientPropertyConstants.DefaultOrgMap },
                { UdapServerConstants.ClientPropertyConstants.Issuer, issuer },
                { UdapServerConstants.ClientPropertyConstants.CommunityId, communityId }
            }
        };
    }

    /// <summary>
    /// A client as earlier releases stored it: issuer, community and certificate in three secrets.
    /// </summary>
    protected static Client LegacyLayoutClient(string issuer, X509Certificate2? certificate, bool expired = false)
    {
        DateTime? expiration = expired ? DateTime.UtcNow.AddDays(-1) : certificate?.NotAfter.ToUniversalTime();

        var client = new Client
        {
            ClientId = $"legacy_{Guid.NewGuid():N}",
            ClientName = "Legacy Test Client",
            AllowedGrantTypes = [GrantType.ClientCredentials],
            ClientSecrets =
            [
                new Secret(issuer) { Type = UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME, Expiration = expiration },
                new Secret(CommunityId) { Type = UdapServerConstants.SecretTypes.UDAP_COMMUNITY, Expiration = expiration }
            ],
            Properties = new Dictionary<string, string>
            {
                { UdapServerConstants.ClientPropertyConstants.Organization, UdapServerConstants.ClientPropertyConstants.DefaultOrgMap },
                { UdapServerConstants.ClientPropertyConstants.DataHolder, UdapServerConstants.ClientPropertyConstants.DefaultOrgMap }
            }
        };

        if (certificate != null)
        {
            client.ClientSecrets.Add(new Secret(Convert.ToBase64String(certificate.Export(X509ContentType.Cert)))
            {
                Type = UdapServerConstants.SecretTypes.UDAP_X509_CERTIFICATE,
                Expiration = certificate.NotAfter.ToUniversalTime()
            });
        }

        return client;
    }

    protected static void AssertCurrentLayout(Client stored, string issuer, X509Certificate2 certificate)
    {
        Assert.Equal(issuer, stored.Properties[UdapServerConstants.ClientPropertyConstants.Issuer]);
        Assert.Equal(CommunityId, stored.Properties[UdapServerConstants.ClientPropertyConstants.CommunityId]);
        Assert.False(stored.HasLegacyUdapSecrets());

        var secret = Assert.Single(stored.ClientSecrets);
        Assert.Equal(UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT, secret.Type);
        Assert.Equal(certificate.GetUdapThumbprint(), secret.Value);
        Assert.Equal(certificate.NotAfter.ToUniversalTime(), secret.Expiration);
    }

    protected static X509Certificate2 CreateCertificate(string issuerSan, bool ecdsa = false)
    {
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri(issuerSan));

        if (ecdsa)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            var ecRequest = new CertificateRequest("CN=Test Client", key, HashAlgorithmName.SHA384);
            ecRequest.CertificateExtensions.Add(san.Build());
            return ecRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        }

        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=Test Client", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(san.Build());
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    /// <summary>
    /// Built with BouncyCastle, so the test does not need the platform to support ML-DSA.
    /// </summary>
    protected static X509Certificate2 CreateMlDsa87Certificate(string issuerSan)
    {
        var random = new SecureRandom();
        var keyGenerator = new MLDsaKeyPairGenerator();
        keyGenerator.Init(new MLDsaKeyGenerationParameters(random, MLDsaParameters.ml_dsa_87));
        var keyPair = keyGenerator.GenerateKeyPair();

        var name = new X509Name("CN=Post Quantum Test Client");
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.ValueOf(DateTime.UtcNow.Ticks));
        generator.SetIssuerDN(name);
        generator.SetSubjectDN(name);
        generator.SetNotBefore(DateTime.UtcNow.AddDays(-1));
        generator.SetNotAfter(DateTime.UtcNow.AddYears(1));
        generator.SetPublicKey(keyPair.Public);
        generator.AddExtension(
            X509Extensions.SubjectAlternativeName,
            false,
            new GeneralNames(new GeneralName(GeneralName.UniformResourceIdentifier, issuerSan)));

        var certificate = generator.Generate(new Asn1SignatureFactory("ML-DSA-87", keyPair.Private, random));

        return X509CertificateLoader.LoadCertificate(certificate.GetEncoded());
    }

    /// <summary>
    /// A client assertion as far as the stores read it: the certificate in the x5c header.
    /// </summary>
    protected static Udap.Common.Models.ParsedSecret ClientAssertion(string clientId, X509Certificate2 certificate)
    {
        var header = $$"""{"alg":"RS256","x5c":["{{Convert.ToBase64String(certificate.RawData)}}"]}""";
        var payload = $$"""{"iss":"{{clientId}}","sub":"{{clientId}}"}""";

        return new Udap.Common.Models.ParsedSecret
        {
            Id = clientId,
            Type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            Credential = $"{Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(header))}.{Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(payload))}.AA"
        };
    }
}
