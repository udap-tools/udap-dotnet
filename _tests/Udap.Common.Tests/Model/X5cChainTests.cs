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
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using NSubstitute;
using Shouldly;
using Udap.Common.Certificates;
using Udap.Common.Metadata;
using Udap.Model;
using Udap.Model.Access;
using Udap.Model.Registration;
using Udap.Model.Statement;
using IssuedCertificate = Udap.Common.Models.IssuedCertificate;

namespace Udap.Common.Tests.Model;

/// <summary>
/// The x5c header of UDAP JWTs carries the signing certificate followed by the intermediate that issued it.
/// </summary>
public class X5cChainTests
{
    private const string Password = "udap-test";
    private const string RsaClientPfx = "CertStore/issued/fhirlabs.net.client.pfx";
    private const string EcdsaClientPfx = "CertStore/issued/fhirlabs.net.ecdsa.client.pfx";
    private const string IntermediateSubject = "CN=SureFhir-Intermediate, OU=Intermediate, O=Fhir Coding, L=Portland, S=Oregon, C=US";

    [Fact]
    public void Build_OrdersLeafThenIssuingIntermediate_AndDropsRoot()
    {
        var (leaf, others) = LoadPfx(RsaClientPfx);

        // Root first, to show the order of the candidates does not matter.
        var chain = X5cChain.Build(leaf, others.OrderBy(c => X5cChain.IsSelfSigned(c) ? 0 : 1));

        Assert.Equal(2, chain.Count);
        Assert.Equal(leaf.Thumbprint, chain[0].Thumbprint);
        Assert.Equal(IntermediateSubject, chain[1].Subject);
        Assert.True(X5cChain.IncludesIssuingIntermediate(chain));
    }

    [Fact]
    public void Build_WithoutIntermediates_ReturnsLeafOnly()
    {
        var (leaf, others) = LoadPfx(RsaClientPfx);

        Assert.Single(X5cChain.Build(leaf, null));
        Assert.Single(X5cChain.Build(leaf, []));
        // Only the root: not an intermediate, so it is never placed in x5c.
        Assert.Single(X5cChain.Build(leaf, others.Where(X5cChain.IsSelfSigned)));
        Assert.False(X5cChain.IncludesIssuingIntermediate([leaf]));
    }

    [Fact]
    public void Build_IgnoresUnrelatedIntermediates()
    {
        var (leaf, _) = LoadPfx(RsaClientPfx);
        // An intermediate of another PKI (the untrusted client's issuer).
        var (_, untrustedChain) = LoadPfx("CertStore/issued/fhirlabs.net.untrusted.client.pfx");
        var unrelated = untrustedChain.Single(c => !X5cChain.IsSelfSigned(c));

        var chain = X5cChain.Build(leaf, untrustedChain);

        Assert.Single(chain);
        Assert.False(X5cChain.IncludesIssuingIntermediate([leaf, unrelated]));
    }

    [Theory]
    [InlineData(RsaClientPfx, UdapConstants.SupportedAlgorithm.RS256)]
    [InlineData(EcdsaClientPfx, UdapConstants.SupportedAlgorithm.ES384)]
    public void SignedSoftwareStatementBuilder_WithIntermediates_PutsIssuingIntermediateInX5c(string pfx, string algorithm)
    {
        var (leaf, others) = LoadPfx(pfx);

        var document = UdapDcrBuilderForClientCredentials
            .Create(leaf)
            .WithAudience("https://server/connect/register")
            .WithExpiration(TimeSpan.FromMinutes(5))
            .WithJwtId()
            .WithClientName("x5c test")
            .WithScope("system/Patient.rs")
            .Build();

        var jwt = SignedSoftwareStatementBuilder<UdapDynamicClientRegistrationDocument>
            .Create(leaf, others, document)
            .Build(algorithm);

        var x5c = ReadX5c(jwt);
        Assert.Equal(2, x5c.Count);
        Assert.Equal(leaf.Thumbprint, x5c[0].Thumbprint);
        Assert.Equal(IntermediateSubject, x5c[1].Subject);
    }

    [Fact]
    public void ExistingSingleCertificateBuilders_StillSendLeafOnly()
    {
        var (leaf, _) = LoadPfx(RsaClientPfx);

        var softwareStatement = UdapDcrBuilderForClientCredentials
            .Create(leaf)
            .WithAudience("https://server/connect/register")
            .WithExpiration(TimeSpan.FromMinutes(5))
            .WithJwtId()
            .BuildSoftwareStatement();

        Assert.Single(ReadX5c(softwareStatement));
    }

    [Fact]
    public async Task IssuedCertificateStore_CarriesIssuingIntermediate_IntoAllClientBuilders()
    {
        var store = CreateStore(RsaClientPfx, out _);
        await store.Resolve();

        var issued = Assert.Single(store.IssuedCertificates);
        var intermediate = Assert.Single(issued.Intermediates);
        Assert.Equal(IntermediateSubject, intermediate.Subject);

        var x5cCertificates = issued.GetX5cCertificates();
        Assert.Equal(2, x5cCertificates.Count);

        // Software statement
        var softwareStatement = UdapDcrBuilderForClientCredentials
            .Create(x5cCertificates)
            .WithAudience("https://server/connect/register")
            .WithExpiration(TimeSpan.FromMinutes(5))
            .WithJwtId()
            .BuildSoftwareStatement();
        AssertLeafThenIntermediate(softwareStatement, issued.Certificate);

        // Client assertion
        var tokenRequest = AccessTokenRequestForClientCredentialsBuilder
            .Create("client-id", "https://server/connect/token", x5cCertificates)
            .Build();
        AssertLeafThenIntermediate(tokenRequest.ClientAssertion.Value, issued.Certificate);

        // Certification
        var certification = UdapCertificationsAndEndorsementBuilder
            .Create("x5c certification", x5cCertificates)
            .WithExpiration(DateTime.UtcNow.AddMinutes(5))
            .BuildSoftwareStatement();
        AssertLeafThenIntermediate(certification, issued.Certificate);
    }

    [Fact]
    public async Task IssuedCertificateStore_LogsWarning_WhenIssuingIntermediateIsMissing()
    {
        var (leaf, _) = LoadPfx(RsaClientPfx);
        var leafOnlyPfx = Path.Combine(Path.GetTempPath(), $"x5c-leaf-only-{Guid.NewGuid():N}.pfx");
        await File.WriteAllBytesAsync(leafOnlyPfx, leaf.Export(X509ContentType.Pkcs12, Password));

        try
        {
            var store = CreateStore(leafOnlyPfx, out var logger);
            await store.Resolve();

            var issued = Assert.Single(store.IssuedCertificates);
            Assert.Empty(issued.Intermediates);
            Assert.Single(issued.GetX5cCertificates());
            Assert.Contains(logger.Entries, e => e.Level == LogLevel.Warning && e.Message.Contains("not available from the certificate store"));
        }
        finally
        {
            File.Delete(leafOnlyPfx);
        }
    }

    [Fact]
    public async Task IssuedCertificateStore_UsesCommunityIntermediates_WhenPfxHasOnlyTheLeaf()
    {
        var (leaf, _) = LoadPfx(RsaClientPfx);
        var leafOnlyPfx = Path.Combine(Path.GetTempPath(), $"x5c-leaf-only-{Guid.NewGuid():N}.pfx");
        await File.WriteAllBytesAsync(leafOnlyPfx, leaf.Export(X509ContentType.Pkcs12, Password));

        try
        {
            var store = CreateStore(leafOnlyPfx, out var logger, "CertStore/intermediates/SureFhirLabs_Intermediate.cer");
            await store.Resolve();

            var issued = Assert.Single(store.IssuedCertificates);
            Assert.Equal(IntermediateSubject, Assert.Single(issued.Intermediates).Subject);
            Assert.DoesNotContain(logger.Entries, e => e.Level == LogLevel.Warning);
        }
        finally
        {
            File.Delete(leafOnlyPfx);
        }
    }

    [Fact]
    public async Task SignedMetadata_ByDefault_SendsLeafOnly()
    {
        using var pki = new MetadataPki();
        var community = MetadataCommunity("udap://default");

        var x5c = ReadX5c(await SignMetadata(community, [community], [pki.Issue(community.Community)]));

        x5c.ShouldHaveSingleItem().Thumbprint.ShouldBe(pki.Leaf.Thumbprint);
    }

    [Fact]
    public async Task SignedMetadata_WithIssuingIntermediate_SendsLeafThenIntermediate_AndValidates()
    {
        using var pki = new MetadataPki();
        var community = MetadataCommunity("udap://tefca", includeIntermediate: true);

        var jwt = await SignMetadata(community, [community], [pki.Issue(community.Community)]);
        var x5c = ReadX5c(jwt);

        // Two entries: the root the store also holds is not sent.
        x5c.Select(c => c.Thumbprint).ShouldBe([pki.Leaf.Thumbprint, pki.Intermediate.Thumbprint]);
        x5c[1].Subject.ShouldBe(x5c[0].Issuer);

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(jwt, new TokenValidationParameters
        {
            IssuerSigningKey = new X509SecurityKey(x5c[0]),
            ValidIssuer = MetadataBaseUrl,
            ValidateAudience = false
        });
        result.IsValid.ShouldBeTrue(result.Exception?.Message);
    }

    [Fact]
    public async Task SignedMetadata_WithIssuingIntermediate_WhenNoneIsKnown_SendsLeafOnly_AndLogsWarning()
    {
        using var pki = new MetadataPki();
        var community = MetadataCommunity("udap://tefca", includeIntermediate: true);
        var logger = new ListLogger<UdapMetaDataBuilder<UdapMetadataOptions, UdapMetadata>>();

        var jwt = await SignMetadata(community, [community], [new IssuedCertificate(pki.Leaf, community.Community)], logger);

        ReadX5c(jwt).ShouldHaveSingleItem().Thumbprint.ShouldBe(pki.Leaf.Thumbprint);
        logger.Entries.ShouldContain(e =>
            e.Level == LogLevel.Warning && e.Message.Contains(community.Community) && e.Message.Contains(pki.Leaf.Thumbprint));
    }

    [Fact]
    public async Task SignedMetadata_IssuingIntermediate_IsChosenPerCommunity()
    {
        using var pki = new MetadataPki();
        var tefca = MetadataCommunity("udap://tefca", includeIntermediate: true);
        var other = MetadataCommunity("udap://other");
        UdapMetadataConfig[] communities = [tefca, other];
        IssuedCertificate[] issued = [pki.Issue(tefca.Community), pki.Issue(other.Community)];

        ReadX5c(await SignMetadata(tefca, communities, issued)).Count.ShouldBe(2);
        ReadX5c(await SignMetadata(other, communities, issued)).Count.ShouldBe(1);
    }

    private const string MetadataBaseUrl = "https://x5c.test/fhir/r4";

    private static UdapMetadataConfig MetadataCommunity(string name, bool includeIntermediate = false)
    {
        var config = new UdapMetadataConfig
        {
            Community = name,
            SignedMetadataConfig = new SignedMetadataConfig
            {
                AuthorizationEndpoint = "https://x5c.test/connect/authorize",
                TokenEndpoint = "https://x5c.test/connect/token",
                RegistrationEndpoint = "https://x5c.test/connect/register",
                RegistrationSigningAlgorithms = [UdapConstants.SupportedAlgorithm.RS256],
                TokenSigningAlgorithms = [UdapConstants.SupportedAlgorithm.RS256]
            }
        };

        // Set only when asked for, so the other tests cover the option's own default.
        if (includeIntermediate)
        {
            config.IncludeIssuingIntermediateInX5c = true;
        }

        return config;
    }

    /// <summary>Signs the metadata of <paramref name="community"/> on a server with all of <paramref name="communities"/>.</summary>
    private static async Task<string> SignMetadata(
        UdapMetadataConfig community,
        IEnumerable<UdapMetadataConfig> communities,
        IEnumerable<IssuedCertificate> issued,
        ILogger<UdapMetaDataBuilder<UdapMetadataOptions, UdapMetadata>>? logger = null)
    {
        var options = Substitute.For<IUdapMetadataOptionsProvider>();
        options.Value.Returns(new UdapMetadataOptions { UdapMetadataConfigs = communities.ToList() });

        var store = Substitute.For<IPrivateCertificateStore>();
        store.Resolve(Arg.Any<CancellationToken>()).Returns(store);
        store.IssuedCertificates.Returns(issued.ToList());

        var builder = new UdapMetaDataBuilder<UdapMetadataOptions, UdapMetadata>(
            options, store, logger ?? new ListLogger<UdapMetaDataBuilder<UdapMetadataOptions, UdapMetadata>>());

        var metadata = await builder.SignMetaData(MetadataBaseUrl, community.Community);

        return metadata.ShouldNotBeNull().SignedMetadata.ShouldNotBeNull();
    }

    /// <summary>In-memory root, intermediate and metadata signing certificate for <see cref="MetadataBaseUrl"/>.</summary>
    private sealed class MetadataPki : IDisposable
    {
        private readonly X509Certificate2 _root;

        public MetadataPki()
        {
            _root = Create("CN=x5c Root", null, new X509BasicConstraintsExtension(true, false, 0, true));
            Intermediate = Create("CN=x5c Intermediate", _root, new X509BasicConstraintsExtension(true, false, 0, true));

            var san = new SubjectAlternativeNameBuilder();
            san.AddUri(new Uri(MetadataBaseUrl));
            Leaf = Create("CN=x5c Leaf", Intermediate, new X509BasicConstraintsExtension(false, false, 0, true), san.Build());
        }

        public X509Certificate2 Intermediate { get; }

        public X509Certificate2 Leaf { get; }

        /// <summary>The signing certificate as a store that also holds the intermediate and root presents it.</summary>
        public IssuedCertificate Issue(string community) => new(Leaf, community, [_root, Intermediate]);

        public void Dispose()
        {
            Leaf.Dispose();
            Intermediate.Dispose();
            _root.Dispose();
        }

        private static X509Certificate2 Create(string subject, X509Certificate2? issuer, params X509Extension[] extensions)
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            foreach (var extension in extensions)
            {
                request.CertificateExtensions.Add(extension);
            }

            if (issuer == null)
            {
                return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            }

            using var certificate = request.Create(issuer, issuer.NotBefore, issuer.NotAfter, RandomNumberGenerator.GetBytes(8));
            return certificate.CopyWithPrivateKey(key);
        }
    }

    private static void AssertLeafThenIntermediate(string jwt, X509Certificate2 leaf)
    {
        var x5c = ReadX5c(jwt);
        Assert.Equal(2, x5c.Count);
        Assert.Equal(leaf.Thumbprint, x5c[0].Thumbprint);
        Assert.Equal(IntermediateSubject, x5c[1].Subject);
        Assert.True(X5cChain.IncludesIssuingIntermediate(x5c));
    }

    private static List<X509Certificate2> ReadX5c(string jwt)
    {
        var token = new JsonWebToken(jwt);
        Assert.True(token.TryGetHeaderValue<List<string>>("x5c", out var x5c));

#if NET9_0_OR_GREATER
        return x5c.Select(c => X509CertificateLoader.LoadCertificate(Convert.FromBase64String(c))).ToList();
#else
        return x5c.Select(c => new X509Certificate2(Convert.FromBase64String(c))).ToList();
#endif
    }

    private static (X509Certificate2 Leaf, List<X509Certificate2> Others) LoadPfx(string path)
    {
#if NET9_0_OR_GREATER
        var collection = X509CertificateLoader.LoadPkcs12CollectionFromFile(path, Password, X509KeyStorageFlags.Exportable);
#else
        var collection = new X509Certificate2Collection();
        collection.Import(path, Password, X509KeyStorageFlags.Exportable);
#endif
        var leaf = collection.Single(c => c.HasPrivateKey && !X5cChain.IsCertificateAuthority(c));

        return (leaf, collection.Where(c => c.Thumbprint != leaf.Thumbprint).ToList());
    }

    private static IssuedCertificateStore CreateStore(string pfxPath, out ListLogger<IssuedCertificateStore> logger, params string[] intermediates)
    {
        var manifest = new UdapFileCertStoreManifest
        {
            Communities =
            [
                new Community
                {
                    Name = "udap://fhirlabs.net",
                    Intermediates = intermediates.ToList(),
                    IssuedCerts = [new IssuedCertFile { FilePath = pfxPath, Password = Password }]
                }
            ]
        };

        logger = new ListLogger<IssuedCertificateStore>();

        return new IssuedCertificateStore(new StaticOptionsMonitor<UdapFileCertStoreManifest>(manifest), logger);
    }

    private sealed class StaticOptionsMonitor<T>(T value) : IOptionsMonitor<T>
    {
        public T CurrentValue => value;
        public T Get(string? name) => value;
        public IDisposable? OnChange(Action<T, string?> listener) => null;
    }

    private sealed class ListLogger<T> : ILogger<T>
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            Entries.Add((logLevel, formatter(state, exception)));
        }
    }
}
