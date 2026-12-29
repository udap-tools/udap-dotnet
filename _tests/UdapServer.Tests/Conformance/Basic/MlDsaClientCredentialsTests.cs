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
using Duende.IdentityServer.Models;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using NSubstitute;
using Udap.Client;
using Udap.Client.Extensions;
using Udap.Client.Configuration;
using Udap.Common.Models;
using Udap.Model;
using Udap.Model.Access;
using Udap.Model.Statement;
using Udap.Server.Configuration;
using Udap.Server.Validation;
using UdapServer.Tests.Common;
using Xunit.Abstractions;

// Certificates with ML-DSA keys are still marked experimental in .NET 10.
#pragma warning disable SYSLIB5006

namespace UdapServer.Tests.Conformance.Basic;

/// <summary>
/// A fact that needs ML-DSA from the platform: Windows with post-quantum CNG, or Linux with OpenSSL 3.5 or newer.
/// Elsewhere it is skipped.
/// </summary>
public sealed class MlDsaFactAttribute : FactAttribute
{
    public MlDsaFactAttribute()
    {
        if (!MLDsa.IsSupported)
        {
            Skip = "This platform has no ML-DSA (on Linux it needs OpenSSL 3.5 or newer).";
        }
    }
}

/// <summary>
/// A community whose whole PKI is post-quantum: an ML-DSA root, intermediate and client certificate. The client
/// registers and gets an access token, signing its software statement and client assertion with its ML-DSA key.
/// </summary>
[Collection("Udap.Auth.Server")]
public class MlDsaClientCredentialsTests
{
    private const string CommunityName = "udap://pqc.test";
    private const string ClientSan = "https://pqc.test/client";

    private readonly ITestOutputHelper _testOutputHelper;
    private readonly UdapAuthServerPipeline _mockPipeline = new UdapAuthServerPipeline();
    private X509Certificate2? _root;
    private X509Certificate2? _intermediate;

    public MlDsaClientCredentialsTests(ITestOutputHelper testOutputHelper)
    {
        _testOutputHelper = testOutputHelper;

        if (!MLDsa.IsSupported)
        {
            return;
        }

        _root = CreateCa("CN=PQC Test Root", MLDsaAlgorithm.MLDsa87, issuer: null);
        _intermediate = CreateCa("CN=PQC Test Intermediate", MLDsaAlgorithm.MLDsa87, _root);

        _mockPipeline.OnPostConfigureServices += services =>
        {
            services.AddSingleton(new ServerSettings
            {
                DefaultUserScopes = "udap",
                DefaultSystemScopes = "udap"
            });

            services.AddSingleton<IOptionsMonitor<UdapClientOptions>>(new OptionsMonitorForTests<UdapClientOptions>(
                new UdapClientOptions
                {
                    ClientName = "Mock Client",
                    Contacts = new HashSet<string> { "mailto:Joseph.Shook@Surescripts.com" }
                }));

            services.AddScoped<IUdapClient>(sp => new UdapClient(
                _mockPipeline.BrowserClient,
                sp.GetRequiredService<UdapClientDiscoveryValidator>(),
                sp.GetRequiredService<IOptionsMonitor<UdapClientOptions>>(),
                sp.GetRequiredService<ILogger<UdapClient>>()));
        };

        _mockPipeline.OnPreConfigureServices += (_, s) => s.AddSingleton(_mockPipeline.Clients);

        _mockPipeline.Initialize(enableLogging: true);
        _mockPipeline.BrowserClient.AllowAutoRedirect = false;

        _mockPipeline.Communities.Add(new Community
        {
            Name = CommunityName,
            Enabled = true,
            Default = true,
            Anchors =
            [
                new Anchor(_root, CommunityName)
                {
                    BeginDate = _root.NotBefore.ToUniversalTime(),
                    EndDate = _root.NotAfter.ToUniversalTime(),
                    Name = _root.Subject,
                    Enabled = true,
                    Intermediates =
                    [
                        new Intermediate(_intermediate)
                        {
                            BeginDate = _intermediate.NotBefore.ToUniversalTime(),
                            EndDate = _intermediate.NotAfter.ToUniversalTime(),
                            Name = _intermediate.Subject,
                            Enabled = true
                        }
                    ]
                }
            ]
        });

        _mockPipeline.IdentityScopes.Add(new IdentityResources.OpenId());
        _mockPipeline.ApiScopes.AddRange(new HL7SmartScopeExpander().ExpandToApiScopes("system/Patient.rs"));
    }

    [MlDsaTheory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public async Task Register_And_GetAccessToken(string algorithm)
    {
        var clientCert = CreateClient(algorithm);

        var udapClient = _mockPipeline.Resolve<IUdapClient>();
        udapClient.UdapServerMetadata = new UdapMetadata(Substitute.For<UdapMetadataOptions>())
            { RegistrationEndpoint = UdapAuthServerPipeline.RegistrationEndpoint };

        var regDocumentResult = await udapClient.RegisterClientCredentialsClient(clientCert, "system/Patient.rs");

        Assert.Null(regDocumentResult.GetError());

        // The caller asks for RS256, as every builder does by default; the ML-DSA key decides.
        var clientRequest = AccessTokenRequestForClientCredentialsBuilder.Create(
                regDocumentResult.ClientId,
                IdentityServerPipeline.TokenEndpoint,
                clientCert)
            .WithScope("system/Patient.rs")
            .Build(UdapConstants.SupportedAlgorithm.RS256);

        Assert.Equal(algorithm, new JsonWebToken(clientRequest.ClientAssertion.Value).Alg);

        var tokenResponse = await _mockPipeline.BackChannelClient.UdapRequestClientCredentialsTokenAsync(clientRequest);

        _testOutputHelper.WriteLine(tokenResponse.Raw);
        Assert.False(tokenResponse.IsError, tokenResponse.Error);
        Assert.Equal("system/Patient.rs", tokenResponse.Scope);
    }

    [MlDsaFact]
    public async Task Client_From_Another_MlDsa_Pki_Is_Refused()
    {
        var otherRoot = CreateCa("CN=Some Other PQC Root", MLDsaAlgorithm.MLDsa87, issuer: null);
        var clientCert = CreateEndEntity("CN=Stranger", MLDsaAlgorithm.MLDsa87, otherRoot);

        var udapClient = _mockPipeline.Resolve<IUdapClient>();
        udapClient.UdapServerMetadata = new UdapMetadata(Substitute.For<UdapMetadataOptions>())
            { RegistrationEndpoint = UdapAuthServerPipeline.RegistrationEndpoint };

        var regDocumentResult = await udapClient.RegisterClientCredentialsClient(clientCert, "system/Patient.rs");

        Assert.NotNull(regDocumentResult.GetError());
    }

    [MlDsaFact]
    public void Algorithm_Comes_From_The_Key()
    {
        Assert.Equal("ML-DSA-44", MlDsaSigningAlgorithm.ForCertificate(CreateClient("ML-DSA-44")));
        Assert.Equal("ML-DSA-65", MlDsaSigningAlgorithm.ForCertificate(CreateClient("ML-DSA-65")));
        Assert.Equal("ML-DSA-87", MlDsaSigningAlgorithm.ForCertificate(CreateClient("ML-DSA-87")));

        using var rsa = RSA.Create(2048);
        var rsaCert = new CertificateRequest("CN=rsa", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        Assert.Null(MlDsaSigningAlgorithm.ForCertificate(rsaCert));
    }

    private X509Certificate2 CreateClient(string algorithm) =>
        CreateEndEntity("CN=PQC Test Client", algorithm switch
        {
            "ML-DSA-44" => MLDsaAlgorithm.MLDsa44,
            "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
            _ => MLDsaAlgorithm.MLDsa87
        }, _intermediate!);

    private static X509Certificate2 CreateCa(string subject, MLDsaAlgorithm algorithm, X509Certificate2? issuer)
    {
        using var key = MLDsa.GenerateKey(algorithm);
        var request = new CertificateRequest(subject, key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        return Issue(request, key, issuer);
    }

    private static X509Certificate2 CreateEndEntity(string subject, MLDsaAlgorithm algorithm, X509Certificate2 issuer)
    {
        using var key = MLDsa.GenerateKey(algorithm);
        var request = new CertificateRequest(subject, key);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

        var subjectAltNames = new SubjectAlternativeNameBuilder();
        subjectAltNames.AddUri(new Uri(ClientSan));
        request.CertificateExtensions.Add(subjectAltNames.Build());

        return Issue(request, key, issuer);
    }

    private static X509Certificate2 Issue(CertificateRequest request, MLDsa key, X509Certificate2? issuer)
    {
        var notBefore = DateTimeOffset.UtcNow.AddDays(-1);

        if (issuer == null)
        {
            return request.CreateSelfSigned(notBefore, DateTimeOffset.UtcNow.AddDays(30));
        }

        request.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, includeKeyIdentifier: true, includeIssuerAndSerial: false));

        using var issuerKey = issuer.GetMLDsaPrivateKey()!;
        using var publicOnly = request.Create(
            issuer.SubjectName,
            X509SignatureGenerator.CreateForMLDsa(issuerKey),
            notBefore,
            new DateTimeOffset(issuer.NotAfter.ToUniversalTime()),
            RandomNumberGenerator.GetBytes(16));

        return publicOnly.CopyWithPrivateKey(key);
    }
}

/// <summary>The theory counterpart of <see cref="MlDsaFactAttribute"/>.</summary>
public sealed class MlDsaTheoryAttribute : TheoryAttribute
{
    public MlDsaTheoryAttribute()
    {
        if (!MLDsa.IsSupported)
        {
            Skip = "This platform has no ML-DSA (on Linux it needs OpenSSL 3.5 or newer).";
        }
    }
}
