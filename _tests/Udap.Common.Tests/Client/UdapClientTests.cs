#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using MartinCostello.Logging.XUnit;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Text.Json;
using Udap.Client;
using Udap.Client.Configuration;
using Udap.Common.Certificates;
using Udap.Common.Metadata;
using Udap.Model;
using Udap.Support.Tests.Client;
using Xunit.Abstractions;

namespace Udap.Common.Tests.Client;


public class UdapClientTests
{
    private readonly ITestOutputHelper _testOutputHelper;
    private readonly IConfigurationRoot _configuration;
    private readonly ServiceProvider _serviceProvider;

    readonly ChainProblemStatus _problemFlags = ChainProblemStatus.NotTimeValid |
                                        ChainProblemStatus.Revoked |
                                        ChainProblemStatus.NotSignatureValid |
                                        ChainProblemStatus.InvalidBasicConstraints;
                                        // ChainProblemStatus.OfflineRevocation; Do not test revocation in unit tests

    public UdapClientTests(ITestOutputHelper testOutputHelper)
    {
        _testOutputHelper = testOutputHelper;
        _configuration = new ConfigurationBuilder()
            .AddJsonFile("appsettings.json", false, true)
            .Build();

        _serviceProvider = new ServiceCollection()
            .AddLogging(builder =>
            {
                builder.AddConfiguration(_configuration.GetSection("Logging"));
                builder.AddProvider(new XUnitLoggerProvider(testOutputHelper, new XUnitLoggerOptions()));
                // builder.SetMinimumLevel(LogLevel.Warning); 
            })
            .BuildServiceProvider();
    }

    /// <summary>
    /// Test with just the basics.  Some good comments to see how all the parts fit together
    /// </summary>
    /// <returns></returns>
    [Fact]
    public async Task StandardSuccessTest()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, _) = await BuildClientSupport();

        //
        // The actual UdapClient.  There are two examples of using it in the _tests/client folder
        //
        var udapClient = new UdapClient(
             httpClientMock,
             udapClientDiscoveryValidator,
             udapClientIOptions,
             _serviceProvider.GetRequiredService<ILogger<UdapClient>>());


        var disco = await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", null);

        Assert.False(disco.IsError, $"\nError: {disco.Error} \nError Type: {disco.ErrorType}\n{disco.Raw}");
        Assert.Equal(HttpStatusCode.OK, disco.HttpStatusCode);
        Assert.NotNull(udapClient.UdapServerMetadata);


        //
        // Various properties asserted
        // These tests are also in the Udap.Metadata tests.  Those tests are integration and only cover the Framework version of the current web service.
        // These tests are easier to test against all the current framework versions.  For example currently this test is testing .Net 6, 7 and 8
        // ensuring we get good coverage
        //
        var verSupported = disco.UdapVersionsSupported!.ToList();
        Assert.NotEmpty(verSupported);
        Assert.Equal("1", verSupported.Single());


        var extensions = disco.UdapAuthorizationExtensionsSupported!.ToList();
        Assert.NotEmpty(extensions);
        var hl7B2B = extensions.SingleOrDefault(c => c == "hl7-b2b");
        Assert.False(string.IsNullOrEmpty(hl7B2B));


        Assert.Contains("hl7-b2b", disco.UdapAuthorizationExtensionsRequired!);


        var certificationsSupported = disco.UdapCertificationsSupported!.SingleOrDefault(c => c == "http://MyUdapCertification");
        Assert.False(string.IsNullOrEmpty(certificationsSupported));
        var uriCertificationsSupported = new Uri(certificationsSupported!);
        Assert.Equal(new Uri("http://MyUdapCertification"), uriCertificationsSupported);


        certificationsSupported = disco.UdapCertificationsSupported!.SingleOrDefault(c => c == "http://MyUdapCertification2");
        Assert.False(string.IsNullOrEmpty(certificationsSupported));
        uriCertificationsSupported = new Uri(certificationsSupported!);
        Assert.Equal(new Uri("http://MyUdapCertification2"), uriCertificationsSupported);


        var certificationsRequired = disco.UdapCertificationsRequired!.SingleOrDefault();
        Assert.False(string.IsNullOrEmpty(certificationsRequired));
        var uriCertificationsRequired = new Uri(certificationsRequired!);
        Assert.Equal(new Uri("http://MyUdapCertification"), uriCertificationsRequired);


        var grantTypes = disco.GrantTypesSupported!.ToList();
        Assert.NotEmpty(grantTypes);
        Assert.Equal(3, grantTypes.Count);
        Assert.Contains("authorization_code", grantTypes);
        Assert.Contains("refresh_token", grantTypes);
        Assert.Contains("client_credentials", grantTypes);


        var scopesSupported = disco.ScopesSupported!.ToList();
        Assert.Contains("openid", scopesSupported);
        Assert.Contains("system/*.read", scopesSupported);
        Assert.Contains("user/*.read", scopesSupported);
        Assert.Contains("patient/*.read", scopesSupported);


        var authorizationEndpoint = disco.AuthorizeEndpoint;
        Assert.Equal("https://securedcontrols.net:5001/connect/authorize", authorizationEndpoint);


        var tokenEndpoint = disco.TokenEndpoint;
        Assert.Equal("https://securedcontrols.net:5001/connect/token", tokenEndpoint);


        var registrationEndpoint = disco.RegistrationEndpoint;
        Assert.Equal("https://securedcontrols.net:5001/connect/register", registrationEndpoint);


        var tokenEndpointAuthMethodSupported = disco.TokenEndpointAuthMethodsSupported!.SingleOrDefault();
        Assert.False(string.IsNullOrEmpty(tokenEndpointAuthMethodSupported));
        Assert.Equal("private_key_jwt", tokenEndpointAuthMethodSupported);


        var registrationSigningAlgValuesSupported = disco.RegistrationEndpointJwtSigningAlgValuesSupported!.ToList();
        Assert.NotEmpty(registrationSigningAlgValuesSupported);
        Assert.Contains(UdapConstants.SupportedAlgorithm.RS256, registrationSigningAlgValuesSupported);
        Assert.Contains(UdapConstants.SupportedAlgorithm.RS384, registrationSigningAlgValuesSupported);
        Assert.Contains(UdapConstants.SupportedAlgorithm.ES256, registrationSigningAlgValuesSupported);
        Assert.Contains(UdapConstants.SupportedAlgorithm.ES384, registrationSigningAlgValuesSupported);
        Assert.Equal(4, registrationSigningAlgValuesSupported.Count);



        var tokenSigningAlgValuesSupported = disco.TokenEndpointAuthSigningAlgValuesSupported!.ToList();
        Assert.NotEmpty(tokenSigningAlgValuesSupported);
        Assert.Contains(UdapConstants.SupportedAlgorithm.RS256, tokenSigningAlgValuesSupported);
        Assert.Contains(UdapConstants.SupportedAlgorithm.RS384, tokenSigningAlgValuesSupported);
        Assert.Contains(UdapConstants.SupportedAlgorithm.ES256, tokenSigningAlgValuesSupported);
        Assert.Contains(UdapConstants.SupportedAlgorithm.ES384, tokenSigningAlgValuesSupported);
        Assert.Equal(4, tokenSigningAlgValuesSupported.Count);

        var profilesSupported = disco.UdapProfilesSupported!.ToList();
        Assert.NotEmpty(profilesSupported);
        Assert.Contains(UdapConstants.UdapProfilesSupportedValues.UdapDcr, profilesSupported);
        Assert.Contains(UdapConstants.UdapProfilesSupportedValues.UdapAuthn, profilesSupported);
        Assert.Contains(UdapConstants.UdapProfilesSupportedValues.UdapAuthz, profilesSupported);

        //
        // Checking the SignedMetadata
        //

        var jwt = new JwtSecurityToken(disco.SignedMetadata);
        var tokenHeader = jwt.Header;

        var x5CArray = tokenHeader["x5c"] as List<object>;
    }

    [Fact]
    public async Task ClientSuppliedTrustAnchorStoreSuccessTest()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        var udapClient = new UdapClient(
            httpClientMock,
            udapClientDiscoveryValidator,
            udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());


        var disco = await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        Assert.False(disco.IsError, $"\nError: {disco.Error} \nError Type: {disco.ErrorType}\n{disco.Raw}");
        Assert.Equal(HttpStatusCode.OK, disco.HttpStatusCode);
        Assert.NotNull(udapClient.UdapServerMetadata);
    }

    [Fact]
    public async Task ValidateResource_Success_ExposesMatchedAnchor_DiscriminatesAmongAnchors()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, fileStore) = await BuildClientSupport();

        // The file store holds the real fhirlabs anchor. Add decoy anchors the server cert does
        // NOT chain to, so a passing assertion proves MatchedAnchor discriminated the correct
        // anchor rather than trivially returning "the only one in the store".
        var realAnchors = (await fileStore.Resolve()).AnchorCertificates.ToList();
        var realThumbprints = realAnchors.Select(a => a.Thumbprint).ToHashSet();

        var decoyA = MakeDecoyAnchor("CN=Decoy Anchor A");
        var decoyB = MakeDecoyAnchor("CN=Decoy Anchor B");
        var decoyThumbprints = new HashSet<string> { decoyA.Thumbprint, decoyB.Thumbprint };

        var multiStore = new TrustAnchorMemoryStore
        {
            AnchorCertificates = realAnchors.Concat(new[] { decoyA, decoyB }).ToHashSet()
        };

        // Sanity: we really are validating against multiple, distinct anchors.
        Assert.True(multiStore.AnchorCertificates.Count >= 3);
        Assert.NotEmpty(realThumbprints);

        var udapClient = new UdapClient(
            httpClientMock,
            udapClientDiscoveryValidator,
            udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        var disco = await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", multiStore);

        Assert.False(disco.IsError, $"\nError: {disco.Error} \nError Type: {disco.ErrorType}\n{disco.Raw}");

        var matched = udapClient.TrustChainValidationResult?.MatchedAnchor;
        Assert.NotNull(udapClient.TrustChainValidationResult);
        Assert.True(udapClient.TrustChainValidationResult!.IsValid);
        Assert.NotNull(matched);

        // Discriminated the correct trust anchor: one of the real anchors, not either decoy.
        Assert.DoesNotContain(matched!.Thumbprint, decoyThumbprints);
        Assert.Contains(matched.Thumbprint, realThumbprints);
    }

    private static Udap.Common.Models.Anchor MakeDecoyAnchor(string subjectName)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest(
            subjectName, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var cert = req.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));

        // Pass the cert directly — Anchor copies the PEM/thumbprint, so this avoids
        // X509CertificateLoader (net9+ only) and keeps the test building on net8.0.
        return new Udap.Common.Models.Anchor(cert, "udap://decoy/");
    }

    [Fact]
    public async Task FullWellKnownAddressTest()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        var udapClient = new UdapClient(
            httpClientMock,
            udapClientDiscoveryValidator,
            udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        var disco = await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4/.well-known/udap", trustAnchorStore);

        Assert.False(disco.IsError, $"\nError: {disco.Error} \nError Type: {disco.ErrorType}\n{disco.Raw}");
        Assert.Equal(HttpStatusCode.OK, disco.HttpStatusCode);
        Assert.NotNull(udapClient.UdapServerMetadata);
    }

    private readonly FakeValidatorDiagnostics _diagnosticsValidator = new FakeValidatorDiagnostics();
    [Fact]
    public async Task MissingUdapMetadatTest()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();
        //udapClientDiscoveryValidator.ValidateJwtToken(Arg.Any<UdapMetadata>(), Arg.Any<string>()).Returns(Task.FromResult(false));

        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("")
        };
        httpClientMock.SendAsync(Arg.Any<HttpRequestMessage>(), Arg.Any<CancellationToken>()).Returns(Task.FromResult(response));

        var udapClient = new UdapClient(
            httpClientMock,
            udapClientDiscoveryValidator,
            udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        udapClient.Error += _diagnosticsValidator.OnError;
        var disco = await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        Assert.True(disco.IsError);
        Assert.Equal("Missing UDAP Metadata", disco.Error);
    }

    [Fact]
    public async Task IssMatchToSubjectAltNameTest()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport("https://fhirlabs.net/fhir/r4", "udap://Iss.Mismatch.To.SubjAltName/");

        var udapClient = new UdapClient(
            httpClientMock,
            udapClientDiscoveryValidator,
            udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        udapClient.TokenError += _diagnosticsValidator.OnTokenError;
        var disco = await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore, "udap://Iss.Mismatch.To.SubjAltName/");

        Assert.True(disco.IsError, disco.Raw);
        // Failed validation: nothing to register with, but the downloaded metadata is on the response.
        Assert.Null(udapClient.UdapServerMetadata);
        Assert.NotNull(disco.UnvalidatedMetadata);
        Assert.True(_diagnosticsValidator.TokenErrorCalled);
        Assert.Contains(_diagnosticsValidator.ActualErrorMessages, m => m.Contains("Failed JWT Validation"));
        // https://san.mismatch.fhirlabs.net/fhir/r4 is the subject alt used to sign software statement
        Assert.Contains(_diagnosticsValidator.ActualErrorMessages, m => m.Contains("https://san.mismatch.fhirlabs.net/fhir/r4"));
    }

    [Fact]
    public async Task InvalidJwtTokenBadIssMatchToBaseUrlTest()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport("http://fhirlabs.net/IssMismatchToBaseUrl/r4", "udap://Iss.Mismatch.To.BaseUrl/");

        var udapClient = new UdapClient(
            httpClientMock,
            udapClientDiscoveryValidator,
            udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        udapClient.TokenError += _diagnosticsValidator.OnTokenError;
        var disco = await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore, "udap://Iss.Mismatch.To.BaseUrl/");

        Assert.True(disco.IsError, disco.Raw);
        Assert.Null(udapClient.UdapServerMetadata);
        Assert.NotNull(disco.UnvalidatedMetadata);
        Assert.True(_diagnosticsValidator.TokenErrorCalled);
        Assert.Contains(_diagnosticsValidator.ActualErrorMessages, m => m.Contains("JWT iss does not match baseUrl."));
    }

    [Fact]
    public async Task FailedValidation_ClearsEarlierMetadata_AndRegistrationIsRefused()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport("http://fhirlabs.net/IssMismatchToBaseUrl/r4", "udap://Iss.Mismatch.To.BaseUrl/");

        var udapClient = new UdapClient(
            httpClientMock,
            udapClientDiscoveryValidator,
            udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        // Metadata left over from an earlier server must not survive a failed validation of the next one.
        udapClient.UdapServerMetadata = new UdapMetadata { RegistrationEndpoint = "https://earlier.example.com/connect/register" };

        var disco = await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore, "udap://Iss.Mismatch.To.BaseUrl/");

        Assert.True(disco.IsError);
        Assert.Null(udapClient.UdapServerMetadata);

#if NET9_0_OR_GREATER
        var clientCert = X509CertificateLoader.LoadPkcs12FromFile("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");
#else
        var clientCert = new X509Certificate2("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");
#endif
        var ex = await Assert.ThrowsAnyAsync<Exception>(() => ((IUdapClient)udapClient).RegisterClientCredentialsClient(clientCert, "system/Patient.rs"));
        Assert.Contains("Call ValidateResource first", ex.Message);
    }

    // [Fact]
    // public async Task GetCommunitiesTest()
    // {
    //     var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport("http://fhirlabs.net/IssMismatchToBaseUrl/r4", "udap://Iss.Mismatch.To.BaseUrl/");
    //     
    //     var client = _fixture.CreateClient();
    //     var response = await client.GetAsync("fhir/r4/.well-known/udap/communities");
    //     response.EnsureSuccessStatusCode();
    //     var communities = await response.Content.ReadFromJsonAsync<List<string>>();
    //     communities.Count.Should().Be(6);
    //     communities.Should().Contain(c => c == "udap://fhirlabs1/");
    //     communities.Should().Contain(c => c == "udap://Provider2");
    //
    //     response = await client.GetAsync("fhir/r4/.well-known/udap/communities/ashtml");
    //     response.EnsureSuccessStatusCode();
    //     var communityHtml = await response.Content.ReadAsStringAsync();
    //     communityHtml.Should().NotBeNullOrWhiteSpace();
    //     communityHtml.Should().Contain("href=\"http://localhost/fhir/r4/.well-known/udap?community=udap://fhirlabs1/\"");
    //     communityHtml.Should().Contain("href=\"http://localhost/fhir/r4/.well-known/udap?community=udap://Provider2\"");
    // }

    private async Task<(
        HttpClient httpClientMock,
        UdapClientDiscoveryValidator udapClientDiscoveryValidator,
        IOptionsMonitor<UdapClientOptions> udapClientIOptions,
        ITrustAnchorStore trustAnchorFileStore)> BuildClientSupport(
            string baseUrl = "https://fhirlabs.net/fhir/r4",
            string? community = null,
            Action<UdapMetadata>? alterPlainJson = null)
    {
        //
        // Metadata for describing different UDAP metadata per community
        //
        var file = _configuration["UdapMetadataOptionsFile"] ?? "udap.metadata.options.json";
        var json = File.ReadAllText(file);
        var udapMetadataOptions = JsonSerializer.Deserialize<UdapMetadataOptions>(json);
        var udapMetadataOptionsProviderMock = Substitute.For<IUdapMetadataOptionsProvider>();
        udapMetadataOptionsProviderMock.Value.Returns(udapMetadataOptions);

        _ = new UdapMetadata(udapMetadataOptionsProviderMock.Value)
        {
            // TODO:  Make scope configuration first class in DI
            ScopesSupported = new List<string>
        {
            "openid", "patient/*.read", "user/*.read", "system/*.read", "patient/*.rs", "user/*.rs", "system/*.rs"
        }
        };



        //
        // Certificate store metadata
        //
        var udapFileCertStoreManifest = new UdapFileCertStoreManifest();
        _configuration.GetSection(Constants.UdapFileCertStoreManifestSectionName).Bind(udapFileCertStoreManifest);
        var udapFileCertStoreManifestOptions = Substitute.For<IOptionsMonitor<UdapFileCertStoreManifest>>();
        udapFileCertStoreManifestOptions.CurrentValue.Returns(udapFileCertStoreManifest);

        //
        // IPrivateCertificateStore implementation as a file store
        //
        var privateCertificateStore = new IssuedCertificateStore(udapFileCertStoreManifestOptions, _serviceProvider.GetRequiredService<ILogger<IssuedCertificateStore>>());

        //
        // MetadataBuilder helps build signed UDAP metadata using the previous metadata and IPrivateCertificateStore implementation
        //
        var metaDataBuilder = new UdapMetaDataBuilder<UdapMetadataOptions, UdapMetadata>(
            udapMetadataOptionsProviderMock,
            privateCertificateStore,
            _serviceProvider.GetRequiredService<ILogger<UdapMetaDataBuilder<UdapMetadataOptions, UdapMetadata>>>());
        var signedMetadata = await metaDataBuilder.SignMetaData(baseUrl, community);

        // Changes the plain JSON after signing, leaving signed_metadata as the server signed it.
        if (signedMetadata != null)
        {
            alterPlainJson?.Invoke(signedMetadata);
        }

        //
        // Mock an HttpClient used by UdapClient.  The mock will return the signed Metadata rather than rely on aa UDAP Metadata service.
        //
        var httpClientMock = Substitute.For<HttpClient>()!;
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(JsonSerializer.Serialize(signedMetadata))
        };
        httpClientMock.SendAsync(Arg.Any<HttpRequestMessage>(), Arg.Any<CancellationToken>()).Returns(Task.FromResult(response));

        //
        // TrustChainValidator handle the x509 chain building, policy and validation
        //
        var validator = new TrustChainValidator(_problemFlags, false, _serviceProvider.GetRequiredService<ILogger<TrustChainValidator>>())!;

        //
        // TrustAnchorStore is using an ITrustAnchorStore implemented as a file store.
        //
        var trustAnchorStore = new TrustAnchorFileStore(udapFileCertStoreManifestOptions, _serviceProvider.GetRequiredService<ILogger<TrustAnchorFileStore>>());

        //
        // UdapClientDiscoveryValidator orchestrates JWT validation followed by x509 chain validation used by UdapClient
        //
        var udapClientDiscoveryValidator = Substitute.ForPartsOf<UdapClientDiscoveryValidator>(
            validator,
            _serviceProvider.GetRequiredService<ILogger<UdapClientDiscoveryValidator>>(),
            trustAnchorStore);

        //
        // Options for setting your client name, contacts, logo and HTTP headers.
        //
        var udapClientOptions = new UdapClientOptions();
        var udapClientIOptions = Substitute.For<IOptionsMonitor<UdapClientOptions>>();
        udapClientIOptions.CurrentValue.Returns(udapClientOptions);

        return (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore);
    }

    [Fact]
    public async Task EventDelegation_AllEvents_CanSubscribeAndUnsubscribe()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, _) = await BuildClientSupport();

        var udapClient = new UdapClient(
            httpClientMock,
            udapClientDiscoveryValidator,
            udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        Action<X509Certificate2> untrustedListener = _ => { };
        udapClient.Untrusted += untrustedListener;
        udapClient.Untrusted -= untrustedListener;

        Action<ChainElementInfo> problemListener = _ => { };
        udapClient.Problem += problemListener;
        udapClient.Problem -= problemListener;

        Action<X509Certificate2, Exception> errorListener = (_, _) => { };
        udapClient.Error += errorListener;
        udapClient.Error -= errorListener;

        Action<string> tokenErrorListener = _ => { };
        udapClient.TokenError += tokenErrorListener;
        udapClient.TokenError -= tokenErrorListener;
    }

    [Fact]
    public async Task RegisterTieredClient_WithNullMetadata_Throws()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, _) = await BuildClientSupport();
        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        await Assert.ThrowsAsync<Exception>(
            () => udapClient.RegisterTieredClient("https://app.example.com/callback",
                Array.Empty<X509Certificate2>(), "openid"));
    }

    [Fact]
    public async Task RegisterTieredClient_AfterValidation_CallsRegistrationEndpoint()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        var regResponse = new HttpResponseMessage(HttpStatusCode.Created)
        {
            Content = new StringContent("""{"client_id":"new-client"}""",
                System.Text.Encoding.UTF8, "application/json")
        };

        httpClientMock.SendAsync(Arg.Is<HttpRequestMessage>(r => r.Method == HttpMethod.Post), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(regResponse));

        var udapClientOptions = new UdapClientOptions
        {
            ClientName = "Test Client",
            TieredOAuthClientLogo = "https://example.com/logo.png"
        };
        udapClientIOptions.CurrentValue.Returns(udapClientOptions);

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        var cert = new X509Certificate2("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");
        var result = await udapClient.RegisterTieredClient(
            "https://app.example.com/callback",
            new[] { cert }, "openid");

        Assert.NotNull(result);
    }

    [Fact]
    public async Task RegisterAuthCodeClient_AfterValidation_CallsRegistrationEndpoint()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        var regResponse = new HttpResponseMessage(HttpStatusCode.Created)
        {
            Content = new StringContent("""{"client_id":"auth-client"}""",
                System.Text.Encoding.UTF8, "application/json")
        };

        httpClientMock.SendAsync(Arg.Is<HttpRequestMessage>(r => r.Method == HttpMethod.Post), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(regResponse));

        var udapClientOptions = new UdapClientOptions { ClientName = "Test Client" };
        udapClientIOptions.CurrentValue.Returns(udapClientOptions);

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        var cert = new X509Certificate2("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");
        var result = await udapClient.RegisterAuthCodeClient(
            cert, "openid", "https://example.com/logo.png",
            new[] { "https://app.example.com/callback" }, null);

        Assert.NotNull(result);
    }

    [Fact]
    public async Task RegisterClientCredentialsClient_AfterValidation_CallsRegistrationEndpoint()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        var regResponse = new HttpResponseMessage(HttpStatusCode.Created)
        {
            Content = new StringContent("""{"client_id":"cc-client"}""",
                System.Text.Encoding.UTF8, "application/json")
        };

        httpClientMock.SendAsync(Arg.Is<HttpRequestMessage>(r => r.Method == HttpMethod.Post), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(regResponse));

        var udapClientOptions = new UdapClientOptions { ClientName = "Test Client" };
        udapClientIOptions.CurrentValue.Returns(udapClientOptions);

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        var cert = new X509Certificate2("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");
        var result = await udapClient.RegisterClientCredentialsClient(
            cert, "system/*.read", null, null);

        Assert.NotNull(result);
    }

    [Fact]
    public async Task ValidateResource_SignedEndpointsTakePrecedenceOverPlainJson()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) =
            await BuildClientSupport(alterPlainJson: m =>
            {
                m.RegistrationEndpoint = "https://attacker.example/register";
                m.TokenEndpoint = "https://attacker.example/token";
            });

        Uri? postedTo = null;
        httpClientMock.SendAsync(Arg.Is<HttpRequestMessage>(r => r.Method == HttpMethod.Post), Arg.Any<CancellationToken>())
            .Returns(call =>
            {
                postedTo = call.Arg<HttpRequestMessage>().RequestUri;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Created)
                {
                    Content = new StringContent("""{"client_id":"cc-client"}""",
                        System.Text.Encoding.UTF8, "application/json")
                });
            });

        udapClientIOptions.CurrentValue.Returns(new UdapClientOptions { ClientName = "Test Client" });

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        var disco = await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        Assert.False(disco.IsError, disco.Error);
        var signed = new JsonWebToken(disco.SignedMetadata);
        var signedRegistration = signed.GetPayloadValue<string>(UdapConstants.Discovery.RegistrationEndpoint);
        var signedToken = signed.GetPayloadValue<string>(UdapConstants.Discovery.TokenEndpoint);

        Assert.Equal(signedRegistration, disco.RegistrationEndpoint);
        Assert.Equal(signedToken, disco.TokenEndpoint);
        Assert.Equal(signedRegistration, udapClient.UdapServerMetadata!.RegistrationEndpoint);
        Assert.Equal(signedToken, udapClient.UdapServerMetadata.TokenEndpoint);

        var cert = new X509Certificate2("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");
        await udapClient.RegisterClientCredentialsClient(cert, "system/*.read", null, null);

        Assert.Equal(new Uri(signedRegistration), postedTo);
    }

    [Fact]
    public async Task RegisterTieredClient_ErrorResponse_ReturnsDocumentWithError()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        var regResponse = new HttpResponseMessage(HttpStatusCode.BadRequest)
        {
            Content = new StringContent("""{"error":"invalid_client_metadata","error_description":"bad scope"}""",
                System.Text.Encoding.UTF8, "application/json")
        };

        httpClientMock.SendAsync(Arg.Is<HttpRequestMessage>(r => r.Method == HttpMethod.Post), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(regResponse));

        var udapClientOptions = new UdapClientOptions
        {
            ClientName = "Test Client",
            TieredOAuthClientLogo = "https://example.com/logo.png"
        };
        udapClientIOptions.CurrentValue.Returns(udapClientOptions);

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        var cert = new X509Certificate2("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");
        var result = await udapClient.RegisterTieredClient(
            "https://app.example.com/callback", new[] { cert }, "openid");

        Assert.NotNull(result.GetError());
    }

    [Fact]
    public async Task RegisterTieredClient_PostThrows_CatchesAndRethrows()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        httpClientMock.SendAsync(Arg.Is<HttpRequestMessage>(r => r.Method == HttpMethod.Post), Arg.Any<CancellationToken>())
            .Returns<Task<HttpResponseMessage>>(_ => throw new HttpRequestException("Connection refused"));

        var udapClientOptions = new UdapClientOptions
        {
            ClientName = "Test Client",
            TieredOAuthClientLogo = "https://example.com/logo.png"
        };
        udapClientIOptions.CurrentValue.Returns(udapClientOptions);

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        var cert = new X509Certificate2("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");

        await Assert.ThrowsAsync<HttpRequestException>(
            () => udapClient.RegisterTieredClient(
                "https://app.example.com/callback", new[] { cert }, "openid"));
    }

    [Fact]
    public async Task RegisterAuthCodeClient_ErrorResponse_ReturnsDocumentWithError()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        var regResponse = new HttpResponseMessage(HttpStatusCode.BadRequest)
        {
            Content = new StringContent("""{"error":"invalid_client_metadata"}""",
                System.Text.Encoding.UTF8, "application/json")
        };

        httpClientMock.SendAsync(Arg.Is<HttpRequestMessage>(r => r.Method == HttpMethod.Post), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(regResponse));

        var udapClientOptions = new UdapClientOptions { ClientName = "Test Client" };
        udapClientIOptions.CurrentValue.Returns(udapClientOptions);

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        var cert = new X509Certificate2("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");
        var result = await udapClient.RegisterAuthCodeClient(
            cert, "openid", "https://example.com/logo.png",
            new[] { "https://app.example.com/callback" }, null);

        Assert.NotNull(result.GetError());
    }

    [Fact]
    public async Task RegisterAuthCodeClient_PostThrows_CatchesAndRethrows()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        httpClientMock.SendAsync(Arg.Is<HttpRequestMessage>(r => r.Method == HttpMethod.Post), Arg.Any<CancellationToken>())
            .Returns<Task<HttpResponseMessage>>(_ => throw new HttpRequestException("Connection refused"));

        var udapClientOptions = new UdapClientOptions { ClientName = "Test Client" };
        udapClientIOptions.CurrentValue.Returns(udapClientOptions);

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        var cert = new X509Certificate2("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");

        await Assert.ThrowsAsync<HttpRequestException>(
            () => udapClient.RegisterAuthCodeClient(
                cert, "openid", "https://example.com/logo.png",
                new[] { "https://app.example.com/callback" }, null));
    }

    [Fact]
    public async Task RegisterClientCredentialsClient_ErrorResponse_ReturnsDocumentWithError()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        var regResponse = new HttpResponseMessage(HttpStatusCode.BadRequest)
        {
            Content = new StringContent("""{"error":"invalid_scope"}""",
                System.Text.Encoding.UTF8, "application/json")
        };

        httpClientMock.SendAsync(Arg.Is<HttpRequestMessage>(r => r.Method == HttpMethod.Post), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult(regResponse));

        var udapClientOptions = new UdapClientOptions { ClientName = "Test Client" };
        udapClientIOptions.CurrentValue.Returns(udapClientOptions);

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        var cert = new X509Certificate2("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");
        var result = await udapClient.RegisterClientCredentialsClient(
            cert, "system/*.read", null, null);

        Assert.NotNull(result.GetError());
    }

    [Fact]
    public async Task RegisterClientCredentialsClient_PostThrows_CatchesAndRethrows()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        httpClientMock.SendAsync(Arg.Is<HttpRequestMessage>(r => r.Method == HttpMethod.Post), Arg.Any<CancellationToken>())
            .Returns<Task<HttpResponseMessage>>(_ => throw new HttpRequestException("Connection refused"));

        var udapClientOptions = new UdapClientOptions { ClientName = "Test Client" };
        udapClientIOptions.CurrentValue.Returns(udapClientOptions);

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        var cert = new X509Certificate2("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");

        await Assert.ThrowsAsync<HttpRequestException>(
            () => udapClient.RegisterClientCredentialsClient(
                cert, "system/*.read", null, null));
    }

    [Fact]
    public async Task RegisterTieredClient_Success_LogsNoWarning()
    {
        var (udapClient, logger) = await BuildRegisteringClient(HttpStatusCode.Created, """{"client_id":"tiered-client"}""");

        var result = await udapClient.RegisterTieredClient(
            "https://app.example.com/callback", new[] { RegistrationCert() }, "openid");

        result.GetError().ShouldBeNull();
        logger.Entries.Where(e => e.Level >= LogLevel.Warning).ShouldBeEmpty();
    }

    [Fact]
    public async Task RegisterTieredClient_ErrorResponse_LogsOneWarningWithError()
    {
        var (udapClient, logger) = await BuildRegisteringClient(HttpStatusCode.BadRequest,
            """{"error":"invalid_client_metadata","error_description":"bad scope"}""");

        var result = await udapClient.RegisterTieredClient(
            "https://app.example.com/callback", new[] { RegistrationCert() }, "openid");

        result.GetError().ShouldBe("invalid_client_metadata");
        ShouldHaveOneRegistrationWarning(logger, "Tiered OAuth Client: Unable to register client", "invalid_client_metadata", "bad scope");
    }

    [Fact]
    public async Task RegisterAuthCodeClient_Success_LogsNoWarning()
    {
        var (udapClient, logger) = await BuildRegisteringClient(HttpStatusCode.Created, """{"client_id":"authcode-client"}""");

        var result = await udapClient.RegisterAuthCodeClient(
            RegistrationCert(), "openid", "https://example.com/logo.png",
            new[] { "https://app.example.com/callback" }, null);

        result.GetError().ShouldBeNull();
        logger.Entries.Where(e => e.Level >= LogLevel.Warning).ShouldBeEmpty();
    }

    [Fact]
    public async Task RegisterAuthCodeClient_ErrorResponse_LogsOneWarningWithError()
    {
        var (udapClient, logger) = await BuildRegisteringClient(HttpStatusCode.BadRequest,
            """{"error":"invalid_software_statement","error_description":"untrusted certificate"}""");

        var result = await udapClient.RegisterAuthCodeClient(
            RegistrationCert(), "openid", "https://example.com/logo.png",
            new[] { "https://app.example.com/callback" }, null);

        result.GetError().ShouldBe("invalid_software_statement");
        ShouldHaveOneRegistrationWarning(logger, "Unable to register authorization_code client", "invalid_software_statement", "untrusted certificate");
    }

    [Fact]
    public async Task RegisterClientCredentialsClient_Success_LogsNoWarning()
    {
        var (udapClient, logger) = await BuildRegisteringClient(HttpStatusCode.Created, """{"client_id":"cc-client"}""");

        var result = await udapClient.RegisterClientCredentialsClient(
            RegistrationCert(), "system/*.read", null, null);

        result.GetError().ShouldBeNull();
        logger.Entries.Where(e => e.Level >= LogLevel.Warning).ShouldBeEmpty();
    }

    /// <summary>
    /// An error response without an error_description still logs the error code.
    /// </summary>
    [Fact]
    public async Task RegisterClientCredentialsClient_ErrorResponse_LogsOneWarningWithError()
    {
        var (udapClient, logger) = await BuildRegisteringClient(HttpStatusCode.BadRequest, """{"error":"invalid_scope"}""");

        var result = await udapClient.RegisterClientCredentialsClient(
            RegistrationCert(), "system/*.read", null, null);

        result.GetError().ShouldBe("invalid_scope");
        ShouldHaveOneRegistrationWarning(logger, "Unable to register client_credentials client", "invalid_scope", null);
    }

    /// <summary>
    /// Both overloads put the issuer in iss and sub, and the logo in logo_uri.
    /// The issuer is the certificate's second URI name, so a default pick of the first would also fail.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RegisterClientCredentialsClient_IssuerAndLogo_LandInTheirOwnClaims(bool manyCertificates)
    {
        const string issuer = "https://fhirlabs.net:7016/fhir/r4";
        const string logo = "https://example.com/logo.png";

        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        string? postedBody = null;
        httpClientMock.SendAsync(Arg.Is<HttpRequestMessage>(r => r.Method == HttpMethod.Post), Arg.Any<CancellationToken>())
            .Returns(async call =>
            {
                postedBody = await call.Arg<HttpRequestMessage>().Content!.ReadAsStringAsync();
                return new HttpResponseMessage(HttpStatusCode.Created)
                {
                    Content = new StringContent("""{"client_id":"cc-client"}""", System.Text.Encoding.UTF8, "application/json")
                };
            });

        udapClientIOptions.CurrentValue.Returns(new UdapClientOptions { ClientName = "Test Client" });

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        (await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore)).IsError.ShouldBeFalse();

        var result = manyCertificates
            ? await udapClient.RegisterClientCredentialsClient(new[] { RegistrationCert() }, "system/*.read", issuer: issuer, logo: logo)
            : await udapClient.RegisterClientCredentialsClient(RegistrationCert(), "system/*.read", issuer: issuer, logo: logo);

        result.GetError().ShouldBeNull();
        postedBody.ShouldNotBeNull();

        using var request = JsonDocument.Parse(postedBody);
        var softwareStatement = new JsonWebToken(request.RootElement.GetProperty("software_statement").GetString());

        softwareStatement.Issuer.ShouldBe(issuer);
        softwareStatement.Subject.ShouldBe(issuer);
        softwareStatement.GetPayloadValue<string>(UdapConstants.RegistrationDocumentValues.LogoUri).ShouldBe(logo);
    }

    private static X509Certificate2 RegistrationCert() =>
        new("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");

    /// <summary>
    /// A UdapClient that has validated the resource and whose registration POST answers with
    /// <paramref name="registrationResponseJson"/>.  The logger records only what is logged after validation.
    /// </summary>
    private async Task<(UdapClient UdapClient, RecordingLogger<UdapClient> Logger)> BuildRegisteringClient(
        HttpStatusCode statusCode,
        string registrationResponseJson)
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        httpClientMock.SendAsync(Arg.Is<HttpRequestMessage>(r => r.Method == HttpMethod.Post), Arg.Any<CancellationToken>())
            .Returns(_ => Task.FromResult(new HttpResponseMessage(statusCode)
            {
                Content = new StringContent(registrationResponseJson, System.Text.Encoding.UTF8, "application/json")
            }));

        udapClientIOptions.CurrentValue.Returns(new UdapClientOptions
        {
            ClientName = "Test Client",
            TieredOAuthClientLogo = "https://example.com/logo.png"
        });

        var logger = new RecordingLogger<UdapClient>();
        var udapClient = new UdapClient(httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, logger);

        var disco = await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);
        disco.IsError.ShouldBeFalse(disco.Error);
        logger.Entries.Clear();

        return (udapClient, logger);
    }

    private static void ShouldHaveOneRegistrationWarning(
        RecordingLogger<UdapClient> logger,
        string expectedMessageStart,
        string expectedError,
        string? expectedErrorDescription)
    {
        var warning = logger.Entries.Where(e => e.Level >= LogLevel.Warning).ShouldHaveSingleItem();

        warning.Level.ShouldBe(LogLevel.Warning);
        warning.Message.ShouldContain(expectedMessageStart);
        warning.Message.ShouldContain(expectedError);
        warning.Properties["Error"].ShouldBe(expectedError);
        warning.Properties["ErrorDescription"].ShouldBe(expectedErrorDescription);
        warning.Properties["RegistrationEndpoint"].ShouldNotBeNull();
        warning.Properties.Keys.ShouldBe(
            ["RegistrationEndpoint", "Error", "ErrorDescription", "{OriginalFormat}"], ignoreOrder: true);
    }

    private sealed class RecordingLogger<T> : ILogger<T>
    {
        public List<(LogLevel Level, string Message, IReadOnlyDictionary<string, object?> Properties)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            var properties = state is IEnumerable<KeyValuePair<string, object?>> pairs
                ? pairs.ToDictionary(p => p.Key, p => p.Value)
                : new Dictionary<string, object?>();

            Entries.Add((logLevel, formatter(state, exception), properties));
        }
    }

    [Fact]
    public async Task ValidateTrustChain_SingleParam_DelegatesToTwoParamOverload()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        var disco = await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        Assert.False(disco.IsError);

        var result = await udapClientDiscoveryValidator.ValidateTrustChain((string?)null);

        Assert.True(result);
    }

    [Fact]
    public async Task ValidateTrustChain_NullPublicCertificate_Throws()
    {
        var validator = new TrustChainValidator(
            _problemFlags, false,
            _serviceProvider.GetRequiredService<ILogger<TrustChainValidator>>());

        var discoveryValidator = new UdapClientDiscoveryValidator(
            validator,
            _serviceProvider.GetRequiredService<ILogger<UdapClientDiscoveryValidator>>());

        await Assert.ThrowsAsync<UnauthorizedAccessException>(
            () => discoveryValidator.ValidateTrustChain(null, null));
    }

    [Fact]
    public async Task ValidateTrustChain_NullStore_ReturnsFalse()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        var result = await udapClientDiscoveryValidator.ValidateTrustChain("non-existent-community", (ITrustAnchorStore?)null);

        Assert.False(result);
    }

    [Fact]
    public async Task ValidateTrustChain_EmptyAnchors_ReturnsFalse()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        var emptyStore = Substitute.For<ITrustAnchorStore>();
        emptyStore.Resolve().Returns(Task.FromResult(emptyStore));
        emptyStore.AnchorCertificates.Returns(new List<Udap.Common.Models.Anchor>());

        var result = await udapClientDiscoveryValidator.ValidateTrustChain(null, emptyStore);

        Assert.False(result);
    }

    [Fact]
    public async Task ValidateTrustChain_ClientSuppliedStore_IsUsed()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);

        var result = await udapClientDiscoveryValidator.ValidateTrustChain(null, trustAnchorStore);

        Assert.True(result);
    }

    [Fact]
    public async Task ValidateJwtToken_MissingSignedMetadata_ReturnsFalse()
    {
        var validator = new TrustChainValidator(
            _problemFlags, false,
            _serviceProvider.GetRequiredService<ILogger<TrustChainValidator>>());

        var discoveryValidator = new UdapClientDiscoveryValidator(
            validator,
            _serviceProvider.GetRequiredService<ILogger<UdapClientDiscoveryValidator>>());

        string? capturedError = null;
        discoveryValidator.TokenError += msg => capturedError = msg;

        var metadata = new UdapMetadata { SignedMetadata = null };

        var result = await discoveryValidator.ValidateJwtToken(metadata, "https://fhirlabs.net/fhir/r4");

        Assert.False(result);
        Assert.Contains("SignedMetadata is missing", capturedError);
    }

    [Fact]
    public async Task ValidateJwtToken_AlgorithmOutsideUdapList_ReturnsFalse()
    {
        var (_, udapClientDiscoveryValidator, _, _) = await BuildClientSupport();

        string? capturedError = null;
        udapClientDiscoveryValidator.TokenError += msg => capturedError = msg;

        var cert = new X509Certificate2("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");
        using var rsa = cert.GetRSAPrivateKey()!;

        // Correctly signed with the certificate's key, but with RS512, which UDAP does not list.
        var handler = new JsonWebTokenHandler();
        var jwt = handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "https://fhirlabs.net/fhir/r4",
            Claims = new Dictionary<string, object> { ["sub"] = "https://fhirlabs.net/fhir/r4" },
            SigningCredentials = new SigningCredentials(
                new RsaSecurityKey(rsa), SecurityAlgorithms.RsaSha512)
            {
                CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false }
            },
            AdditionalHeaderClaims = new Dictionary<string, object>
            {
                ["x5c"] = new[] { Convert.ToBase64String(cert.RawData) }
            }
        });

        var result = await udapClientDiscoveryValidator.ValidateJwtToken(
            new UdapMetadata { SignedMetadata = jwt }, "https://fhirlabs.net/fhir/r4");

        // Accepted before the allowed algorithms were fixed to the UDAP list.
        Assert.False(result);
        Assert.Contains("Signature validation failed", capturedError);
    }

    [Fact]
    public async Task ValidateJwtToken_NoX5cHeader_ReturnsFalse()
    {
        var validator = new TrustChainValidator(
            _problemFlags, false,
            _serviceProvider.GetRequiredService<ILogger<TrustChainValidator>>());

        var discoveryValidator = new UdapClientDiscoveryValidator(
            validator,
            _serviceProvider.GetRequiredService<ILogger<UdapClientDiscoveryValidator>>());

        string? capturedError = null;
        discoveryValidator.TokenError += msg => capturedError = msg;

        var handler = new JsonWebTokenHandler();
        var jwtWithoutX5c = handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "https://fhirlabs.net/fhir/r4",
            SigningCredentials = new SigningCredentials(
                new SymmetricSecurityKey(new byte[32]), SecurityAlgorithms.HmacSha256)
        });

        var metadata = new UdapMetadata { SignedMetadata = jwtWithoutX5c };

        var result = await discoveryValidator.ValidateJwtToken(metadata, "https://fhirlabs.net/fhir/r4");

        Assert.False(result);
        Assert.NotNull(capturedError);
        Assert.Contains("x5c", capturedError);
    }

    [Fact]
    public async Task ValidateJwtToken_InvalidSignature_ReturnsFalse()
    {
        var (_, udapClientDiscoveryValidator, _, trustAnchorStore) = await BuildClientSupport();

        string? capturedError = null;
        udapClientDiscoveryValidator.TokenError += msg => capturedError = msg;

        var cert = new X509Certificate2("CertStore/issued/fhirlabs.net.client.pfx", "udap-test");
        using var rsa = cert.GetRSAPrivateKey()!;

        var handler = new JsonWebTokenHandler();
        var jwt = handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "https://fhirlabs.net/fhir/r4",
            Claims = new Dictionary<string, object> { ["sub"] = "https://fhirlabs.net/fhir/r4" },
            SigningCredentials = new SigningCredentials(
                new RsaSecurityKey(rsa), SecurityAlgorithms.RsaSha256)
            {
                CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false }
            },
            AdditionalHeaderClaims = new Dictionary<string, object>
            {
                ["x5c"] = new[] { Convert.ToBase64String(cert.RawData) }
            }
        });

        var tamperedJwt = jwt.Substring(0, jwt.LastIndexOf('.')) + ".invalidsignature";

        var metadata = new UdapMetadata { SignedMetadata = tamperedJwt };

        var result = await udapClientDiscoveryValidator.ValidateJwtToken(metadata, "https://fhirlabs.net/fhir/r4");

        Assert.False(result);
        Assert.NotNull(capturedError);
    }

    [Fact]
    public async Task ValidateJwtToken_AlgorithmMismatch_ReturnsFalse()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, trustAnchorStore) = await BuildClientSupport();

        var udapClient = new UdapClient(
            httpClientMock, udapClientDiscoveryValidator, udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        var disco = await udapClient.ValidateResource("https://fhirlabs.net/fhir/r4", trustAnchorStore);
        Assert.False(disco.IsError);

        var metadata = udapClient.UdapServerMetadata!;
        metadata.RegistrationEndpointJwtSigningAlgValuesSupported = new List<string> { "ES384" };
        metadata.TokenEndpointAuthSigningAlgValuesSupported = new List<string> { "ES384" };

        string? capturedError = null;
        udapClientDiscoveryValidator.TokenError += msg => capturedError = msg;

        var result = await udapClientDiscoveryValidator.ValidateJwtToken(metadata, "https://fhirlabs.net/fhir/r4");

        Assert.False(result);
        Assert.NotNull(capturedError);
        Assert.Contains("is not one of the algorithms listed in registration_endpoint_jwt_signing_alg_values_supported", capturedError);
    }

    [Fact]
    public async Task RemoveCachedIntermediateAsync_WithCache_DelegatesToCache()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, _) = await BuildClientSupport();

        var cache = Substitute.For<ICertificateDownloadCache>();
        var udapClient = new UdapClient(
            httpClientMock,
            udapClientDiscoveryValidator,
            udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>(),
            certificateDownloadCache: cache);

        await udapClient.RemoveCachedIntermediateAsync("https://example.com/intermediate.cer");

        await cache.Received(1).RemoveIntermediateAsync("https://example.com/intermediate.cer", Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task RemoveCachedCrlAsync_WithCache_DelegatesToCache()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, _) = await BuildClientSupport();

        var cache = Substitute.For<ICertificateDownloadCache>();
        var udapClient = new UdapClient(
            httpClientMock,
            udapClientDiscoveryValidator,
            udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>(),
            certificateDownloadCache: cache);

        await udapClient.RemoveCachedCrlAsync("https://example.com/crl.crl");

        await cache.Received(1).RemoveCrlAsync("https://example.com/crl.crl", Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task RemoveCachedIntermediateAsync_WithoutCache_ThrowsInvalidOperationException()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, _) = await BuildClientSupport();

        var udapClient = new UdapClient(
            httpClientMock,
            udapClientDiscoveryValidator,
            udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => udapClient.RemoveCachedIntermediateAsync("https://example.com/intermediate.cer"));

        Assert.Contains(nameof(ICertificateDownloadCache), ex.Message);
    }

    [Fact]
    public async Task RemoveCachedCrlAsync_WithoutCache_ThrowsInvalidOperationException()
    {
        var (httpClientMock, udapClientDiscoveryValidator, udapClientIOptions, _) = await BuildClientSupport();

        var udapClient = new UdapClient(
            httpClientMock,
            udapClientDiscoveryValidator,
            udapClientIOptions,
            _serviceProvider.GetRequiredService<ILogger<UdapClient>>());

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => udapClient.RemoveCachedCrlAsync("https://example.com/crl.crl"));

        Assert.Contains(nameof(ICertificateDownloadCache), ex.Message);
    }

    /// <summary>
    /// Two discovery validators sharing one TrustChainValidator, as the server shares its singleton:
    /// each validator reports only its own validation's events, and nothing stays subscribed to the
    /// shared TrustChainValidator afterwards.
    /// </summary>
    [Fact]
    public async Task DiscoveryValidators_Sharing_A_TrustChainValidator_Report_Only_Their_Own_Events()
    {
        var sharedValidator = new TrustChainValidator(_problemFlags, false, _serviceProvider.GetRequiredService<ILogger<TrustChainValidator>>());
        var anchorStore = new TrustAnchorMemoryStore
        {
            AnchorCertificates = new HashSet<Udap.Common.Models.Anchor> { MakeDecoyAnchor("CN=Unrelated Anchor") }
        };
        var logger = _serviceProvider.GetRequiredService<ILogger<UdapClientDiscoveryValidator>>();
        var validatorA = new UdapClientDiscoveryValidator(sharedValidator, logger, anchorStore);
        var validatorB = new UdapClientDiscoveryValidator(sharedValidator, logger, anchorStore);

        Assert.True(await validatorA.ValidateJwtToken(SelfSignedMetadata("https://a.example.com/fhir"), "https://a.example.com/fhir"));
        Assert.True(await validatorB.ValidateJwtToken(SelfSignedMetadata("https://b.example.com/fhir"), "https://b.example.com/fhir"));

        var untrustedA = new List<X509Certificate2>();
        var untrustedB = new List<X509Certificate2>();
        validatorA.Untrusted += untrustedA.Add;
        validatorB.Untrusted += untrustedB.Add;

        Assert.False(await validatorA.ValidateTrustChain(null));

        var reported = Assert.Single(untrustedA);
        Assert.Equal("CN=https://a.example.com/fhir", reported.Subject);
        Assert.Empty(untrustedB);

        Assert.False(await validatorB.ValidateTrustChain(null));

        Assert.Single(untrustedA);
        Assert.Equal("CN=https://b.example.com/fhir", Assert.Single(untrustedB).Subject);

        foreach (var eventName in new[] { nameof(TrustChainValidator.Untrusted), nameof(TrustChainValidator.Problem), nameof(TrustChainValidator.Error) })
        {
            var handlers = typeof(TrustChainValidator)
                .GetField(eventName, BindingFlags.Instance | BindingFlags.NonPublic)!
                .GetValue(sharedValidator);
            Assert.Null(handlers);
        }
    }

    private static UdapMetadata SelfSignedMetadata(string baseUrl)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={baseUrl}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri(baseUrl));
        request.CertificateExtensions.Add(san.Build());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

        var now = DateTime.UtcNow;
        var signedMetadata = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = baseUrl,
            IssuedAt = now,
            NotBefore = now,
            Expires = now.AddMinutes(5),
            Claims = new Dictionary<string, object> { { "sub", baseUrl }, { "jti", Guid.NewGuid().ToString() } },
            AdditionalHeaderClaims = new Dictionary<string, object> { { "x5c", new[] { Convert.ToBase64String(certificate.RawData) } } },
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(key), SecurityAlgorithms.RsaSha256)
        });

        return new UdapMetadata { SignedMetadata = signedMetadata };
    }
}
