#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Udap.Model;
using Udap.Model.Statement;

namespace Udap.Common.Tests.Statement;

/// <summary>
/// RFC 7518 section 3.4: ES256 = ECDSA P-256 + SHA-256 (64 byte signature),
/// ES384 = P-384 + SHA-384 (96 bytes), ES512 = P-521 + SHA-512 (132 bytes).
/// </summary>
public class SignedMetadataEcdsaAlgorithmTests
{
    private static X509Certificate2 CreateCert(ECCurve curve)
    {
        using var key = ECDsa.Create(curve);
        var req = new CertificateRequest("CN=ecdsa.test", key, HashAlgorithmName.SHA256);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        // Round trip through PKCS12 so the private key is exportable like a loaded pfx.
        return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pkcs12, "pw"), "pw", X509KeyStorageFlags.Exportable);
    }

    [Theory]
    [InlineData("nistP256", "ES256", 64)]
    [InlineData("nistP384", "ES384", 96)]
    [InlineData("nistP521", "ES512", 132)]
    public void ForCertificate_MatchesCurve(string curveName, string expectedAlg, int _)
    {
        using var cert = CreateCert(ECCurve.CreateFromFriendlyName(curveName));

        Assert.Equal(expectedAlg, EcdsaSigningAlgorithm.ForCertificate(cert));
    }

    [Fact]
    public void ForCertificate_RsaCertificate_ReturnsNull()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=rsa.test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        Assert.Null(EcdsaSigningAlgorithm.ForCertificate(cert));
    }

    [Theory]
    [InlineData("nistP256", "ES256", 64)]
    [InlineData("nistP384", "ES384", 96)]
    [InlineData("nistP521", "ES512", 132)]
    public void BuildECDSA_WithoutAlgorithm_UsesCurveAlgorithm_AndSignatureVerifies(string curveName, string expectedAlg, int expectedSigLength)
    {
        using var cert = CreateCert(ECCurve.CreateFromFriendlyName(curveName));
        var payload = new JwtPayLoadExtension(new List<Claim> { new Claim("iss", "https://ecdsa.test") });

        var jwt = SignedSoftwareStatementBuilder<JwtPayLoadExtension>.Create(cert, payload).BuildECDSA();

        var parts = jwt.Split('.');
        var header = JsonDocument.Parse(Base64UrlEncoder.DecodeBytes(parts[0]));
        Assert.Equal(expectedAlg, header.RootElement.GetProperty("alg").GetString());
        Assert.Equal(expectedSigLength, Base64UrlEncoder.DecodeBytes(parts[2]).Length);

        // The signature must verify with the hash the header alg names
        var hash = expectedAlg switch
        {
            "ES256" => HashAlgorithmName.SHA256,
            "ES384" => HashAlgorithmName.SHA384,
            _ => HashAlgorithmName.SHA512
        };
        using var pub = cert.GetECDsaPublicKey()!;
        Assert.True(pub.VerifyData(
            System.Text.Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]),
            Base64UrlEncoder.DecodeBytes(parts[2]),
            hash));
    }
}
