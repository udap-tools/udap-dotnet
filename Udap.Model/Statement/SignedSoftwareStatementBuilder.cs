#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Udap.Model.Registration;
using ECCurve = System.Security.Cryptography.ECCurve;

namespace Udap.Model.Statement;
public static class EcdsaSigningAlgorithm
{
    /// <summary>
    /// Returns the JWS algorithm that RFC 7518 section 3.4 pairs with the certificate's ECDSA curve
    /// (P-256 = ES256, P-384 = ES384, P-521 = ES512), or null when the certificate has no ECDSA key
    /// or an unsupported curve.
    /// </summary>
    public static string? ForCertificate(X509Certificate2 certificate)
    {
        using var publicKey = certificate.GetECDsaPublicKey();

        if (publicKey == null)
        {
            return null;
        }

        var oid = publicKey.ExportParameters(false).Curve.Oid;

        return oid.Value switch
        {
            "1.2.840.10045.3.1.7" => UdapConstants.SupportedAlgorithm.ES256, // nistP256
            "1.3.132.0.34" => UdapConstants.SupportedAlgorithm.ES384,        // nistP384
            "1.3.132.0.35" => UdapConstants.SupportedAlgorithm.ES512,        // nistP521
            _ => oid.FriendlyName switch
            {
                "nistP256" or "ECDSA_P256" => UdapConstants.SupportedAlgorithm.ES256,
                "nistP384" or "ECDSA_P384" => UdapConstants.SupportedAlgorithm.ES384,
                "nistP521" or "ECDSA_P521" => UdapConstants.SupportedAlgorithm.ES512,
                _ => null
            }
        };
    }
}

public static class MlDsaSigningAlgorithm
{
    /// <summary>The ML-DSA JWS algorithms, for a validator's list of algorithms an ML-DSA key may sign with.</summary>
    public static readonly string[] All =
    [
        UdapConstants.SupportedAlgorithm.MLDSA44,
        UdapConstants.SupportedAlgorithm.MLDSA65,
        UdapConstants.SupportedAlgorithm.MLDSA87
    ];

    /// <summary>
    /// Returns the JWS algorithm of the certificate's ML-DSA key (ML-DSA-44, ML-DSA-65 or ML-DSA-87), or null
    /// when the certificate's key is not ML-DSA. An ML-DSA key signs with exactly one algorithm, its parameter
    /// set, which the public key's algorithm identifier names (FIPS 204, RFC 9881).
    /// </summary>
    public static string? ForCertificate(X509Certificate2 certificate)
    {
        return certificate.PublicKey.Oid.Value switch
        {
            "2.16.840.1.101.3.4.3.17" => UdapConstants.SupportedAlgorithm.MLDSA44,
            "2.16.840.1.101.3.4.3.18" => UdapConstants.SupportedAlgorithm.MLDSA65,
            "2.16.840.1.101.3.4.3.19" => UdapConstants.SupportedAlgorithm.MLDSA87,
            _ => null
        };
    }
}

public class SignedSoftwareStatementBuilder<T> where T : class, ISoftwareStatementSerializer
{
    private readonly List<X509Certificate2> _certificates;
    private readonly T _document;

    private SignedSoftwareStatementBuilder(List<X509Certificate2> certificates, T document)
    {
        _certificates = certificates;
        _document = document;
    }

    public static SignedSoftwareStatementBuilder<T> Create(X509Certificate2 certificate, T document)
    {
        return new SignedSoftwareStatementBuilder<T>([certificate], document);
    }

    public static SignedSoftwareStatementBuilder<T> Create(List<X509Certificate2> certificates, T document)
    {
        return new SignedSoftwareStatementBuilder<T>(certificates, document);
    }

    /// <summary>
    /// Create a builder whose <c>x5c</c> header carries <paramref name="certificate"/> followed by the
    /// intermediate(s) that issued it. The issuing chain is picked out of <paramref name="intermediates"/>
    /// and ordered nearest issuer first; certificates that are not part of the chain and self-signed roots
    /// are left out. See <see cref="X5cChain.Build"/>.
    /// </summary>
    /// <param name="certificate">The signing (leaf) certificate, with its private key.</param>
    /// <param name="intermediates">Candidate CA certificates, for example those loaded alongside the signing certificate.</param>
    /// <param name="document">The payload to sign.</param>
    public static SignedSoftwareStatementBuilder<T> Create(X509Certificate2 certificate, IEnumerable<X509Certificate2>? intermediates, T document)
    {
        return new SignedSoftwareStatementBuilder<T>(X5cChain.Build(certificate, intermediates), document);
    }

    //
    // No With items...
    // There are plenty of interesting scenarios like loading the x5c hierarchy where
    // we could add more builder methods
    //

    public string Build(string? algorithm = null)
    {
        var x5cStrings = new List<string>();
        var endCertificate = _certificates.First();

        //
        // An ML-DSA key signs with its own parameter set and nothing else, so the key decides the algorithm
        // whatever was asked for (callers default to RS256). Signing needs a platform with ML-DSA: on Linux,
        // OpenSSL 3.5 or newer.
        //
        var mlDsaAlgorithm = MlDsaSigningAlgorithm.ForCertificate(endCertificate);

        if (mlDsaAlgorithm != null)
        {
            algorithm = mlDsaAlgorithm;
        }
        //
        // Short circuit to ECDSA
        //
        else if (endCertificate.GetECDsaPublicKey() != null)
        {
            return BuildECDSA(algorithm);
        }

        algorithm ??= UdapConstants.SupportedAlgorithm.RS256;
        
            
        var securityKey = new X509SecurityKey(endCertificate);
        var signingCredentials = new SigningCredentials(securityKey, algorithm);
        x5cStrings.Add(Convert.ToBase64String(endCertificate.Export(X509ContentType.Cert)));


        foreach (var certificate in _certificates.Skip(1))
        {
            x5cStrings.Add(Convert.ToBase64String(certificate.Export(X509ContentType.Cert)));
        }

        var jwtHeader = new JwtHeader
        {
            { "alg", signingCredentials.Algorithm },
            { "x5c", x5cStrings.ToArray() }
        };

        var encodedHeader = jwtHeader.Base64UrlEncode();
        var encodedPayload = _document.Base64UrlEncode();
        var encodedSignature =
            JwtTokenUtilities.CreateEncodedSignature(string.Concat(encodedHeader, ".", encodedPayload),
                signingCredentials);
        var signedSoftwareStatement = string.Concat(encodedHeader, ".", encodedPayload, ".", encodedSignature);

        return signedSoftwareStatement;
    }


    public string BuildECDSA(string? algorithm = null)
    {
        var x5cStrings = new List<string>();
        var endCertificate = _certificates.First();
        // Default to the algorithm that matches the key's curve rather than always ES256.
        algorithm ??= EcdsaSigningAlgorithm.ForCertificate(endCertificate) ?? UdapConstants.SupportedAlgorithm.ES256;
        var key = endCertificate.GetECDsaPrivateKey();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);

        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            //
            // Windows work around.  Otherwise, works on Linux
            // Short answer: Windows behaves in such a way when importing the pfx
            // it creates the CNG key so it can only be exported encrypted
            // https://github.com/dotnet/runtime/issues/77590#issuecomment-1325896560
            // https://stackoverflow.com/a/57330499/6115838
            //
            var encryptedPrivateKeyBytes = key?.ExportEncryptedPkcs8PrivateKey(
                "ILikePasswords",
                new PbeParameters(
                    PbeEncryptionAlgorithm.Aes256Cbc,
                    HashAlgorithmName.SHA256,
                    iterationCount: 100_000));

            ecdsa.ImportEncryptedPkcs8PrivateKey("ILikePasswords".AsSpan(), encryptedPrivateKeyBytes.AsSpan(), out _);
        }
        else
        {
            ecdsa.ImportECPrivateKey(key?.ExportECPrivateKey(), out _);
        }


        var signingCredentials = new SigningCredentials(new ECDsaSecurityKey(ecdsa), algorithm)
        {
            // If this routine is called multiple times then you must supply the CryptoProvider factory without caching.
            // See: https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/issues/1302#issuecomment-606776893
            CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false }
        };

        x5cStrings.Add(Convert.ToBase64String(endCertificate.Export(X509ContentType.Cert)));

        foreach (var certificate in _certificates.Skip(1))
        {
            x5cStrings.Add(Convert.ToBase64String(certificate.Export(X509ContentType.Cert)));
        }

        var jwtHeader = new JwtHeader
        {
            { "alg", signingCredentials.Algorithm },
            { "x5c", x5cStrings.ToArray() }
        };

        var encodedHeader = jwtHeader.Base64UrlEncode();
        var encodedPayload = _document.Base64UrlEncode();
        var input = string.Concat(encodedHeader, ".", encodedPayload);
        var encodedSignature = JwtTokenUtilities.CreateEncodedSignature(input, signingCredentials);
        var signedSoftwareStatement = string.Concat(encodedHeader, ".", encodedPayload, ".", encodedSignature);

        return signedSoftwareStatement;
    }
}