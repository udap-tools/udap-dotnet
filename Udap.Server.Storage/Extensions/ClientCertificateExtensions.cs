#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Udap.Server.Storage.Entities;

namespace Udap.Server.Storage.Extensions;

/// <summary>
/// Builds <see cref="ClientCertificate"/> rows from certificates.
/// </summary>
public static class ClientCertificateExtensions
{
    /// <summary>
    /// The SHA-256 thumbprint of <paramref name="certificate"/> as uppercase hex: the value of the
    /// <see cref="UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT"/> secret.
    /// </summary>
    public static string GetUdapThumbprint(this X509Certificate2 certificate)
    {
        return certificate.GetCertHashString(HashAlgorithmName.SHA256).ToUpperInvariant();
    }

    /// <summary>
    /// The public key algorithm of <paramref name="certificate"/> in readable form, for example "RSA 2048",
    /// "ECDSA P-384" or "ML-DSA-87".
    /// </summary>
    public static string GetKeyAlgorithmName(this X509Certificate2 certificate)
    {
        var oid = certificate.PublicKey.Oid;

        // Read from the OIDs and the encoded key, never by loading the key: the platform may not support
        // the algorithm (ML-DSA needs a recent OpenSSL or Windows).
        switch (oid.Value)
        {
            case "1.2.840.113549.1.1.1":
                return TryGetRsaKeySize(certificate) is { } rsaBits ? $"RSA {rsaBits}" : "RSA";
            case "1.2.840.113549.1.1.10":
                return TryGetRsaKeySize(certificate) is { } pssBits ? $"RSA-PSS {pssBits}" : "RSA-PSS";
            case "1.2.840.10045.2.1":
                return GetEcCurveName(certificate) is { } curve ? $"ECDSA {curve}" : "ECDSA";
            case "2.16.840.1.101.3.4.3.17":
                return "ML-DSA-44";
            case "2.16.840.1.101.3.4.3.18":
                return "ML-DSA-65";
            case "2.16.840.1.101.3.4.3.19":
                return "ML-DSA-87";
            case "1.3.101.112":
                return "Ed25519";
            case "1.3.101.113":
                return "Ed448";
            default:
                return !string.IsNullOrEmpty(oid.FriendlyName) ? oid.FriendlyName : oid.Value ?? "unknown";
        }
    }

    /// <summary>
    /// Builds the history row for <paramref name="certificate"/>. The row is current and not retired.
    /// </summary>
    /// <param name="certificate">The client certificate.</param>
    /// <param name="clientId">The <c>client_id</c> of the client that uses it.</param>
    /// <param name="communityId">The community the client is registered in.</param>
    /// <param name="createdUtc">When the row is created.</param>
    public static ClientCertificate ToClientCertificate(
        this X509Certificate2 certificate,
        string clientId,
        int? communityId,
        DateTime createdUtc)
    {
        return new ClientCertificate
        {
            ClientId = clientId,
            Thumbprint = certificate.GetUdapThumbprint(),
            Certificate = certificate.ExportCertificatePem(),
            Subject = certificate.Subject,
            Issuer = certificate.Issuer,
            SerialNumber = certificate.SerialNumber,
            KeyAlgorithm = certificate.GetKeyAlgorithmName(),
            NotBefore = certificate.NotBefore.ToUniversalTime(),
            NotAfter = certificate.NotAfter.ToUniversalTime(),
            CommunityId = communityId,
            IsCurrent = true,
            CreatedUtc = createdUtc
        };
    }

    private static int? TryGetRsaKeySize(X509Certificate2 certificate)
    {
        try
        {
            using var rsa = certificate.GetRSAPublicKey();
            return rsa?.KeySize;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private static string? GetEcCurveName(X509Certificate2 certificate)
    {
        try
        {
            // The key parameters of a named curve are the curve's OID.
            var curveOid = AsnDecoder.ReadObjectIdentifier(
                certificate.PublicKey.EncodedParameters.RawData,
                AsnEncodingRules.DER,
                out _);

            return curveOid switch
            {
                "1.2.840.10045.3.1.7" => "P-256",
                "1.3.132.0.34" => "P-384",
                "1.3.132.0.35" => "P-521",
                _ => curveOid
            };
        }
        catch (AsnContentException)
        {
            return null;
        }
    }
}
