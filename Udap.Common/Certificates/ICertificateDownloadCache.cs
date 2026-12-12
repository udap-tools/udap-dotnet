#region (c) 2022-2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;

namespace Udap.Common.Certificates;

/// <summary>
/// Cache for AIA-fetched intermediate certificates and CRLs.
/// Backed by FusionCache, allowing consumers to configure in-memory,
/// distributed (Redis), or hybrid caching strategies.
/// </summary>
public interface ICertificateDownloadCache
{
    /// <summary>
    /// Download an intermediate certificate from the given AIA URL, with caching.
    /// </summary>
    Task<X509Certificate2?> GetIntermediateCertificateAsync(string url, CancellationToken cancellationToken = default);

    /// <summary>
    /// Download a CRL from the given CDP URL, with caching.
    /// Respects the CRL's nextUpdate field for cache expiry.
    /// </summary>
    Task<X509Crl?> GetCrlAsync(string url, CancellationToken cancellationToken = default);

    /// <summary>
    /// Remove a specific intermediate certificate from the cache by its AIA URL.
    /// </summary>
    Task RemoveIntermediateAsync(string url, CancellationToken cancellationToken = default);

    /// <summary>
    /// Remove a specific CRL from the cache by its CDP URL.
    /// </summary>
    Task RemoveCrlAsync(string url, CancellationToken cancellationToken = default);

    /// <summary>
    /// Record that the intermediate certificate cached for <paramref name="url"/> was verified: it issued a
    /// certificate in a chain that reaches a trust anchor, and <paramref name="issuerPublicKey"/> verifies its own
    /// signature. A download is kept only briefly until it is confirmed; a confirmed one is kept until its NotAfter,
    /// and a refreshed copy replaces it only if <paramref name="issuerPublicKey"/> verifies that copy too.
    /// Nothing happens if the cached copy is no longer <paramref name="certificate"/>.
    /// </summary>
    Task ConfirmIntermediateAsync(
        string url,
        X509Certificate2 certificate,
        AsymmetricKeyParameter issuerPublicKey,
        CancellationToken cancellationToken = default) => Task.CompletedTask;

    /// <summary>
    /// Record that the CRL cached for <paramref name="url"/> was verified: <paramref name="issuerPublicKey"/>, the
    /// key of its issuer in a chain that reaches a trust anchor, verifies its signature. A download is kept only
    /// briefly until it is confirmed; a confirmed one is kept until its NextUpdate, and a refreshed copy replaces it
    /// only if <paramref name="issuerPublicKey"/> verifies that copy too.
    /// Nothing happens if the cached copy is no longer <paramref name="crl"/>.
    /// </summary>
    Task ConfirmCrlAsync(
        string url,
        X509Crl crl,
        AsymmetricKeyParameter issuerPublicKey,
        CancellationToken cancellationToken = default) => Task.CompletedTask;
}
