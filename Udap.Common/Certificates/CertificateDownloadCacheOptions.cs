#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.Common.Certificates;

/// <summary>
/// Refresh, retry and timeout settings for <see cref="CertificateDownloadCache"/>.
/// <para>
/// A download starts out unconfirmed and is kept for at most <see cref="UnconfirmedLifetime"/>. Once
/// <see cref="TrustChainValidator"/> has verified it in a chain that reaches a trust anchor it is confirmed: a CRL
/// is then kept until its NextUpdate and an intermediate certificate until its NotAfter. Within that time the cache
/// refreshes the entry every <see cref="CrlRefreshInterval"/> or <see cref="IntermediateRefreshInterval"/>. A
/// refresh that fails leaves the last good copy in use, so an outage of the certificate server is absorbed until
/// the copy itself expires.
/// </para>
/// </summary>
public class CertificateDownloadCacheOptions
{
    /// <summary>
    /// How long a download is kept before a chain that reaches a trust anchor has verified it. Default and
    /// maximum <see cref="CertificateDownloadCache.MaxCacheDuration"/> (24 hours); larger values are capped. An
    /// unconfirmed download is never served as a fallback and is evicted first when the cache is full.
    /// </summary>
    public TimeSpan UnconfirmedLifetime { get; set; } = CertificateDownloadCache.MaxCacheDuration;

    /// <summary>
    /// How often a cached CRL is fetched again. Default 15 minutes. A CRL whose NextUpdate comes sooner
    /// is refreshed at its NextUpdate.
    /// </summary>
    public TimeSpan CrlRefreshInterval { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// How often a cached intermediate certificate is fetched again. Default 24 hours.
    /// </summary>
    public TimeSpan IntermediateRefreshInterval { get; set; } = TimeSpan.FromHours(24);

    /// <summary>
    /// How long a CRL without a NextUpdate is kept. Default 12 hours.
    /// </summary>
    public TimeSpan DefaultCrlLifetime { get; set; } = TimeSpan.FromHours(12);

    /// <summary>
    /// Fraction of the refresh interval after which a request that reads the entry starts a refresh in the
    /// background while still being answered from the cache. Default 0.8 (12 minutes into a 15 minute
    /// interval). Zero or one turns eager refresh off.
    /// </summary>
    public float EagerRefreshThreshold { get; set; } = 0.8f;

    /// <summary>
    /// After a refresh fails, how long the last good copy is served before another refresh is tried.
    /// Default 1 minute.
    /// </summary>
    public TimeSpan FailedRefreshRetryInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// When a refresh is due and a cached copy exists, how long a request waits for the new copy before
    /// it is answered with the cached one. The download carries on in the background. Default 1 second.
    /// </summary>
    public TimeSpan StaleCopyWaitTimeout { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Attempts per download, including the first. Timeouts, connection failures, 408, 429 and 5xx
    /// responses are retried; other failures are not. Default 3.
    /// </summary>
    public int DownloadAttempts { get; set; } = 3;

    /// <summary>
    /// Delay before the first retry; each later retry waits twice as long, with jitter. Default 1 second.
    /// </summary>
    public TimeSpan RetryDelay { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Time limit for one download attempt. Default 10 seconds.
    /// </summary>
    public TimeSpan AttemptTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Time limit for a whole download, retries included. A download keeps running after the request
    /// that started it stops waiting, so a slow certificate server still fills the cache. Default 30 seconds.
    /// </summary>
    public TimeSpan DownloadTimeout { get; set; } = TimeSpan.FromSeconds(30);
}
