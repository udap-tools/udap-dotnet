#region (c) 2022-2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using ZiggyCreatures.Caching.Fusion;

namespace Udap.Common.Certificates;

/// <summary>
/// FusionCache-backed cache for AIA-fetched intermediate certificates and CRLs.
/// Consumers can configure the named cache (<see cref="CacheName"/>) with any backend:
/// in-memory (default), Redis, or hybrid.
/// <para>
/// AIA and CRL URLs come from certificates a client presents before it is trusted, so a download starts out
/// <em>unconfirmed</em>: it is kept for at most <see cref="MaxCacheDuration"/>, is never served as a fallback
/// when a refresh fails, and is the first to go when the cache is full. Once <see cref="TrustChainValidator"/>
/// has verified it in a chain that reaches a trust anchor it calls <see cref="ConfirmIntermediateAsync"/> or
/// <see cref="ConfirmCrlAsync"/>, and the entry becomes <em>confirmed</em>: it is kept until the CRL's NextUpdate
/// or the certificate's NotAfter, refreshed on the intervals in <see cref="CertificateDownloadCacheOptions"/>
/// (every 15 minutes for a CRL by default), and, when a refresh fails, the last good copy stays in use. A
/// refreshed copy replaces a confirmed one only if the issuer key recorded at confirmation verifies it.
/// </para>
/// </summary>
public class CertificateDownloadCache : ICertificateDownloadCache
{
    /// <summary>
    /// Named cache identifier. Register with <c>services.AddFusionCache("UdapCertificates")</c>.
    /// </summary>
    public const string CacheName = "UdapCertificates";

    /// <summary>
    /// Name of the <see cref="HttpClient"/> registered for AIA and CRL downloads.
    /// </summary>
    public const string HttpClientName = "UdapCertificateDownloads";

    /// <summary>
    /// Longest time an unconfirmed download stays cached, whatever its NotAfter or NextUpdate says. Downloads
    /// happen before the chain is trusted, so the server that answered does not get to choose how long its answer
    /// is kept. A confirmed entry is kept until its own NotAfter or NextUpdate.
    /// </summary>
    public static readonly TimeSpan MaxCacheDuration = TimeSpan.FromHours(24);

    /// <summary>
    /// Memory budget, in bytes, of the default in-memory certificate cache. Each entry is sized
    /// by its downloaded length, so the cache cannot grow without bound.
    /// </summary>
    public const long DefaultMemoryCacheSizeLimit = 64L * 1024 * 1024;

    private const string IntermediatePrefix = "intermediate:";
    private const string CrlPrefix = "crl:";
    private const string IntermediateDescription = "intermediate certificate";
    private const string CrlDescription = "CRL";

    // Upper bound on how long FusionCache may hold a confirmed entry as a fallback. Each download narrows it to the
    // entry's own NextUpdate or NotAfter; this only covers paths where FusionCache re-saves an entry with the
    // options of the call instead of those the download set. Reads past expiry remove the entry.
    private static readonly TimeSpan FallbackCeiling = TimeSpan.FromDays(400);

    private readonly IFusionCache _cache;
    private readonly HttpClient _httpClient;
    private readonly ILogger<CertificateDownloadCache> _logger;
    private readonly CertificateDownloadCacheOptions _options;
    private readonly FusionCacheEntryOptions _crlEntryOptions;
    private readonly FusionCacheEntryOptions _intermediateEntryOptions;

    /// <summary>
    /// Initializes a new instance of the <see cref="CertificateDownloadCache"/> with the default
    /// <see cref="CertificateDownloadCacheOptions"/>.
    /// </summary>
    /// <param name="cacheProvider">The FusionCache provider to retrieve the named certificate cache.</param>
    /// <param name="httpClient">The HTTP client used to download CRL and AIA resources.</param>
    /// <param name="logger">The logger instance.</param>
    /// <param name="defaultCrlTtl">How long a CRL without a NextUpdate is kept. Defaults to 12 hours.</param>
    public CertificateDownloadCache(
        IFusionCacheProvider cacheProvider,
        HttpClient httpClient,
        ILogger<CertificateDownloadCache> logger,
        TimeSpan? defaultCrlTtl = null)
        : this(cacheProvider, httpClient, logger, new CertificateDownloadCacheOptions
        {
            DefaultCrlLifetime = defaultCrlTtl ?? TimeSpan.FromHours(12)
        })
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="CertificateDownloadCache"/>.
    /// </summary>
    /// <param name="cacheProvider">The FusionCache provider to retrieve the named certificate cache.</param>
    /// <param name="httpClient">The HTTP client used to download CRL and AIA resources.</param>
    /// <param name="logger">The logger instance.</param>
    /// <param name="options">Refresh, retry and timeout settings.</param>
    public CertificateDownloadCache(
        IFusionCacheProvider cacheProvider,
        HttpClient httpClient,
        ILogger<CertificateDownloadCache> logger,
        CertificateDownloadCacheOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        _cache = cacheProvider.GetCache(CacheName);
        _httpClient = httpClient;
        _logger = logger;
        _options = options;
        _crlEntryOptions = CreateEntryOptions(options.CrlRefreshInterval);
        _intermediateEntryOptions = CreateEntryOptions(options.IntermediateRefreshInterval);
    }

    /// <inheritdoc />
    public async Task<X509Certificate2?> GetIntermediateCertificateAsync(string url, CancellationToken cancellationToken = default)
    {
        var entry = await GetOrDownloadAsync(
            $"{IntermediatePrefix}{url}", url, IntermediateDescription, _intermediateEntryOptions, DownloadIntermediateAsync, cancellationToken);

        if (entry == null)
        {
            return null;
        }

        var cert = LoadCertificate(entry.Data);

        if (cert.NotAfter.ToUniversalTime() <= DateTime.UtcNow)
        {
            // Past NotAfter nothing more is kept; the next request downloads it again.
            await RemoveIntermediateAsync(url, cancellationToken);
        }

        return cert;
    }

    /// <inheritdoc />
    public async Task<X509Crl?> GetCrlAsync(string url, CancellationToken cancellationToken = default)
    {
        var entry = await GetOrDownloadAsync(
            $"{CrlPrefix}{url}", url, CrlDescription, _crlEntryOptions, DownloadCrlAsync, cancellationToken);

        if (entry == null)
        {
            return null;
        }

        var crl = ParseCrl(entry.Data);

        if (crl.NextUpdate != null && crl.NextUpdate.Value.ToUniversalTime() <= DateTime.UtcNow)
        {
            // Past NextUpdate nothing more is kept; the next request downloads it again.
            await RemoveCrlAsync(url, cancellationToken);
        }

        return crl;
    }

    /// <inheritdoc />
    public async Task RemoveIntermediateAsync(string url, CancellationToken cancellationToken = default)
    {
        await _cache.RemoveAsync($"{IntermediatePrefix}{url}", token: cancellationToken);
        _logger.LogDebug("Removed cached intermediate certificate for {Url}", url);
    }

    /// <inheritdoc />
    public async Task RemoveCrlAsync(string url, CancellationToken cancellationToken = default)
    {
        await _cache.RemoveAsync($"{CrlPrefix}{url}", token: cancellationToken);
        _logger.LogDebug("Removed cached CRL for {Url}", url);
    }

    /// <inheritdoc />
    public Task ConfirmIntermediateAsync(
        string url,
        X509Certificate2 certificate,
        AsymmetricKeyParameter issuerPublicKey,
        CancellationToken cancellationToken = default)
    {
        return ConfirmAsync(
            $"{IntermediatePrefix}{url}",
            url,
            IntermediateDescription,
            certificate.RawData,
            certificate.NotAfter.ToUniversalTime(),
            issuerPublicKey,
            _intermediateEntryOptions,
            _options.IntermediateRefreshInterval,
            cancellationToken);
    }

    /// <inheritdoc />
    public Task ConfirmCrlAsync(
        string url,
        X509Crl crl,
        AsymmetricKeyParameter issuerPublicKey,
        CancellationToken cancellationToken = default)
    {
        return ConfirmAsync(
            $"{CrlPrefix}{url}",
            url,
            CrlDescription,
            crl.GetEncoded(),
            CrlExpiry(crl),
            issuerPublicKey,
            _crlEntryOptions,
            _options.CrlRefreshInterval,
            cancellationToken);
    }

    private async Task ConfirmAsync(
        string cacheKey,
        string url,
        string description,
        byte[] verifiedData,
        DateTime expiresAtUtc,
        AsymmetricKeyParameter issuerPublicKey,
        FusionCacheEntryOptions entryOptions,
        TimeSpan refreshInterval,
        CancellationToken cancellationToken)
    {
        var issuerKey = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(issuerPublicKey).GetEncoded();
        var current = await _cache.TryGetAsync<CachedDownload>(cacheKey, token: cancellationToken);

        // Only the copy that was verified is confirmed; if a refresh replaced it meanwhile, that copy waits for its
        // own verification.
        if (!current.HasValue || !current.Value.Data.AsSpan().SequenceEqual(verifiedData))
        {
            return;
        }

        if (current.Value.Confirmed && current.Value.IssuerKey != null && current.Value.IssuerKey.AsSpan().SequenceEqual(issuerKey))
        {
            return;
        }

        var options = entryOptions.Duplicate();
        SetLifetime(options, expiresAtUtc, refreshInterval, verifiedData.Length, confirmed: true);

        await _cache.SetAsync(cacheKey, new CachedDownload(verifiedData, issuerKey), options, token: cancellationToken);
        _logger.LogDebug("Confirmed cached {Description} from {Url}; kept until {ExpiresAt:O}", description, url, expiresAtUtc);
    }

    private FusionCacheEntryOptions CreateEntryOptions(TimeSpan refreshInterval)
    {
        var threshold = _options.EagerRefreshThreshold;

        return new FusionCacheEntryOptions
        {
            Duration = refreshInterval,
            IsFailSafeEnabled = true,
            FailSafeMaxDuration = FallbackCeiling,
            FailSafeThrottleDuration = _options.FailedRefreshRetryInterval,
            EagerRefreshThreshold = threshold > 0 && threshold < 1 ? threshold : null,
            FactorySoftTimeout = _options.StaleCopyWaitTimeout,
            AllowTimedOutFactoryBackgroundCompletion = true,
            Size = 1
        };
    }

    /// <summary>
    /// Reads the entry, downloading it when it is missing or due. The download runs without the caller's
    /// token: when the caller stops waiting it carries on and fills the cache for the next request.
    /// </summary>
    private async Task<CachedDownload?> GetOrDownloadAsync(
        string cacheKey,
        string url,
        string description,
        FusionCacheEntryOptions entryOptions,
        Func<FusionCacheFactoryExecutionContext<CachedDownload>, string, CancellationToken, Task<CachedDownload>> download,
        CancellationToken cancellationToken)
    {
        if (!CertificateDownloader.IsHttpUrl(url))
        {
            _logger.LogWarning("Not downloading {Description} from {Url}: only http and https URLs are downloaded", description, url);
            return null;
        }

        var task = _cache.GetOrSetAsync<CachedDownload>(
            cacheKey,
            (ctx, ct) => download(ctx, url, ct),
            options: entryOptions,
            token: CancellationToken.None).AsTask();

        try
        {
            return await task.WaitAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning("Stopped waiting for the {Description} from {Url}; the download continues in the background", description, url);
            ObserveInBackground(task, description, url);
            return null;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to download {Description} from {Url}", description, url);
            return null;
        }
    }

    private async Task<CachedDownload> DownloadIntermediateAsync(
        FusionCacheFactoryExecutionContext<CachedDownload> context, string url, CancellationToken cancellationToken)
    {
        var data = await DownloadAsync(url, CertificateDownloader.MaxCertificateBytes, IntermediateDescription, cancellationToken);
        var confirmed = ConfirmedStaleValue(context);

        using var cert = LoadCertificate(data);

        if (confirmed != null)
        {
            // A refresh of a confirmed entry has to be signed by the issuer that was verified.
            try
            {
                new X509CertificateParser().ReadCertificate(data).Verify(PublicKeyFactory.CreateKey(confirmed.IssuerKey));
            }
            catch (Exception ex)
            {
                throw new InvalidDataException(
                    $"Intermediate certificate downloaded from {url} is not signed by the issuer of the confirmed copy", ex);
            }

            SetLifetime(context.Options, cert.NotAfter.ToUniversalTime(), _options.IntermediateRefreshInterval, data.Length, confirmed: true);
            return new CachedDownload(data, confirmed.IssuerKey);
        }

        SetLifetime(context.Options, cert.NotAfter.ToUniversalTime(), _options.IntermediateRefreshInterval, data.Length, confirmed: false);
        return new CachedDownload(data);
    }

    private async Task<CachedDownload> DownloadCrlAsync(
        FusionCacheFactoryExecutionContext<CachedDownload> context, string url, CancellationToken cancellationToken)
    {
        var data = await DownloadAsync(url, CertificateDownloader.MaxCrlBytes, CrlDescription, cancellationToken);
        var crl = ParseCrl(data);
        var confirmed = ConfirmedStaleValue(context);

        if (confirmed != null)
        {
            // A refresh of a confirmed entry has to be signed by the issuer that was verified.
            try
            {
                crl.Verify(PublicKeyFactory.CreateKey(confirmed.IssuerKey));
            }
            catch (Exception ex)
            {
                throw new InvalidDataException($"CRL downloaded from {url} is not signed by the issuer of the confirmed copy", ex);
            }

            // A lagging server or replica must not replace a newer CRL with an older one.
            if (TryParseCrl(confirmed.Data) is { } cached && cached.ThisUpdate.ToUniversalTime() > crl.ThisUpdate.ToUniversalTime())
            {
                _logger.LogWarning(
                    "CRL downloaded from {Url} was issued at {ThisUpdate:O}, before the cached copy ({CachedThisUpdate:O}); keeping the cached copy",
                    url, crl.ThisUpdate, cached.ThisUpdate);
                data = confirmed.Data;
                crl = cached;
            }

            SetLifetime(context.Options, CrlExpiry(crl), _options.CrlRefreshInterval, data.Length, confirmed: true);
            return new CachedDownload(data, confirmed.IssuerKey);
        }

        SetLifetime(context.Options, CrlExpiry(crl), _options.CrlRefreshInterval, data.Length, confirmed: false);
        return new CachedDownload(data);
    }

    private static CachedDownload? ConfirmedStaleValue(FusionCacheFactoryExecutionContext<CachedDownload> context)
    {
        return context.HasStaleValue && context.StaleValue.Value is { Confirmed: true, IssuerKey: not null } stale
            ? stale
            : null;
    }

    private DateTime CrlExpiry(X509Crl crl) =>
        crl.NextUpdate?.ToUniversalTime() ?? DateTime.UtcNow.Add(_options.DefaultCrlLifetime);

    /// <summary>
    /// Sets how long the entry is kept and when it is next refreshed. A confirmed entry is kept until
    /// <paramref name="expiresAtUtc"/> and serves as the fallback when a refresh fails. An unconfirmed one is kept
    /// for at most <see cref="CertificateDownloadCacheOptions.UnconfirmedLifetime"/> (never more than
    /// <see cref="MaxCacheDuration"/>), is never a fallback, and is evicted first when the cache is full.
    /// </summary>
    private void SetLifetime(FusionCacheEntryOptions entryOptions, DateTime expiresAtUtc, TimeSpan refreshInterval, long size, bool confirmed)
    {
        entryOptions.Size = size;

        var remaining = expiresAtUtc - DateTime.UtcNow;
        if (remaining <= TimeSpan.Zero)
        {
            // Already expired: the caller gets it so it can report why, but it is not kept as a fallback.
            entryOptions.Duration = _options.FailedRefreshRetryInterval;
            entryOptions.IsFailSafeEnabled = false;
            entryOptions.Priority = CacheItemPriority.Low;
            return;
        }

        if (!confirmed)
        {
            var cap = _options.UnconfirmedLifetime < MaxCacheDuration ? _options.UnconfirmedLifetime : MaxCacheDuration;
            var kept = remaining < cap ? remaining : cap;
            entryOptions.Duration = kept;
            entryOptions.IsFailSafeEnabled = false;
            entryOptions.EagerRefreshThreshold = null;
            entryOptions.Priority = CacheItemPriority.Low;
            return;
        }

        entryOptions.Duration = remaining < refreshInterval ? remaining : refreshInterval;
        entryOptions.IsFailSafeEnabled = true;
        entryOptions.FailSafeMaxDuration = remaining;
        entryOptions.Priority = CacheItemPriority.Normal;
    }

    /// <summary>
    /// Downloads with retries. Timeouts, connection failures, 408, 429 and 5xx responses are retried with a
    /// jittered, doubling delay; anything else fails at once.
    /// </summary>
    private async Task<byte[]> DownloadAsync(string url, int maxBytes, string description, CancellationToken cancellationToken)
    {
        using var downloadCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        downloadCts.CancelAfter(_options.DownloadTimeout);

        var attempts = Math.Max(1, _options.DownloadAttempts);

        for (var attempt = 1; ; attempt++)
        {
            using var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(downloadCts.Token);
            attemptCts.CancelAfter(_options.AttemptTimeout);

            try
            {
                _logger.LogDebug("Downloading {Description} from {Url} (attempt {Attempt} of {Attempts})", description, url, attempt, attempts);
                return await CertificateDownloader.GetBytesAsync(_httpClient, url, maxBytes, attemptCts.Token);
            }
            catch (Exception ex) when (attempt < attempts && !downloadCts.IsCancellationRequested && IsTransient(ex, attemptCts.Token))
            {
                var delay = RetryDelay(attempt);
                _logger.LogWarning(ex,
                    "Download of {Description} from {Url} failed (attempt {Attempt} of {Attempts}); retrying in {Delay}",
                    description, url, attempt, attempts, delay);

                try
                {
                    await Task.Delay(delay, downloadCts.Token);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    throw new TimeoutException($"Download of {description} from {url} did not finish within {_options.DownloadTimeout}");
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException($"Download of {description} from {url} did not finish within {_options.DownloadTimeout}");
            }
        }
    }

    private static bool IsTransient(Exception ex, CancellationToken attemptToken) => ex switch
    {
        HttpRequestException { StatusCode: null } => true,
        HttpRequestException { StatusCode: { } status } =>
            (int)status >= 500 || status == HttpStatusCode.RequestTimeout || status == HttpStatusCode.TooManyRequests,
        OperationCanceledException => attemptToken.IsCancellationRequested,
        IOException => true,
        _ => false
    };

    private TimeSpan RetryDelay(int attempt)
    {
        var jitter = 0.8 + Random.Shared.NextDouble() * 0.4;
        return TimeSpan.FromTicks((long)(_options.RetryDelay.Ticks * Math.Pow(2, attempt - 1) * jitter));
    }

    private void ObserveInBackground(Task<CachedDownload> task, string description, string url)
    {
        _ = task.ContinueWith(
            t => _logger.LogWarning(t.Exception!.GetBaseException(), "Background download of {Description} from {Url} failed", description, url),
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private static X509Certificate2 LoadCertificate(byte[] data)
    {
#if NET9_0_OR_GREATER
        return X509CertificateLoader.LoadCertificate(data);
#else
        return new X509Certificate2(data);
#endif
    }

    private static X509Crl ParseCrl(byte[] data) =>
        new X509CrlParser().ReadCrl(data) ?? throw new InvalidDataException("The response is not a CRL");

    private static X509Crl? TryParseCrl(byte[]? data)
    {
        if (data == null)
        {
            return null;
        }

        try
        {
            return new X509CrlParser().ReadCrl(data);
        }
        catch
        {
            return null;
        }
    }
}

/// <summary>
/// A cached download: the bytes as downloaded and, once <see cref="TrustChainValidator"/> has verified them,
/// the issuer key that did so. Public with settable properties so a distributed cache can serialize it.
/// </summary>
public sealed class CachedDownload
{
    /// <summary>For serializers.</summary>
    public CachedDownload()
    {
    }

    /// <summary>An unconfirmed download, or a confirmed one when <paramref name="issuerKey"/> is given.</summary>
    public CachedDownload(byte[] data, byte[]? issuerKey = null)
    {
        Data = data;
        IssuerKey = issuerKey;
    }

    /// <summary>The certificate or CRL as downloaded (DER).</summary>
    public byte[] Data { get; set; } = [];

    /// <summary>
    /// DER SubjectPublicKeyInfo of the issuer that verified <see cref="Data"/>; <c>null</c> while unconfirmed.
    /// </summary>
    public byte[]? IssuerKey { get; set; }

    /// <summary>Whether the download has been verified in a chain that reaches a trust anchor.</summary>
    public bool Confirmed => IssuerKey != null;
}
