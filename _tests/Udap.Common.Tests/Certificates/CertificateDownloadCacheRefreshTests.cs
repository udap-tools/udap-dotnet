#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Udap.Common.Certificates;
using ZiggyCreatures.Caching.Fusion;

namespace Udap.Common.Tests.Certificates;

/// <summary>
/// Refresh, fail-safe and retry behaviour of <see cref="CertificateDownloadCache"/>: a certificate server that
/// goes down (503, timeouts) must not take revocation checking down with it while the cached copy is still valid.
/// </summary>
public class CertificateDownloadCacheRefreshTests
{
    private const string CrlUrl = "https://certs.example.test/crls/ca.crl";
    private const string IntermediateUrl = "https://certs.example.test/certs/intermediate.cer";

    private static readonly AsymmetricCipherKeyPair CaKey = CreateKeyPair();

    [Fact]
    public async Task Crl_Is_Downloaded_Again_After_The_Refresh_Interval()
    {
        var handler = new ScriptedHandler();
        var first = CreateCrl(thisUpdate: DateTime.UtcNow.AddHours(-2), nextUpdate: DateTime.UtcNow.AddDays(1));
        var second = CreateCrl(thisUpdate: DateTime.UtcNow.AddHours(-1), nextUpdate: DateTime.UtcNow.AddDays(1));
        handler.Respond(CrlUrl, _ => Ok(first));

        var cache = CreateCache(handler, FastOptions(refresh: TimeSpan.FromMilliseconds(200)));

        var crl1 = await cache.GetCrlAsync(CrlUrl);
        Assert.NotNull(crl1);
        await ConfirmCrl(cache, first);

        handler.Respond(CrlUrl, _ => Ok(second));
        await Task.Delay(300);

        var crl2 = await cache.GetCrlAsync(CrlUrl);
        Assert.NotNull(crl2);
        Assert.Equal(2, handler.CallCount(CrlUrl));
        Assert.True(crl2!.ThisUpdate > crl1!.ThisUpdate);
    }

    [Fact]
    public async Task Crl_Refresh_That_Fails_Serves_The_Cached_Copy()
    {
        var handler = new ScriptedHandler();
        var crlBytes = CreateCrl(thisUpdate: DateTime.UtcNow.AddMinutes(-5), nextUpdate: DateTime.UtcNow.AddDays(1));
        handler.Respond(CrlUrl, _ => Ok(crlBytes));

        var cache = CreateCache(handler, FastOptions(refresh: TimeSpan.FromMilliseconds(200)));

        Assert.NotNull(await cache.GetCrlAsync(CrlUrl));
        await ConfirmCrl(cache, crlBytes);

        handler.Respond(CrlUrl, _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        await Task.Delay(300);

        var crl = await cache.GetCrlAsync(CrlUrl);

        Assert.NotNull(crl);
        Assert.True(handler.CallCount(CrlUrl) >= 2, "the refresh was attempted");
    }

    [Fact]
    public async Task Crl_Survives_An_Outage_Many_Refresh_Intervals_Long()
    {
        var handler = new ScriptedHandler();
        var crlBytes = CreateCrl(thisUpdate: DateTime.UtcNow.AddMinutes(-5), nextUpdate: DateTime.UtcNow.AddHours(1));
        handler.Respond(CrlUrl, _ => Ok(crlBytes));

        var options = FastOptions(refresh: TimeSpan.FromMilliseconds(100));
        options.FailedRefreshRetryInterval = TimeSpan.FromMilliseconds(50);
        var cache = CreateCache(handler, options);

        Assert.NotNull(await cache.GetCrlAsync(CrlUrl));
        await ConfirmCrl(cache, crlBytes);

        handler.Respond(CrlUrl, _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));

        // Twenty refresh intervals of outage.
        for (var i = 0; i < 20; i++)
        {
            await Task.Delay(100);
            Assert.NotNull(await cache.GetCrlAsync(CrlUrl));
        }

        Assert.True(handler.CallCount(CrlUrl) > 5, "refreshes kept being attempted during the outage");
    }

    [Fact]
    public async Task Crl_Is_Not_Kept_Past_Its_NextUpdate()
    {
        var handler = new ScriptedHandler();
        var crlBytes = CreateCrl(thisUpdate: DateTime.UtcNow.AddMinutes(-5), nextUpdate: DateTime.UtcNow.AddSeconds(2));
        handler.Respond(CrlUrl, _ => Ok(crlBytes));

        var cache = CreateCache(handler, FastOptions(refresh: TimeSpan.FromMinutes(15)));

        Assert.NotNull(await cache.GetCrlAsync(CrlUrl));
        await ConfirmCrl(cache, crlBytes);

        handler.Respond(CrlUrl, _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        await Task.Delay(2500);

        Assert.Null(await cache.GetCrlAsync(CrlUrl));
    }

    [Fact]
    public async Task Crl_Download_Is_Retried_On_503_Then_Succeeds()
    {
        var handler = new ScriptedHandler();
        var crlBytes = CreateCrl(thisUpdate: DateTime.UtcNow.AddMinutes(-5), nextUpdate: DateTime.UtcNow.AddDays(1));
        handler.Respond(CrlUrl, call => call <= 2
            ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
            : Ok(crlBytes));

        var cache = CreateCache(handler, FastOptions());

        var crl = await cache.GetCrlAsync(CrlUrl);

        Assert.NotNull(crl);
        Assert.Equal(3, handler.CallCount(CrlUrl));
    }

    [Fact]
    public async Task Crl_Download_Is_Retried_After_An_Attempt_Times_Out()
    {
        var handler = new ScriptedHandler();
        var crlBytes = CreateCrl(thisUpdate: DateTime.UtcNow.AddMinutes(-5), nextUpdate: DateTime.UtcNow.AddDays(1));
        handler.Respond(CrlUrl, _ => Ok(crlBytes));
        handler.DelayFirstCalls(CrlUrl, calls: 1, delay: TimeSpan.FromSeconds(5));

        var options = FastOptions();
        options.AttemptTimeout = TimeSpan.FromMilliseconds(200);
        var cache = CreateCache(handler, options);

        var crl = await cache.GetCrlAsync(CrlUrl);

        Assert.NotNull(crl);
        Assert.Equal(2, handler.CallCount(CrlUrl));
    }

    [Fact]
    public async Task Crl_Download_Is_Not_Retried_On_404()
    {
        var handler = new ScriptedHandler();
        handler.Respond(CrlUrl, _ => new HttpResponseMessage(HttpStatusCode.NotFound));

        var cache = CreateCache(handler, FastOptions());

        Assert.Null(await cache.GetCrlAsync(CrlUrl));
        Assert.Equal(1, handler.CallCount(CrlUrl));
    }

    [Fact]
    public async Task Crl_Older_Than_The_Cached_Copy_Does_Not_Replace_It()
    {
        var handler = new ScriptedHandler();
        var newer = CreateCrl(thisUpdate: DateTime.UtcNow.AddMinutes(-5), nextUpdate: DateTime.UtcNow.AddDays(1));
        var older = CreateCrl(thisUpdate: DateTime.UtcNow.AddHours(-3), nextUpdate: DateTime.UtcNow.AddDays(1));
        handler.Respond(CrlUrl, _ => Ok(newer));

        var cache = CreateCache(handler, FastOptions(refresh: TimeSpan.FromMilliseconds(200)));

        var cached = await cache.GetCrlAsync(CrlUrl);
        Assert.NotNull(cached);
        await ConfirmCrl(cache, newer);

        handler.Respond(CrlUrl, _ => Ok(older));
        await Task.Delay(300);

        var crl = await cache.GetCrlAsync(CrlUrl);

        Assert.Equal(2, handler.CallCount(CrlUrl));
        Assert.Equal(cached!.ThisUpdate, crl!.ThisUpdate);
    }

    [Fact]
    public async Task Crl_Is_Refreshed_In_The_Background_Before_It_Is_Due()
    {
        var handler = new ScriptedHandler();
        var first = CreateCrl(thisUpdate: DateTime.UtcNow.AddHours(-2), nextUpdate: DateTime.UtcNow.AddDays(1));
        var second = CreateCrl(thisUpdate: DateTime.UtcNow.AddHours(-1), nextUpdate: DateTime.UtcNow.AddDays(1));
        handler.Respond(CrlUrl, _ => Ok(first));

        var options = FastOptions(refresh: TimeSpan.FromSeconds(4));
        options.EagerRefreshThreshold = 0.25f;
        var cache = CreateCache(handler, options);

        var crl1 = await cache.GetCrlAsync(CrlUrl);
        await ConfirmCrl(cache, first);

        handler.Respond(CrlUrl, _ => Ok(second));
        await Task.Delay(1200);

        // Past half the interval: answered from the cache, and a refresh starts in the background.
        var crl2 = await cache.GetCrlAsync(CrlUrl);
        Assert.Equal(crl1!.ThisUpdate, crl2!.ThisUpdate);

        // The background download lands in the cache on its own schedule; poll rather than sleep a fixed time,
        // which is too short on a slow CI runner.
        var refreshed = false;
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (!refreshed && DateTime.UtcNow < deadline)
        {
            await Task.Delay(20);
            var crl3 = await cache.GetCrlAsync(CrlUrl);
            refreshed = crl3!.ThisUpdate > crl1.ThisUpdate;
        }

        Assert.True(refreshed, "the background refresh replaced the cached CRL");
        Assert.Equal(2, handler.CallCount(CrlUrl));
    }

    [Fact]
    public async Task Download_Continues_After_The_Caller_Stops_Waiting()
    {
        var handler = new ScriptedHandler();
        var crlBytes = CreateCrl(thisUpdate: DateTime.UtcNow.AddMinutes(-5), nextUpdate: DateTime.UtcNow.AddDays(1));
        handler.Respond(CrlUrl, _ => Ok(crlBytes));
        handler.DelayFirstCalls(CrlUrl, calls: 1, delay: TimeSpan.FromMilliseconds(500));

        var cache = CreateCache(handler, FastOptions());

        using var callerTimeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        Assert.Null(await cache.GetCrlAsync(CrlUrl, callerTimeout.Token));

        await Task.Delay(800);

        Assert.NotNull(await cache.GetCrlAsync(CrlUrl));
        Assert.Equal(1, handler.CallCount(CrlUrl));
    }

    [Fact]
    public async Task Concurrent_Requests_Share_One_Download()
    {
        var handler = new ScriptedHandler();
        var crlBytes = CreateCrl(thisUpdate: DateTime.UtcNow.AddMinutes(-5), nextUpdate: DateTime.UtcNow.AddDays(1));
        handler.Respond(CrlUrl, _ => Ok(crlBytes));
        handler.DelayFirstCalls(CrlUrl, calls: 1, delay: TimeSpan.FromMilliseconds(200));

        var cache = CreateCache(handler, FastOptions());

        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => cache.GetCrlAsync(CrlUrl)));

        Assert.All(results, Assert.NotNull);
        Assert.Equal(1, handler.CallCount(CrlUrl));
    }

    [Fact]
    public async Task Intermediate_Refresh_That_Fails_Serves_The_Cached_Copy()
    {
        var handler = new ScriptedHandler();
        var certBytes = CreateCertificate(notAfter: DateTime.UtcNow.AddYears(1));
        handler.Respond(IntermediateUrl, _ => Ok(certBytes));

        var options = FastOptions();
        options.IntermediateRefreshInterval = TimeSpan.FromMilliseconds(200);
        var cache = CreateCache(handler, options);

        var first = await cache.GetIntermediateCertificateAsync(IntermediateUrl);
        Assert.NotNull(first);
        await cache.ConfirmIntermediateAsync(IntermediateUrl, first!, CaKey.Public);

        handler.Respond(IntermediateUrl, _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        await Task.Delay(300);

        var cert = await cache.GetIntermediateCertificateAsync(IntermediateUrl);

        Assert.NotNull(cert);
        Assert.Equal(first!.Thumbprint, cert!.Thumbprint);
        Assert.True(handler.CallCount(IntermediateUrl) >= 2, "the refresh was attempted");
    }

    [Fact]
    public async Task Unconfirmed_Crl_Is_Not_Served_After_A_Failed_Refresh()
    {
        // f007/f020: what a server answered before anything verified it is kept briefly and is never a fallback.
        var handler = new ScriptedHandler();
        var crlBytes = CreateCrl(thisUpdate: DateTime.UtcNow.AddMinutes(-5), nextUpdate: DateTime.UtcNow.AddDays(30));
        handler.Respond(CrlUrl, _ => Ok(crlBytes));

        var options = FastOptions();
        options.UnconfirmedLifetime = TimeSpan.FromMilliseconds(200);
        var cache = CreateCache(handler, options);

        Assert.NotNull(await cache.GetCrlAsync(CrlUrl));

        handler.Respond(CrlUrl, _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
        await Task.Delay(300);

        Assert.Null(await cache.GetCrlAsync(CrlUrl));
    }

    [Fact]
    public async Task Refreshed_Crl_Not_Signed_By_The_Confirmed_Issuer_Does_Not_Replace_It()
    {
        // f020: a forged CRL (here signed by another key, and newer) never replaces a confirmed one.
        var handler = new ScriptedHandler();
        var genuine = CreateCrl(thisUpdate: DateTime.UtcNow.AddHours(-1), nextUpdate: DateTime.UtcNow.AddDays(1));
        var forged = CreateCrl(thisUpdate: DateTime.UtcNow.AddMinutes(-1), nextUpdate: DateTime.UtcNow.AddYears(50), signer: CreateKeyPair());
        handler.Respond(CrlUrl, _ => Ok(genuine));

        var cache = CreateCache(handler, FastOptions(refresh: TimeSpan.FromMilliseconds(200)));

        var confirmed = await cache.GetCrlAsync(CrlUrl);
        await ConfirmCrl(cache, genuine);

        handler.Respond(CrlUrl, _ => Ok(forged));
        await Task.Delay(300);

        var crl = await cache.GetCrlAsync(CrlUrl);

        Assert.True(handler.CallCount(CrlUrl) >= 2, "the refresh was attempted");
        Assert.Equal(confirmed!.ThisUpdate, crl!.ThisUpdate);
    }

    [Fact]
    public async Task Refreshed_Intermediate_Not_Signed_By_The_Confirmed_Issuer_Does_Not_Replace_It()
    {
        var handler = new ScriptedHandler();
        var genuine = CreateCertificate(notAfter: DateTime.UtcNow.AddYears(1));
        var foreign = CreateCertificate(notAfter: DateTime.UtcNow.AddYears(50), signer: CreateKeyPair());
        handler.Respond(IntermediateUrl, _ => Ok(genuine));

        var options = FastOptions();
        options.IntermediateRefreshInterval = TimeSpan.FromMilliseconds(200);
        var cache = CreateCache(handler, options);

        var first = await cache.GetIntermediateCertificateAsync(IntermediateUrl);
        await cache.ConfirmIntermediateAsync(IntermediateUrl, first!, CaKey.Public);

        handler.Respond(IntermediateUrl, _ => Ok(foreign));
        await Task.Delay(300);

        var cert = await cache.GetIntermediateCertificateAsync(IntermediateUrl);

        Assert.True(handler.CallCount(IntermediateUrl) >= 2, "the refresh was attempted");
        Assert.Equal(first!.Thumbprint, cert!.Thumbprint);
    }

    [Fact]
    public async Task Confirm_Is_Ignored_When_The_Cached_Copy_Is_Different()
    {
        var handler = new ScriptedHandler();
        var cachedBytes = CreateCrl(thisUpdate: DateTime.UtcNow.AddMinutes(-5), nextUpdate: DateTime.UtcNow.AddDays(1));
        var otherBytes = CreateCrl(thisUpdate: DateTime.UtcNow.AddMinutes(-4), nextUpdate: DateTime.UtcNow.AddDays(1));
        handler.Respond(CrlUrl, _ => Ok(cachedBytes));

        var (cache, fusion) = CreateCacheWithFusion(handler, FastOptions());

        Assert.NotNull(await cache.GetCrlAsync(CrlUrl));
        await ConfirmCrl(cache, otherBytes);

        var entry = await fusion.TryGetAsync<CachedDownload>($"crl:{CrlUrl}");
        Assert.True(entry.HasValue);
        Assert.False(entry.Value.Confirmed);

        await ConfirmCrl(cache, cachedBytes);

        entry = await fusion.TryGetAsync<CachedDownload>($"crl:{CrlUrl}");
        Assert.True(entry.Value.Confirmed);
    }

    #region Helpers

    private static Task ConfirmCrl(CertificateDownloadCache cache, byte[] crlBytes) =>
        cache.ConfirmCrlAsync(CrlUrl, new X509CrlParser().ReadCrl(crlBytes), CaKey.Public);

    /// <summary>Short delays so the retry tests run quickly.</summary>
    private static CertificateDownloadCacheOptions FastOptions(TimeSpan? refresh = null) => new()
    {
        CrlRefreshInterval = refresh ?? TimeSpan.FromMinutes(15),
        RetryDelay = TimeSpan.FromMilliseconds(10),
        FailedRefreshRetryInterval = TimeSpan.FromMilliseconds(100),
        StaleCopyWaitTimeout = TimeSpan.FromSeconds(1),
        AttemptTimeout = TimeSpan.FromSeconds(5),
        DownloadTimeout = TimeSpan.FromSeconds(10)
    };

    private static CertificateDownloadCache CreateCache(ScriptedHandler handler, CertificateDownloadCacheOptions options) =>
        CreateCacheWithFusion(handler, options).Cache;

    private static (CertificateDownloadCache Cache, IFusionCache Fusion) CreateCacheWithFusion(
        ScriptedHandler handler, CertificateDownloadCacheOptions options)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddFusionCache(CertificateDownloadCache.CacheName);
        var sp = services.BuildServiceProvider();
        var provider = sp.GetRequiredService<IFusionCacheProvider>();

        var cache = new CertificateDownloadCache(
            provider,
            new HttpClient(handler),
            sp.GetRequiredService<ILogger<CertificateDownloadCache>>(),
            options);

        return (cache, provider.GetCache(CertificateDownloadCache.CacheName));
    }

    private static async Task WaitUntil(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (!condition() && DateTime.UtcNow < deadline)
        {
            await Task.Delay(20);
        }

        Assert.True(condition());
    }

    private static HttpResponseMessage Ok(byte[] data) => new(HttpStatusCode.OK) { Content = new ByteArrayContent(data) };

    private static AsymmetricCipherKeyPair CreateKeyPair()
    {
        var generator = new RsaKeyPairGenerator();
        generator.Init(new KeyGenerationParameters(new SecureRandom(), 2048));
        return generator.GenerateKeyPair();
    }

    private static byte[] CreateCrl(DateTime thisUpdate, DateTime nextUpdate, AsymmetricCipherKeyPair? signer = null)
    {
        var generator = new X509V2CrlGenerator();
        generator.SetIssuerDN(new X509Name("CN=Test CA"));
        generator.SetThisUpdate(thisUpdate);
        generator.SetNextUpdate(nextUpdate);

        return generator.Generate(new Asn1SignatureFactory("SHA256WithRSA", (signer ?? CaKey).Private)).GetEncoded();
    }

    private static byte[] CreateCertificate(DateTime notAfter, AsymmetricCipherKeyPair? signer = null)
    {
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.ProbablePrime(120, new Random()));
        generator.SetIssuerDN(new X509Name("CN=Test CA"));
        generator.SetSubjectDN(new X509Name("CN=Test Intermediate CA"));
        generator.SetNotBefore(DateTime.UtcNow.AddDays(-1));
        generator.SetNotAfter(notAfter);
        generator.SetPublicKey(CaKey.Public);
        generator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));

        return generator.Generate(new Asn1SignatureFactory("SHA256WithRSA", (signer ?? CaKey).Private)).GetEncoded();
    }

    /// <summary>Thread-safe handler: background refreshes call it concurrently with the test.</summary>
    private sealed class ScriptedHandler : HttpMessageHandler
    {
        private readonly object _lock = new();
        private readonly Dictionary<string, Func<int, HttpResponseMessage>> _responders = new();
        private readonly Dictionary<string, (int Calls, TimeSpan Delay)> _delays = new();
        private readonly Dictionary<string, int> _callCounts = new();

        public void Respond(string url, Func<int, HttpResponseMessage> responder)
        {
            lock (_lock)
            {
                _responders[url] = responder;
            }
        }

        public void DelayFirstCalls(string url, int calls, TimeSpan delay)
        {
            lock (_lock)
            {
                _delays[url] = (calls, delay);
            }
        }

        public int CallCount(string url)
        {
            lock (_lock)
            {
                return _callCounts.TryGetValue(url, out var count) ? count : 0;
            }
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.ToString();
            int call;
            Func<int, HttpResponseMessage>? responder;
            TimeSpan delay = TimeSpan.Zero;

            lock (_lock)
            {
                call = _callCounts.TryGetValue(url, out var count) ? count + 1 : 1;
                _callCounts[url] = call;
                _responders.TryGetValue(url, out responder);

                if (_delays.TryGetValue(url, out var d) && call <= d.Calls)
                {
                    delay = d.Delay;
                }
            }

            if (delay > TimeSpan.Zero)
            {
                await Task.Delay(delay, cancellationToken);
            }

            return responder?.Invoke(call) ?? new HttpResponseMessage(HttpStatusCode.NotFound);
        }
    }

    #endregion
}
