#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace Udap.Auth.Server.Admin.Security;

/// <summary>
/// The public keys Identity-Aware Proxy signs its assertions with.
/// </summary>
public interface IIapSigningKeyProvider
{
    /// <param name="refresh">Fetch the keys again: the assertion names a key the cached set does not have.</param>
    /// <param name="cancellationToken"></param>
    Task<IReadOnlyCollection<SecurityKey>> GetKeysAsync(bool refresh, CancellationToken cancellationToken = default);
}

/// <summary>
/// Reads the keys from Google's JWK set and caches them. A key id that is not in the cache triggers one new
/// fetch, at most once a minute, so a made-up key id cannot make the app hammer Google.
/// </summary>
public sealed class HttpIapSigningKeyProvider : IIapSigningKeyProvider, IDisposable
{
    public const string HttpClientName = "IapKeys";

    private static readonly TimeSpan CacheLifetime = TimeSpan.FromHours(1);
    private static readonly TimeSpan MinimumRefreshInterval = TimeSpan.FromMinutes(1);

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IOptions<AdminAccessOptions> _options;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<HttpIapSigningKeyProvider> _logger;
    private readonly SemaphoreSlim _lock = new(1, 1);

    private IReadOnlyCollection<SecurityKey> _keys = [];
    private DateTimeOffset _fetchedAt = DateTimeOffset.MinValue;

    public HttpIapSigningKeyProvider(
        IHttpClientFactory httpClientFactory,
        IOptions<AdminAccessOptions> options,
        TimeProvider timeProvider,
        ILogger<HttpIapSigningKeyProvider> logger)
    {
        _httpClientFactory = httpClientFactory;
        _options = options;
        _timeProvider = timeProvider;
        _logger = logger;
    }

    public async Task<IReadOnlyCollection<SecurityKey>> GetKeysAsync(bool refresh, CancellationToken cancellationToken = default)
    {
        if (!IsFetchDue(refresh))
        {
            return _keys;
        }

        await _lock.WaitAsync(cancellationToken);
        try
        {
            if (!IsFetchDue(refresh))
            {
                return _keys;
            }

            try
            {
                var client = _httpClientFactory.CreateClient(HttpClientName);
                var json = await client.GetStringAsync(_options.Value.IapKeysUrl, cancellationToken);
                var keys = new JsonWebKeySet(json).Keys.Cast<SecurityKey>().ToList();

                if (keys.Count == 0)
                {
                    throw new InvalidOperationException("The key set is empty.");
                }

                _keys = keys;
                _logger.LogInformation("Loaded {Count} IAP signing keys from {Url}", keys.Count, _options.Value.IapKeysUrl);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Keep the keys already held: Google rotates them rarely. With none, nobody gets in.
                _logger.LogError(ex, "Could not load the IAP signing keys from {Url}", _options.Value.IapKeysUrl);
            }

            _fetchedAt = _timeProvider.GetUtcNow();

            return _keys;
        }
        finally
        {
            _lock.Release();
        }
    }

    private bool IsFetchDue(bool refresh)
    {
        var age = _timeProvider.GetUtcNow() - _fetchedAt;

        return age >= CacheLifetime
               || ((refresh || _keys.Count == 0) && age >= MinimumRefreshInterval);
    }

    public void Dispose() => _lock.Dispose();
}
