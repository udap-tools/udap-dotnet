#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using Udap.Auth.Server.Admin.UI.ViewModel;

namespace Udap.Auth.Server.Admin.Services
{
    /// <summary>
    /// Reads the signing keys an identity service publishes, the way the authorization server will: from the
    /// entry's JWKS URI, or from the <c>jwks_uri</c> of the issuer's OpenID Connect discovery document. Shown
    /// on the page so an administrator can see that an entry works.
    /// </summary>
    public class IdentityServiceKeyReader
    {
        public const string HttpClientName = "Udap.Auth.Server.Admin.IdentityServiceKeys";

        private readonly IHttpClientFactory _httpClientFactory;

        public IdentityServiceKeyReader(IHttpClientFactory httpClientFactory)
        {
            _httpClientFactory = httpClientFactory;
        }

        public async Task<IdentityServiceKeys> ReadAsync(string issuer, string? jwksUri, CancellationToken token = default)
        {
            string? address = string.IsNullOrWhiteSpace(jwksUri) ? null : jwksUri.Trim();

            try
            {
                var client = _httpClientFactory.CreateClient(HttpClientName);

                if (address == null)
                {
                    var discoveryAddress = issuer.TrimEnd('/') + "/.well-known/openid-configuration";
                    using var discovery = JsonDocument.Parse(await client.GetStringAsync(RequireHttps(discoveryAddress), token));

                    if (!discovery.RootElement.TryGetProperty("issuer", out var discoveredIssuer) ||
                        !string.Equals(discoveredIssuer.GetString(), issuer, StringComparison.Ordinal))
                    {
                        return new IdentityServiceKeys(null, [], $"The discovery document at {discoveryAddress} names a different issuer.");
                    }

                    address = discovery.RootElement.TryGetProperty("jwks_uri", out var uri) ? uri.GetString() : null;

                    if (string.IsNullOrEmpty(address))
                    {
                        return new IdentityServiceKeys(null, [], $"The discovery document at {discoveryAddress} has no jwks_uri.");
                    }
                }

                using var keySet = JsonDocument.Parse(await client.GetStringAsync(RequireHttps(address), token));

                if (!keySet.RootElement.TryGetProperty("keys", out var keys) || keys.ValueKind != JsonValueKind.Array)
                {
                    return new IdentityServiceKeys(address, [], "The key set has no keys.");
                }

                var result = keys.EnumerateArray()
                    .Where(key => key.ValueKind == JsonValueKind.Object)
                    .Select(key => new IdentityServiceKey(Text(key, "kid"), Text(key, "kty"), Text(key, "alg"), Text(key, "use")))
                    .ToList();

                return new IdentityServiceKeys(address, result, result.Count == 0 ? "The key set is empty." : null);
            }
            catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException or InvalidOperationException or UriFormatException)
            {
                return new IdentityServiceKeys(address, [], ex.GetBaseException().Message);
            }
        }

        private static Uri RequireHttps(string address)
        {
            var uri = new Uri(address, UriKind.Absolute);

            return uri.Scheme == Uri.UriSchemeHttps
                ? uri
                : throw new InvalidOperationException($"{address} is not an https URL.");
        }

        private static string? Text(JsonElement key, string name) =>
            key.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }
}
