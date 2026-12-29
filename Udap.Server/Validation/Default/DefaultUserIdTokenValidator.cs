#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Concurrent;
using Duende.IdentityModel;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Udap.Server.Configuration;
using Udap.Server.Storage.Stores;

namespace Udap.Server.Validation.Default;

/// <summary>
/// Verifies a <c>udap-user-id-token</c> ID token against <see cref="UserIdTokenOptions"/>: its issuer must be one
/// of the trusted issuers, it must be an ID token and not another kind of JWT from that issuer (an access token
/// or a logout token), it must be signed by a key from that issuer's OpenID Connect discovery document with
/// an accepted asymmetric algorithm, it must be within its lifetime (and <see cref="UserIdTokenOptions.MaxTokenAge"/>),
/// it must say when it was issued and that time must not be in the future,
/// its audience must be one the issuer's entry accepts, it must name a subject, and its <c>acr</c> must be one the
/// issuer's entry accepts, when the entry lists any.
/// </summary>
public class DefaultUserIdTokenValidator : IUserIdTokenValidator
{
    /// <summary>Name of the HttpClient used to read issuer discovery documents and keys.</summary>
    public const string HttpClientName = "Udap.Server.UserIdTokenIssuer";

    private readonly IOptionsMonitor<UserIdTokenOptions> _options;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly TimeProvider _clock;
    private readonly ILogger<DefaultUserIdTokenValidator> _logger;
    private readonly ConcurrentDictionary<string, ConfigurationManager<OpenIdConnectConfiguration>> _configurations = new(StringComparer.Ordinal);

    private readonly IServiceScopeFactory? _scopeFactory;

    /// <summary>
    /// With a scope factory, an issuer that is not in <see cref="UserIdTokenOptions.TrustedIssuers"/> is looked
    /// up in the registered <see cref="IUserIdTokenIssuerStore"/>, when there is one.
    /// </summary>
    public DefaultUserIdTokenValidator(
        IOptionsMonitor<UserIdTokenOptions> options,
        IHttpClientFactory httpClientFactory,
        TimeProvider clock,
        ILogger<DefaultUserIdTokenValidator> logger,
        IServiceScopeFactory scopeFactory)
        : this(options, httpClientFactory, clock, logger)
    {
        _scopeFactory = scopeFactory;
    }

    public DefaultUserIdTokenValidator(
        IOptionsMonitor<UserIdTokenOptions> options,
        IHttpClientFactory httpClientFactory,
        TimeProvider clock,
        ILogger<DefaultUserIdTokenValidator> logger)
    {
        _options = options;
        _httpClientFactory = httpClientFactory;
        _clock = clock;
        _logger = logger;
    }

    private async Task<TrustedUserIdTokenIssuer?> FindStoredIssuerAsync(string issuer, CancellationToken ct)
    {
        if (_scopeFactory == null)
        {
            return null;
        }

        // The store is scoped (a database context); this validator is a singleton.
        await using var scope = _scopeFactory.CreateAsyncScope();
        var store = scope.ServiceProvider.GetService<IUserIdTokenIssuerStore>();

        if (store == null)
        {
            return null;
        }

        var stored = await store.FindEnabledByIssuerAsync(issuer, ct);

        return stored == null
            ? null
            : new TrustedUserIdTokenIssuer
            {
                Issuer = stored.Issuer,
                Name = stored.Name,
                JwksUri = stored.JwksUri,
                Audiences = stored.GetAudiences(),
                AuthenticationContextClasses = stored.GetAuthenticationContextClasses()
            };
    }

    /// <inheritdoc />
    public async Task<UserIdTokenValidationResult> ValidateAsync(UserIdTokenValidationContext context, CancellationToken ct = default)
    {
        var options = _options.CurrentValue;
        var idToken = context.Extension.IdToken;
        var handler = new JsonWebTokenHandler();

        if (string.IsNullOrWhiteSpace(idToken) || !handler.CanReadToken(idToken))
        {
            return Reject("id_token is not a signed JWT");
        }

        string issuer;
        string? type;
        bool isLogoutToken;
        try
        {
            var unverified = handler.ReadJsonWebToken(idToken);
            issuer = unverified.Issuer;
            type = unverified.Typ;
            isLogoutToken = unverified.TryGetPayloadValue<object>("events", out _);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Could not read the udap-user-id-token id_token from client {ClientId}", context.ClientId);
            return Reject("id_token is not a signed JWT");
        }

        // An ID token has no "typ" header or the generic "JWT". An issuer signs its access tokens ("at+jwt")
        // and logout tokens ("logout+jwt", an "events" claim) with the same keys, and they also name a user:
        // neither is proof that the user signed in for this app.
        if ((!string.IsNullOrEmpty(type) && !string.Equals(type, "JWT", StringComparison.OrdinalIgnoreCase)) || isLogoutToken)
        {
            _logger.LogWarning("udap-user-id-token from client {ClientId} carries a JWT of type {Type} that is not an ID token", context.ClientId, type ?? "(none)");
            return Reject("id_token is not an ID token");
        }

        var trusted = string.IsNullOrEmpty(issuer)
            ? null
            : options.TrustedIssuers.FirstOrDefault(i => string.Equals(i.Issuer, issuer, StringComparison.Ordinal))
              ?? await FindStoredIssuerAsync(issuer, ct);

        if (trusted == null)
        {
            _logger.LogWarning("udap-user-id-token id_token issuer {Issuer} from client {ClientId} is not a trusted issuer", issuer, context.ClientId);
            return Reject("id_token issuer is not trusted");
        }

        OpenIdConnectConfiguration configuration;
        try
        {
            configuration = await GetConfigurationManager(trusted, options).GetConfigurationAsync(ct);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not read the signing keys of id_token issuer {Issuer}", issuer);
            return Reject("id_token issuer keys could not be read");
        }

        var now = _clock.GetUtcNow();
        var parameters = new TokenValidationParameters
        {
            ValidIssuer = issuer,
            ValidateIssuer = true,
            IssuerSigningKeys = configuration.SigningKeys,
            ValidateIssuerSigningKey = true,
            RequireSignedTokens = true,
            ValidAlgorithms = (options.ValidAlgorithms ?? UserIdTokenOptions.DefaultAlgorithms).Where(IsAsymmetric).ToList(),
            RequireExpirationTime = true,
            ValidateLifetime = true,
            // The lifetime is checked against the host's clock, so it can be controlled in tests.
            LifetimeValidator = (notBefore, expires, _, _) =>
                expires.HasValue
                && now.UtcDateTime < expires.Value.Add(options.ClockSkew)
                && (!notBefore.HasValue || now.UtcDateTime >= notBefore.Value.Subtract(options.ClockSkew)),
            ValidateAudience = trusted.Audiences.Count > 0,
            ValidAudiences = trusted.Audiences
        };

        var result = await handler.ValidateTokenAsync(idToken, parameters);
        if (!result.IsValid)
        {
            _logger.LogWarning(result.Exception, "udap-user-id-token id_token from {Issuer} presented by client {ClientId} failed validation", issuer, context.ClientId);
            return Reject("id_token is not valid");
        }

        var token = (JsonWebToken)result.SecurityToken;

        if (string.IsNullOrEmpty(token.Subject))
        {
            return Reject("id_token has no sub");
        }

        // OpenID Connect requires iat. A token dated in the future is not one the issuer has issued yet.
        if (token.IssuedAt == DateTime.MinValue)
        {
            return Reject("id_token has no iat");
        }

        if (token.IssuedAt > now.UtcDateTime + options.ClockSkew)
        {
            _logger.LogWarning("udap-user-id-token id_token from {Issuer} presented by client {ClientId} has an iat in the future", issuer, context.ClientId);
            return Reject("id_token iat is in the future");
        }

        long? authenticationTime = token.TryGetPayloadValue<long>(JwtClaimTypes.AuthenticationTime, out var authTime) ? authTime : null;

        if (authenticationTime > now.Add(options.ClockSkew).ToUnixTimeSeconds())
        {
            _logger.LogWarning("udap-user-id-token id_token from {Issuer} presented by client {ClientId} has an auth_time in the future", issuer, context.ClientId);
            return Reject("id_token auth_time is in the future");
        }

        if (options.MaxTokenAge is { } maxAge)
        {
            if (now.UtcDateTime - token.IssuedAt > maxAge + options.ClockSkew)
            {
                _logger.LogWarning("udap-user-id-token id_token from {Issuer} presented by client {ClientId} is older than {MaxAge}", issuer, context.ClientId, maxAge);
                return Reject("id_token is too old");
            }
        }

        var acr = token.TryGetPayloadValue<string>(JwtClaimTypes.AuthenticationContextClassReference, out var acrValue) ? acrValue : null;

        if (trusted.AuthenticationContextClasses.Count > 0
            && (string.IsNullOrEmpty(acr) || !trusted.AuthenticationContextClasses.Contains(acr, StringComparer.Ordinal)))
        {
            _logger.LogWarning("udap-user-id-token id_token from {Issuer} presented by client {ClientId} has acr {Acr}, which is not one this issuer's entry accepts", issuer, context.ClientId, acr ?? "(none)");
            return Reject("id_token acr is not accepted");
        }

        return UserIdTokenValidationResult.Success(new PushedUserIdentity
        {
            Issuer = issuer,
            Subject = token.Subject,
            ClientId = context.ClientId,
            Expires = new DateTimeOffset(token.ValidTo, TimeSpan.Zero).ToUnixTimeSeconds(),
            IssuedAt = new DateTimeOffset(token.IssuedAt, TimeSpan.Zero).ToUnixTimeSeconds(),
            ReceivedAt = now.ToUnixTimeSeconds(),
            AuthenticationTime = authenticationTime,
            AuthenticationContextClass = acr,
            UseCase = context.Extension.UseCase,
            Name = token.TryGetPayloadValue<string>(JwtClaimTypes.Name, out var name) ? name : null,
            GivenName = token.TryGetPayloadValue<string>(JwtClaimTypes.GivenName, out var givenName) ? givenName : null,
            FamilyName = token.TryGetPayloadValue<string>(JwtClaimTypes.FamilyName, out var familyName) ? familyName : null
        });
    }

    private static bool IsAsymmetric(string algorithm) =>
        !algorithm.StartsWith("HS", StringComparison.OrdinalIgnoreCase)
        && !string.Equals(algorithm, SecurityAlgorithms.None, StringComparison.OrdinalIgnoreCase);

    private ConfigurationManager<OpenIdConnectConfiguration> GetConfigurationManager(TrustedUserIdTokenIssuer trusted, UserIdTokenOptions options)
    {
        var jwksUri = string.IsNullOrWhiteSpace(trusted.JwksUri) ? null : trusted.JwksUri.Trim();

        // Keyed on both, so an entry whose key location changes gets a new manager.
        return _configurations.GetOrAdd(trusted.Issuer + "\n" + jwksUri, _ =>
        {
            var retriever = new HttpDocumentRetriever(_httpClientFactory.CreateClient(HttpClientName)) { RequireHttps = options.RequireHttpsMetadata };

            if (jwksUri != null)
            {
                return new ConfigurationManager<OpenIdConnectConfiguration>(jwksUri, new JwksRetriever(trusted.Issuer), retriever);
            }

            var metadataAddress = trusted.Issuer.TrimEnd('/') + "/.well-known/openid-configuration";
            return new ConfigurationManager<OpenIdConnectConfiguration>(metadataAddress, new OpenIdConnectConfigurationRetriever(), retriever);
        });
    }

    // Reads a key set directly, for an issuer whose entry names its jwks_uri.
    private sealed class JwksRetriever(string issuer) : IConfigurationRetriever<OpenIdConnectConfiguration>
    {
        public async Task<OpenIdConnectConfiguration> GetConfigurationAsync(string address, IDocumentRetriever retriever, CancellationToken cancel)
        {
            var keySet = new JsonWebKeySet(await retriever.GetDocumentAsync(address, cancel));
            var configuration = new OpenIdConnectConfiguration { Issuer = issuer, JwksUri = address, JsonWebKeySet = keySet };

            foreach (var key in keySet.GetSigningKeys())
            {
                configuration.SigningKeys.Add(key);
            }

            return configuration;
        }
    }

    private static UserIdTokenValidationResult Reject(string description)
        => UserIdTokenValidationResult.Failure($"Authorization extension 'udap-user-id-token': {description}");
}
