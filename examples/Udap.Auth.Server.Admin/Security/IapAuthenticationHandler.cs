#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Udap.Auth.Server.Admin.Security;

public class IapAuthenticationOptions : AuthenticationSchemeOptions
{
    /// <summary>The <c>aud</c> claim the assertion must carry. Empty rejects every assertion.</summary>
    public string? Audience { get; set; }

    public string Issuer { get; set; } = IapDefaults.Issuer;

    public TimeSpan ClockSkew { get; set; } = IapDefaults.ClockSkew;
}

/// <summary>
/// Authenticates a request by the JWT Identity-Aware Proxy signs into <c>x-goog-iap-jwt-assertion</c>, as
/// "Securing your app with signed headers" (https://cloud.google.com/iap/docs/signed-headers-howto) lays out:
/// signed with ES256 by a key in Google's key set that the header's <c>kid</c> names, <c>iss</c>
/// <c>https://cloud.google.com/iap</c>, <c>aud</c> this app, <c>exp</c> in the future and <c>iat</c> in the
/// past, 30 seconds of skew allowed. The identity is the <c>email</c> claim.
/// </summary>
/// <remarks>
/// The other IAP headers (<c>x-goog-authenticated-user-email</c> and the like) are not read: anything that
/// reaches the app around IAP can set them. Only the signature proves the request came through IAP.
/// </remarks>
public class IapAuthenticationHandler : AuthenticationHandler<IapAuthenticationOptions>
{
    private static readonly JsonWebTokenHandler TokenHandler = new() { MapInboundClaims = false };

    private readonly IIapSigningKeyProvider _keyProvider;

    public IapAuthenticationHandler(
        IOptionsMonitor<IapAuthenticationOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        IIapSigningKeyProvider keyProvider)
        : base(options, logger, encoder)
    {
        _keyProvider = keyProvider;
    }

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var header = Request.Headers[IapDefaults.HeaderName];

        if (header.Count == 0)
        {
            return AuthenticateResult.NoResult();
        }

        if (header.Count != 1 || string.IsNullOrWhiteSpace(header[0]))
        {
            return Fail($"Expected one {IapDefaults.HeaderName} header.");
        }

        if (string.IsNullOrWhiteSpace(Options.Audience))
        {
            return Fail("No IAP audience is configured.");
        }

        JsonWebToken assertion;
        try
        {
            assertion = new JsonWebToken(header[0]);
        }
        catch (Exception ex) when (ex is ArgumentException or SecurityTokenException)
        {
            return Fail("The IAP assertion is not a JWT.");
        }

        if (assertion.Alg != IapDefaults.Algorithm)
        {
            return Fail($"The IAP assertion is signed with {assertion.Alg}, not {IapDefaults.Algorithm}.");
        }

        if (string.IsNullOrEmpty(assertion.Kid))
        {
            return Fail("The IAP assertion names no key (kid).");
        }

        var keys = KeysNamed(assertion.Kid, await _keyProvider.GetKeysAsync(refresh: false, Context.RequestAborted));

        if (keys.Count == 0)
        {
            keys = KeysNamed(assertion.Kid, await _keyProvider.GetKeysAsync(refresh: true, Context.RequestAborted));
        }

        if (keys.Count == 0)
        {
            return Fail($"The IAP assertion's key '{assertion.Kid}' is not one of Google's IAP keys.");
        }

        var result = await TokenHandler.ValidateTokenAsync(assertion, new TokenValidationParameters
        {
            ValidAlgorithms = [IapDefaults.Algorithm],
            IssuerSigningKeys = keys,
            TryAllIssuerSigningKeys = false,
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = true,
            ValidateIssuer = true,
            ValidIssuer = Options.Issuer,
            ValidateAudience = true,
            ValidAudience = Options.Audience,
            RequireAudience = true,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = Options.ClockSkew
        });

        if (!result.IsValid)
        {
            return Fail($"The IAP assertion is not valid: {result.Exception?.GetType().Name}.", result.Exception);
        }

        // The library checks exp (and nbf); Google also requires an iat in the past.
        if (!assertion.TryGetPayloadValue<long>(JwtRegisteredClaimNames.Iat, out var issuedAt))
        {
            return Fail("The IAP assertion has no iat claim.");
        }

        if (DateTimeOffset.FromUnixTimeSeconds(issuedAt) > TimeProvider.GetUtcNow() + Options.ClockSkew)
        {
            return Fail("The IAP assertion's iat claim is in the future.");
        }

        if (!assertion.TryGetPayloadValue<string>(JwtRegisteredClaimNames.Email, out var email) ||
            string.IsNullOrWhiteSpace(email))
        {
            return Fail("The IAP assertion has no email claim.");
        }

        var claims = new List<Claim> { new(ClaimTypes.Email, email.Trim()) };

        if (assertion.TryGetPayloadValue<string>(JwtRegisteredClaimNames.Sub, out var subject) &&
            !string.IsNullOrEmpty(subject))
        {
            claims.Add(new Claim(ClaimTypes.NameIdentifier, subject));
        }

        if (assertion.TryGetPayloadValue<string>("hd", out var hostedDomain) && !string.IsNullOrEmpty(hostedDomain))
        {
            claims.Add(new Claim("hd", hostedDomain));
        }

        var identity = new ClaimsIdentity(claims, Scheme.Name, ClaimTypes.Email, ClaimTypes.Role);

        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name));
    }

    private static List<SecurityKey> KeysNamed(string keyId, IEnumerable<SecurityKey> keys) =>
        keys.Where(key => string.Equals(key.KeyId, keyId, StringComparison.Ordinal)).ToList();

    private AuthenticateResult Fail(string reason, Exception? exception = null)
    {
        Logger.LogWarning(exception, "IAP authentication failed: {Reason}", reason);

        return AuthenticateResult.Fail(reason);
    }
}
