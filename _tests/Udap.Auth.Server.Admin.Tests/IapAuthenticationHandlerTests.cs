#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Shouldly;
using Udap.Auth.Server.Admin.Security;

namespace Udap.Auth.Server.Admin.Tests;

/// <summary>
/// The IAP assertion handler against assertions signed here with a generated P-256 key. The key set is
/// injected, so nothing is fetched from Google.
/// </summary>
public class IapAuthenticationHandlerTests : IDisposable
{
    private const string Audience = "/projects/123456789012/locations/us-west1/services/udap-auth-admin";
    private const string KeyId = "test-key-1";

    private readonly ECDsa _googleKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly StaticKeyProvider _keyProvider;

    public IapAuthenticationHandlerTests()
    {
        _keyProvider = new StaticKeyProvider(PublicJwk(_googleKey, KeyId));
    }

    public void Dispose() => _googleKey.Dispose();

    [Fact]
    public async Task ValidAssertion_AuthenticatesWithEmail()
    {
        var result = await Authenticate(Sign());

        result.Succeeded.ShouldBeTrue(result.Failure?.Message);
        result.Principal!.Identity!.IsAuthenticated.ShouldBeTrue();
        result.Principal.Identity.AuthenticationType.ShouldBe(IapDefaults.AuthenticationScheme);
        result.Principal.Identity.Name.ShouldBe("Admin@Example.com");
        result.Principal.FindFirstValue(ClaimTypes.Email).ShouldBe("Admin@Example.com");
        result.Principal.FindFirstValue(ClaimTypes.NameIdentifier).ShouldBe("accounts.google.com:1234567890");
    }

    [Fact]
    public async Task NoHeader_IsNoResult()
    {
        var result = await Authenticate(assertion: null);

        result.None.ShouldBeTrue();
        result.Succeeded.ShouldBeFalse();
    }

    [Fact]
    public async Task UnsignedIapHeaders_AreIgnored()
    {
        var result = await Authenticate(assertion: null, context =>
            context.Request.Headers["x-goog-authenticated-user-email"] = "accounts.google.com:admin@example.com");

        result.Succeeded.ShouldBeFalse();
    }

    [Fact]
    public async Task Garbage_Fails()
    {
        (await Authenticate("not-a-jwt")).Failure.ShouldNotBeNull();
    }

    [Fact]
    public async Task TwoHeaders_Fail()
    {
        var assertion = Sign();
        var result = await Authenticate(assertion: null, context =>
            context.Request.Headers[IapDefaults.HeaderName] = new[] { assertion, assertion });

        result.Failure.ShouldNotBeNull();
    }

    [Fact]
    public async Task WrongAudience_Fails()
    {
        var result = await Authenticate(Sign(audience: "/projects/123456789012/global/backendServices/42"));

        result.Failure.ShouldNotBeNull();
        result.Failure.Message.ShouldContain("SecurityTokenInvalidAudienceException");
    }

    [Fact]
    public async Task WrongIssuer_Fails()
    {
        var result = await Authenticate(Sign(issuer: "https://accounts.google.com"));

        result.Failure.ShouldNotBeNull();
        result.Failure.Message.ShouldContain("SecurityTokenInvalidIssuerException");
    }

    [Fact]
    public async Task Expired_Fails()
    {
        var now = DateTime.UtcNow;
        var result = await Authenticate(Sign(issuedAt: now.AddMinutes(-20), expires: now.AddMinutes(-10)));

        result.Failure.ShouldNotBeNull();
        result.Failure.Message.ShouldContain("SecurityTokenExpiredException");
    }

    [Fact]
    public async Task ExpiredWithinSkew_Succeeds()
    {
        var now = DateTime.UtcNow;
        var result = await Authenticate(Sign(issuedAt: now.AddMinutes(-10), expires: now.AddSeconds(-10)));

        result.Succeeded.ShouldBeTrue(result.Failure?.Message);
    }

    [Fact]
    public async Task IssuedInTheFuture_Fails()
    {
        var now = DateTime.UtcNow;
        var result = await Authenticate(Sign(issuedAt: now.AddMinutes(5), expires: now.AddMinutes(15)));

        result.Failure.ShouldNotBeNull();
        result.Failure.Message.ShouldContain("iat");
    }

    [Fact]
    public async Task NoIssuedAt_Fails()
    {
        var result = await Authenticate(Sign(includeIssuedAt: false));

        result.Failure.ShouldNotBeNull();
        result.Failure.Message.ShouldContain("iat");
    }

    [Fact]
    public async Task NoExpiry_Fails()
    {
        (await Authenticate(Sign(includeExpires: false))).Failure.ShouldNotBeNull();
    }

    [Fact]
    public async Task NoEmail_Fails()
    {
        var result = await Authenticate(Sign(email: null));

        result.Failure.ShouldNotBeNull();
        result.Failure.Message.ShouldContain("email");
    }

    [Fact]
    public async Task SignedByAnotherKeyWithTheSameKeyId_Fails()
    {
        using var attacker = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var result = await Authenticate(Sign(signingKey: attacker));

        result.Failure.ShouldNotBeNull();
        result.Failure.Message.ShouldContain("SecurityTokenInvalidSignatureException");
    }

    [Fact]
    public async Task UnknownKeyId_FailsAfterOneRefresh()
    {
        using var attacker = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var result = await Authenticate(Sign(signingKey: attacker, keyId: "not-googles"));

        result.Failure.ShouldNotBeNull();
        result.Failure.Message.ShouldContain("not-googles");
        _keyProvider.Refreshes.ShouldBe(1);
    }

    [Fact]
    public async Task RotatedKey_IsFoundByRefreshing()
    {
        using var rotated = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        _keyProvider.KeysAfterRefresh = [PublicJwk(rotated, "test-key-2")];

        var result = await Authenticate(Sign(signingKey: rotated, keyId: "test-key-2"));

        result.Succeeded.ShouldBeTrue(result.Failure?.Message);
        _keyProvider.Refreshes.ShouldBe(1);
    }

    [Fact]
    public async Task NoKeyId_Fails()
    {
        (await Authenticate(Sign(keyId: null))).Failure.ShouldNotBeNull();
    }

    [Fact]
    public async Task OtherAlgorithm_Fails()
    {
        // HS256 with the public key as the secret: the classic algorithm confusion attempt.
        var secret = new SymmetricSecurityKey(_googleKey.ExportSubjectPublicKeyInfo()) { KeyId = KeyId };
        var assertion = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = IapDefaults.Issuer,
            Audience = Audience,
            IssuedAt = DateTime.UtcNow,
            Expires = DateTime.UtcNow.AddMinutes(10),
            Claims = new Dictionary<string, object> { ["email"] = "admin@example.com" },
            SigningCredentials = new SigningCredentials(secret, SecurityAlgorithms.HmacSha256)
        });

        var result = await Authenticate(assertion);

        result.Failure.ShouldNotBeNull();
        result.Failure.Message.ShouldContain("ES256");
    }

    [Fact]
    public async Task UnsignedToken_Fails()
    {
        var parts = Sign().Split('.');
        var header = Base64UrlEncoder.Encode($$"""{"alg":"none","typ":"JWT","kid":"{{KeyId}}"}""");

        (await Authenticate($"{header}.{parts[1]}.")).Failure.ShouldNotBeNull();
    }

    [Fact]
    public async Task EmptyConfiguredAudience_RejectsEverything()
    {
        var result = await Authenticate(Sign(audience: ""), configuredAudience: "");

        result.Failure.ShouldNotBeNull();
    }

    [Fact]
    public async Task NoKeysAvailable_Fails()
    {
        _keyProvider.Keys = [];

        (await Authenticate(Sign())).Failure.ShouldNotBeNull();
    }

    private string Sign(
        string audience = Audience,
        string issuer = IapDefaults.Issuer,
        string? email = "Admin@Example.com",
        DateTime? issuedAt = null,
        DateTime? expires = null,
        bool includeIssuedAt = true,
        bool includeExpires = true,
        ECDsa? signingKey = null,
        string? keyId = KeyId)
    {
        var now = DateTime.UtcNow;
        var claims = new Dictionary<string, object>
        {
            ["iss"] = issuer,
            ["sub"] = "accounts.google.com:1234567890",
            ["hd"] = "example.com"
        };

        if (audience.Length > 0) claims["aud"] = audience;
        if (email != null) claims["email"] = email;
        if (includeIssuedAt) claims["iat"] = EpochTime.GetIntDate(issuedAt ?? now.AddSeconds(-5));
        if (includeExpires) claims["exp"] = EpochTime.GetIntDate(expires ?? now.AddMinutes(10));

        var key = new ECDsaSecurityKey(signingKey ?? _googleKey) { KeyId = keyId };

        // No defaults: the token carries exactly the claims above.
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Claims = claims,
            SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.EcdsaSha256)
        });
    }

    private async Task<AuthenticateResult> Authenticate(
        string? assertion,
        Action<HttpContext>? configure = null,
        string configuredAudience = Audience)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IIapSigningKeyProvider>(_keyProvider);
        services
            .AddAuthentication(IapDefaults.AuthenticationScheme)
            .AddScheme<IapAuthenticationOptions, IapAuthenticationHandler>(
                IapDefaults.AuthenticationScheme,
                options => options.Audience = configuredAudience);

        await using var provider = services.BuildServiceProvider();
        var context = new DefaultHttpContext { RequestServices = provider };

        if (assertion != null)
        {
            context.Request.Headers[IapDefaults.HeaderName] = assertion;
        }

        configure?.Invoke(context);

        return await context.AuthenticateAsync(IapDefaults.AuthenticationScheme);
    }

    /// <summary>The public half as a JWK, the form Google publishes its keys in.</summary>
    private static SecurityKey PublicJwk(ECDsa key, string keyId)
    {
        var parameters = key.ExportParameters(includePrivateParameters: false);

        return new JsonWebKey
        {
            Kty = JsonWebAlgorithmsKeyTypes.EllipticCurve,
            Crv = JsonWebKeyECTypes.P256,
            Alg = SecurityAlgorithms.EcdsaSha256,
            Use = JsonWebKeyUseNames.Sig,
            Kid = keyId,
            X = Base64UrlEncoder.Encode(parameters.Q.X),
            Y = Base64UrlEncoder.Encode(parameters.Q.Y)
        };
    }

    private sealed class StaticKeyProvider(params SecurityKey[] keys) : IIapSigningKeyProvider
    {
        public IReadOnlyCollection<SecurityKey> Keys { get; set; } = keys;

        public IReadOnlyCollection<SecurityKey>? KeysAfterRefresh { get; set; }

        public int Refreshes { get; private set; }

        public Task<IReadOnlyCollection<SecurityKey>> GetKeysAsync(bool refresh, CancellationToken cancellationToken = default)
        {
            if (refresh)
            {
                Refreshes++;
                Keys = KeysAfterRefresh ?? Keys;
            }

            return Task.FromResult(Keys);
        }
    }
}
