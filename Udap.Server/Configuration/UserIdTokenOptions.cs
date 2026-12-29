#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.IdentityModel.Tokens;

namespace Udap.Server.Configuration;

/// <summary>
/// How this authorization server treats the <c>udap-user-id-token</c> Authorization Extension Object a client
/// sends in the Authentication Token of a Pushed Authorization Request: an OpenID Connect ID token the user
/// obtained at an identity service through the client app.
/// </summary>
/// <remarks>
/// Follows the "UDAP JWT-Based Pushed Authorization Requests" working paper (2026-12-07), which is a draft.
/// Off by default: the object is then carried like any other extension and its ID token is not looked at.
/// </remarks>
public class UserIdTokenOptions
{
    /// <summary>Configuration section name used by the example servers.</summary>
    public const string SectionName = "UserIdToken";

    /// <summary>
    /// Claim on a session that was signed in from a verified <c>udap-user-id-token</c>: the ID token's
    /// <c>sub</c>. With the session's <c>idp</c> claim, which holds the ID token's <c>iss</c>, it says whose
    /// identity the session was made from. A host with its own sign-in page adds it to the session it creates.
    /// </summary>
    public const string SessionSubjectClaimType = "udap_user_id_token_sub";

    /// <summary>
    /// Verify the ID token at the PAR endpoint and refuse the request when it does not verify. Default false.
    /// </summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// The identity services whose ID tokens are accepted. A token from any other issuer is refused.
    /// </summary>
    public List<TrustedUserIdTokenIssuer> TrustedIssuers { get; set; } = [];

    /// <summary>
    /// Signature algorithms accepted on an ID token; null accepts <see cref="DefaultAlgorithms"/>. Symmetric
    /// algorithms and <c>none</c> are never accepted.
    /// </summary>
    public List<string>? ValidAlgorithms { get; set; }

    /// <summary>The RSA, RSA-PSS and ECDSA algorithms with SHA-256, SHA-384 and SHA-512.</summary>
    public static IReadOnlyList<string> DefaultAlgorithms { get; } =
    [
        SecurityAlgorithms.RsaSha256, SecurityAlgorithms.RsaSha384, SecurityAlgorithms.RsaSha512,
        SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.RsaSsaPssSha384, SecurityAlgorithms.RsaSsaPssSha512,
        SecurityAlgorithms.EcdsaSha256, SecurityAlgorithms.EcdsaSha384, SecurityAlgorithms.EcdsaSha512
    ];

    /// <summary>
    /// The longest time since the ID token was issued (<c>iat</c>) at which it is still accepted, on top of its
    /// own expiry. Null applies the token's expiry only.
    /// </summary>
    public TimeSpan? MaxTokenAge { get; set; }

    /// <summary>Allowed clock difference when checking the token's lifetime. Default 5 minutes.</summary>
    public TimeSpan ClockSkew { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Require https for an issuer's discovery document and keys. Default true; turn off only for local testing.
    /// </summary>
    public bool RequireHttpsMetadata { get; set; } = true;

    /// <summary>
    /// Sign the user in from the verified ID token when the browser arrives at the authorization endpoint,
    /// instead of showing the login page. Needs <see cref="Enabled"/>. Default false: the token is verified
    /// and the user still signs in here.
    /// </summary>
    public bool SignInUser { get; set; }

    /// <summary>
    /// The local path that signs the user in when <see cref="SignInUser"/> is set. The default is the
    /// Udap.UI page; a host with its own pages points it at one that calls
    /// <c>IUdapUserIdTokenLoginService</c>.
    /// </summary>
    public string SignInPath { get; set; } = "/UdapAccount/UserIdToken";

    /// <summary>
    /// Create a local user the first time an identity (issuer and subject) is seen. Default true, as for
    /// Tiered OAuth. When false, an identity with no linked local user gets the login page.
    /// </summary>
    public bool AutoProvisionUsers { get; set; } = true;
}

/// <summary>An identity service whose ID tokens this authorization server accepts.</summary>
public class TrustedUserIdTokenIssuer
{
    /// <summary>
    /// The issuer, exactly as it appears in the ID token's <c>iss</c> and in the service's OpenID Connect
    /// discovery document.
    /// </summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>A name for logs and administration.</summary>
    public string? Name { get; set; }

    /// <summary>
    /// Where the service publishes its signing keys (a JSON Web Key Set). Null reads the location from the
    /// discovery document at <c>{Issuer}/.well-known/openid-configuration</c>; set it for a service that has none.
    /// </summary>
    public string? JwksUri { get; set; }

    /// <summary>
    /// Optional. The <c>aud</c> values accepted from this issuer: the client identifiers the identity service
    /// issued to particular apps. Empty, the usual case, accepts a token issued to any app: a data holder does not
    /// know an app's client identifier at the identity service before the app registers, and UDAP registration
    /// does not carry it. The presenting client is authenticated by its certificate either way.
    /// </summary>
    public List<string> Audiences { get; set; } = [];

    /// <summary>
    /// Optional. The <c>acr</c> values accepted from this issuer, for example the assurance levels at which the
    /// identity service must have identified the user. Empty, the default, accepts any token, including one with
    /// no <c>acr</c>. When any are listed, a token whose <c>acr</c> is missing or is not one of them is refused.
    /// Values are compared exactly; they mean whatever the identity service defines.
    /// </summary>
    public List<string> AuthenticationContextClasses { get; set; } = [];
}
