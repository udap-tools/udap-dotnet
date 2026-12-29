#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.Auth.Server.Admin.Security;

/// <summary>
/// The fixed values of Identity-Aware Proxy's signed header, from
/// https://cloud.google.com/iap/docs/signed-headers-howto
/// </summary>
public static class IapDefaults
{
    public const string AuthenticationScheme = "GoogleIap";

    /// <summary>The request header IAP puts its signed JWT in.</summary>
    public const string HeaderName = "x-goog-iap-jwt-assertion";

    public const string Issuer = "https://cloud.google.com/iap";

    public const string KeysUrl = "https://www.gstatic.com/iap/verify/public_key-jwk";

    public const string Algorithm = "ES256";

    /// <summary>The clock skew Google says to allow.</summary>
    public static readonly TimeSpan ClockSkew = TimeSpan.FromSeconds(30);
}
