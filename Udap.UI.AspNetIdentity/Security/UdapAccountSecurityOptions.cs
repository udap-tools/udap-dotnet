#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.UI.AspNetIdentity.Security;

/// <summary>How a server asks its users for a second step when they sign in with a password.</summary>
public class UdapAccountSecurityOptions
{
    /// <summary>
    /// Every user with a password must have a second step. One who has none is sent to
    /// <see cref="SetupPath"/> after the password and gets no session until one is set up. Default false: a
    /// second step is asked only of users who set one up.
    /// </summary>
    public bool Required { get; set; }

    /// <summary>
    /// Subject ids a second step is never asked of and who cannot set one up: shared test accounts whose
    /// password is public, where one tester setting up an authenticator would lock everyone else out.
    /// </summary>
    public ISet<string> ExemptSubjects { get; } = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>The page that asks for the second step. It gets the return URL as <c>returnUrl</c>.</summary>
    public string SecondStepPath { get; set; } = "/UdapAccount/SecondStep";

    /// <summary>The page where a user who must have a second step sets one up before the sign-in completes.</summary>
    public string SetupPath { get; set; } = "/UdapAccount/Security";

    /// <summary>The name an authenticator app shows for this server's accounts.</summary>
    public string Issuer { get; set; } = "UDAP";

    /// <summary>How long the user has between the password and the second step. Default 10 minutes.</summary>
    public TimeSpan PendingLifetime { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>How long the browser has to answer a passkey request. Default 5 minutes.</summary>
    public TimeSpan PasskeyCeremonyLifetime { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// The origins (scheme, host and port, such as <c>https://auth.example.org</c>) whose pages may use this
    /// server's passkeys. Empty, the default, accepts the origin the request itself arrived at; list them when
    /// the server sits behind a proxy that does not pass its public address on.
    /// </summary>
    public ISet<string> PasskeyOrigins { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    /// <summary>How many recovery codes a user gets. Default 10.</summary>
    public int RecoveryCodeCount { get; set; } = 10;

    /// <summary>The most passkeys one user may have. Default 10.</summary>
    public int MaxPasskeys { get; set; } = 10;
}
