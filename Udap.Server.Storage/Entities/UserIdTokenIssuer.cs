#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.Server.Storage.Entities;

/// <summary>
/// An identity service whose ID tokens the authorization server accepts in a <c>udap-user-id-token</c>
/// Authorization Extension Object.
/// </summary>
public class UserIdTokenIssuer
{
    public int Id { get; set; }

    /// <summary>
    /// The issuer, exactly as it appears in the ID token's <c>iss</c> and in the service's OpenID Connect
    /// discovery document.
    /// </summary>
    public string Issuer { get; set; } = default!;

    /// <summary>A name for logs and administration.</summary>
    public string? Name { get; set; }

    /// <summary>
    /// Where the service publishes its signing keys (a JSON Web Key Set). Null reads the location from the
    /// service's OpenID Connect discovery document.
    /// </summary>
    public string? JwksUri { get; set; }

    /// <summary>
    /// The <c>aud</c> values accepted from this issuer, separated by spaces: the client identifiers the identity
    /// service issued to the apps allowed to present its tokens. Empty accepts any audience.
    /// </summary>
    public string? Audiences { get; set; }

    /// <summary>
    /// The <c>acr</c> values accepted from this issuer, separated by spaces. Empty accepts any token, including
    /// one with no <c>acr</c>.
    /// </summary>
    public string? AuthenticationContextClasses { get; set; }

    /// <summary>Tokens from a disabled issuer are refused.</summary>
    public bool Enabled { get; set; }

    /// <summary><see cref="Audiences"/> as a list.</summary>
    public List<string> GetAudiences() => Split(Audiences);

    /// <summary><see cref="AuthenticationContextClasses"/> as a list.</summary>
    public List<string> GetAuthenticationContextClasses() => Split(AuthenticationContextClasses);

    private static List<string> Split(string? values)
    {
        return (values ?? string.Empty)
            .Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Distinct(StringComparer.Ordinal)
            .ToList();
    }
}
