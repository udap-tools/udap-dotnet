#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.Auth.Server.Admin.UI.ViewModel
{
    /// <summary>
    /// An identity service whose ID tokens the authorization server accepts in a udap-user-id-token
    /// Authorization Extension Object.
    /// </summary>
    public class TrustedIdentityService
    {
        public int Id { get; set; }

        /// <summary>Exactly the <c>iss</c> of the service's ID tokens.</summary>
        public string Issuer { get; set; } = string.Empty;

        public string? Name { get; set; }

        /// <summary>Where the service publishes its keys. Empty reads it from the service's discovery document.</summary>
        public string? JwksUri { get; set; }

        /// <summary>Accepted <c>aud</c> values, separated by spaces or new lines. Empty accepts any audience.</summary>
        public string? Audiences { get; set; }

        /// <summary>
        /// Accepted <c>acr</c> values, separated by spaces or new lines. Empty accepts a token at any assurance
        /// level, including one that names none.
        /// </summary>
        public string? AuthenticationContextClasses { get; set; }

        public bool Enabled { get; set; } = true;

        public TrustedIdentityService Copy() => (TrustedIdentityService)MemberwiseClone();

        /// <summary>
        /// Why the entry cannot be saved, or null when it can. The issuer is kept exactly as typed apart from
        /// surrounding white space: the server compares it to the token's <c>iss</c> character for character.
        /// </summary>
        public string? Validate()
        {
            var issuer = Issuer?.Trim();

            if (string.IsNullOrEmpty(issuer))
            {
                return "Issuer is required.";
            }

            if (issuer.Length > 400)
            {
                return "Issuer is longer than 400 characters.";
            }

            if (!Uri.TryCreate(issuer, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            {
                return "Issuer must be an https URL, exactly as it appears in the ID token's iss.";
            }

            if (!string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
            {
                return "Issuer must not have a query or a fragment.";
            }

            var jwksUri = JwksUri?.Trim();

            if (!string.IsNullOrEmpty(jwksUri))
            {
                if (jwksUri.Length > 2000)
                {
                    return "JWKS URI is longer than 2000 characters.";
                }

                if (!Uri.TryCreate(jwksUri, UriKind.Absolute, out var jwks) || jwks.Scheme != Uri.UriSchemeHttps)
                {
                    return "JWKS URI must be an https URL.";
                }
            }

            if (Name?.Trim().Length > 200)
            {
                return "Name is longer than 200 characters.";
            }

            if (NormalizedAudiences()?.Length > 4000)
            {
                return "Audiences are longer than 4000 characters in total.";
            }

            if (NormalizedAuthenticationContextClasses()?.Length > 4000)
            {
                return "Required assurance levels are longer than 4000 characters in total.";
            }

            return null;
        }

        /// <summary>
        /// The acr values separated by single spaces, or null when there are none. Only white space separates
        /// them: the server compares each to the token's <c>acr</c> character for character.
        /// </summary>
        public string? NormalizedAuthenticationContextClasses()
        {
            var values = (AuthenticationContextClasses ?? string.Empty)
                .Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
                .Distinct(StringComparer.Ordinal)
                .ToList();

            return values.Count == 0 ? null : string.Join(' ', values);
        }

        /// <summary>The audiences separated by single spaces, or null when there are none.</summary>
        public string? NormalizedAudiences()
        {
            var audiences = (Audiences ?? string.Empty)
                .Split([' ', '\t', '\r', '\n', ','], StringSplitOptions.RemoveEmptyEntries)
                .Distinct(StringComparer.Ordinal)
                .ToList();

            return audiences.Count == 0 ? null : string.Join(' ', audiences);
        }
    }
}
