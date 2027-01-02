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
    /// A person who signs in at the authorization server, and the patient record the account is tied to.
    /// </summary>
    public class AuthUser
    {
        /// <summary>The subject (<c>sub</c>) of the user's tokens.</summary>
        public string Id { get; set; } = string.Empty;

        public string? UserName { get; set; }

        /// <summary>The user's <c>name</c> claim.</summary>
        public string? Name { get; set; }

        public string? Email { get; set; }

        public bool HasPassword { get; set; }

        /// <summary>How many external providers the user can sign in through.</summary>
        public int ExternalLogins { get; set; }

        /// <summary>
        /// The id of the Patient resource the account is tied to, or null. It goes into the user's access
        /// tokens that carry a patient scope.
        /// </summary>
        public string? Patient { get; set; }

        /// <summary>
        /// What to store for a typed patient id: trimmed, and null when nothing was typed, which clears the link.
        /// </summary>
        public static string? NormalizePatient(string? patient) =>
            string.IsNullOrWhiteSpace(patient) ? null : patient.Trim();

        /// <summary>
        /// Why the typed patient id cannot be saved, or null when it can. Empty is valid: it clears the link.
        /// A FHIR id is letters, digits, '-' and '.', 1 to 64 characters.
        /// </summary>
        public static string? ValidatePatient(string? patient)
        {
            var id = NormalizePatient(patient);

            if (id == null)
            {
                return null;
            }

            if (id.Length > 64)
            {
                return "A Patient id is at most 64 characters.";
            }

            foreach (var c in id)
            {
                if (!char.IsAsciiLetterOrDigit(c) && c != '-' && c != '.')
                {
                    return id.Contains('/')
                        ? "Enter the id alone, without \"Patient/\" or the server's address."
                        : "A Patient id has only letters, digits, '-' and '.'.";
                }
            }

            return null;
        }
    }
}
