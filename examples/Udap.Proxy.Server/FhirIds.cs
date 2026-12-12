#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.Proxy.Server;

public static class FhirIds
{
    /// <summary>
    /// Makes <paramref name="id"/> a valid FHIR id: every character other than A-Z, a-z, 0-9, '-' and '.'
    /// becomes '-', and the result is cut to 64 characters. Null or empty stays as it is.
    /// </summary>
    public static string? ToFhirId(string? id)
    {
        if (string.IsNullOrEmpty(id))
        {
            return id;
        }

        var chars = id.Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' ? c : '-').ToArray();
        var valid = new string(chars);

        return valid.Length > 64 ? valid[..64] : valid;
    }
}
