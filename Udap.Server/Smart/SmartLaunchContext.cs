#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.Server.Smart;

/// <summary>
/// Names from SMART App Launch for the patient an authorization is about.
/// See https://hl7.org/fhir/smart-app-launch/scopes-and-launch-context.html
/// </summary>
public static class SmartLaunchContext
{
    /// <summary>
    /// The launch context parameter in the token response, the claim in the access token, and the claim a user
    /// is stored with: the id of the Patient resource.
    /// </summary>
    public const string Patient = "patient";

    /// <summary>The scope a standalone app asks for when it needs to be told the patient.</summary>
    public const string LaunchPatientScope = "launch/patient";

    /// <summary>Scopes with this prefix grant access to one patient's data, so they need to know which.</summary>
    public const string PatientScopePrefix = "patient/";

    /// <summary>True when one of the scopes cannot be used without knowing the patient.</summary>
    public static bool NeedsPatient(IEnumerable<string> scopes)
    {
        foreach (var scope in scopes)
        {
            if (scope == LaunchPatientScope || scope.StartsWith(PatientScopePrefix, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// True for a FHIR logical id: letters, digits, '-' and '.', 1 to 64 characters. Anything else is not a
    /// patient id, and must not travel on as a token claim or a header.
    /// </summary>
    public static bool IsFhirId(string? value)
    {
        if (value is not { Length: >= 1 and <= 64 })
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c != '-' && c != '.')
            {
                return false;
            }
        }

        return true;
    }
}
