#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Duende.IdentityServer;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Services;

namespace Udap.Server.Smart;

/// <summary>
/// Decides which patient an authorization is about. The authorization server decides, never the client app:
/// the resource server gives the app that patient's data and no other.
/// <para>
/// Register an implementation before <c>AddUdapServer</c> to decide another way, for example from a patient
/// the user picked while signing in.
/// </para>
/// </summary>
public interface IPatientContextResolver
{
    /// <returns>The Patient resource id, or null when the user is tied to no patient.</returns>
    Task<string?> ResolveAsync(ClaimsPrincipal subject, Duende.IdentityServer.Models.Client client, CancellationToken ct = default);
}

/// <summary>
/// The default: the patient is the signed-in user's own <c>patient</c> claim, as the host's
/// <see cref="IProfileService"/> returns it. That is the patient-app case, where the account was tied to
/// the person's record when they enrolled.
/// </summary>
public class UserClaimPatientContextResolver : IPatientContextResolver
{
    /// <summary>The caller name the profile service sees for this lookup.</summary>
    public const string ProfileCaller = "SmartPatientContext";

    private static readonly string[] RequestedClaimTypes = [SmartLaunchContext.Patient];

    private readonly IProfileService _profile;

    public UserClaimPatientContextResolver(IProfileService profile)
    {
        _profile = profile;
    }

    /// <inheritdoc />
    public async Task<string?> ResolveAsync(ClaimsPrincipal subject, Duende.IdentityServer.Models.Client client, CancellationToken ct = default)
    {
        var context = new ProfileDataRequestContext(subject, client, ProfileCaller, RequestedClaimTypes);

        await _profile.GetProfileDataAsync(context, ct);

        string? patient = null;

        foreach (var claim in context.IssuedClaims)
        {
            if (claim.Type != SmartLaunchContext.Patient)
            {
                continue;
            }

            // A user tied to two records needs a choice made at sign-in, which this resolver cannot make.
            if (patient != null && patient != claim.Value)
            {
                return null;
            }

            patient = claim.Value;
        }

        return SmartLaunchContext.IsFhirId(patient) ? patient : null;
    }
}
