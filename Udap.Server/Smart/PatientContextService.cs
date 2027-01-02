#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityServer.Validation;

namespace Udap.Server.Smart;

/// <summary>
/// The patient of the token request being answered. The access token and the token response both ask here,
/// so they always name the same patient.
/// </summary>
public interface IPatientContextService
{
    /// <returns>
    /// The Patient resource id, or null when the request has no user, asks for no patient-level scope, or the
    /// user is tied to no patient.
    /// </returns>
    Task<string?> GetAsync(ValidatedRequest request, IEnumerable<string> scopes, CancellationToken ct = default);
}

/// <inheritdoc />
/// <remarks>Scoped: it remembers the answer for the request it is serving.</remarks>
public class PatientContextService : IPatientContextService
{
    private readonly IPatientContextResolver _resolver;

    private ValidatedRequest? _answeredFor;
    private string? _answer;

    public PatientContextService(IPatientContextResolver resolver)
    {
        _resolver = resolver;
    }

    /// <inheritdoc />
    public async Task<string?> GetAsync(ValidatedRequest request, IEnumerable<string> scopes, CancellationToken ct = default)
    {
        if (request.Subject == null || request.Client == null || !SmartLaunchContext.NeedsPatient(scopes))
        {
            return null;
        }

        if (ReferenceEquals(_answeredFor, request))
        {
            return _answer;
        }

        // The patient is settled when the user authorizes. A refresh keeps it, whatever the user's record says
        // by then, so the tokens of one authorization never move to another patient.
        _answer = request is ValidatedTokenRequest { RefreshToken: { } refreshToken }
            ? PatientOf(refreshToken)
            : await _resolver.ResolveAsync(request.Subject, request.Client, ct);
        _answeredFor = request;

        return _answer;
    }

    private static string? PatientOf(Duende.IdentityServer.Models.RefreshToken refreshToken)
    {
        foreach (var accessToken in refreshToken.AccessTokens.Values)
        {
            foreach (var claim in accessToken.Claims)
            {
                if (claim.Type == SmartLaunchContext.Patient)
                {
                    return claim.Value;
                }
            }
        }

        return null;
    }
}
