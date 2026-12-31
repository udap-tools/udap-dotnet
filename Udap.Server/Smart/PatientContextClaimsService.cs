#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Duende.IdentityServer.Services;
using Duende.IdentityServer.Validation;
using Microsoft.Extensions.Logging;

namespace Udap.Server.Smart;

/// <summary>
/// IdentityServer's claims service, plus the <c>patient</c> claim in an access token that carries a
/// patient-level scope. The resource server reads the claim to know whose data the token is for.
/// </summary>
public class PatientContextClaimsService : DefaultClaimsService
{
    private readonly IPatientContextService _patientContext;

    public PatientContextClaimsService(
        IPatientContextService patientContext,
        IProfileService profile,
        ILogger<DefaultClaimsService> logger) : base(profile, logger)
    {
        _patientContext = patientContext;
    }

    /// <inheritdoc />
    public override async Task<IReadOnlyCollection<Claim>> GetAccessTokenClaimsAsync(
        ClaimsPrincipal subject,
        ResourceValidationResult resourceResult,
        ValidatedRequest request,
        CancellationToken ct)
    {
        var claims = await base.GetAccessTokenClaimsAsync(subject, resourceResult, request, ct);

        // Whatever the profile service issued under this name did not come from the patient context: a
        // scope's user claims, or a claim an upstream identity provider sent, must not choose the patient.
        var withoutPatient = claims.Where(c => c.Type != SmartLaunchContext.Patient);

        var patient = await _patientContext.GetAsync(request, resourceResult.RawScopeValues, ct);

        return patient == null
            ? withoutPatient.ToList()
            : withoutPatient.Append(new Claim(SmartLaunchContext.Patient, patient)).ToList();
    }
}
