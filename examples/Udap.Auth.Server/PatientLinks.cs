#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Udap.Server.Smart;

namespace Udap.Auth.Server;

/// <summary>
/// Ties users to their patient record at startup, from configuration:
/// <code>"SmartPatientContext": { "Users": [ { "User": "alicenewman@example.com", "Patient": "the-Patient-id" } ] }</code>
/// A list, so it can also be given as environment variables
/// (<c>SmartPatientContext__Users__0__User</c>, <c>SmartPatientContext__Users__0__Patient</c>): a user name
/// cannot be part of a variable's name.
/// A Patient id belongs to one FHIR store, so it is a deployment setting and not part of the test users.
/// A user who already has a patient keeps it: the admin tool's choice is not overwritten by a restart.
/// </summary>
public static class PatientLinks
{
    public const string UsersSection = "SmartPatientContext:Users";

    private sealed record PatientLink
    {
        public string? User { get; init; }
        public string? Patient { get; init; }
    }

    public static async Task SeedPatientLinksAsync(this IServiceProvider services, IConfiguration configuration)
    {
        var links = configuration.GetSection(UsersSection).Get<List<PatientLink>>() ?? [];

        if (links.Count == 0)
        {
            return;
        }

        await using var scope = services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
        var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(PatientLinks));

        foreach (var link in links)
        {
            var patient = link.Patient;

            if (!SmartLaunchContext.IsFhirId(patient))
            {
                logger.LogWarning("{Section}:{User} is not a FHIR id and is ignored", UsersSection, link.User);
                continue;
            }

            var user = string.IsNullOrWhiteSpace(link.User) ? null : await users.FindByNameAsync(link.User);

            if (user == null)
            {
                logger.LogWarning("{Section}:{User} names no user and is ignored", UsersSection, link.User);
                continue;
            }

            var claims = await users.GetClaimsAsync(user);

            if (claims.Any(c => c.Type == SmartLaunchContext.Patient))
            {
                continue;
            }

            var result = await users.AddClaimAsync(user, new Claim(SmartLaunchContext.Patient, patient!));

            if (!result.Succeeded)
            {
                throw new InvalidOperationException(
                    $"Could not tie {link.User} to a patient: {string.Join("; ", result.Errors.Select(e => e.Description))}");
            }
        }
    }
}
