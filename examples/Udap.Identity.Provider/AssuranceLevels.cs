#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Duende.IdentityModel;
using Duende.IdentityServer.Test;
using Microsoft.AspNetCore.Identity;

namespace Udap.Identity.Provider;

/// <summary>
/// The <c>acr</c> values this identity provider puts in an ID token: how well it knows who the user is. A user's
/// level is kept with the user as an <c>acr</c> claim and goes into the session at sign-in; IdentityServer copies
/// it from the session into every ID token. A user without one gets no <c>acr</c>.
/// </summary>
public static class AssuranceLevels
{
    /// <summary>NIST SP 800-63A identity assurance level 1: the user's identity was not proofed.</summary>
    public const string Ial1 = "http://idmanagement.gov/ns/assurance/ial/1";

    /// <summary>NIST SP 800-63A identity assurance level 2: the user's identity was proofed.</summary>
    public const string Ial2 = "http://idmanagement.gov/ns/assurance/ial/2";

    /// <summary>The level kept with a user, or null.</summary>
    public static string? Of(IEnumerable<Claim>? claims)
    {
        return claims?.FirstOrDefault(c => c.Type == JwtClaimTypes.AuthenticationContextClassReference)?.Value;
    }

    /// <summary>A level in words for the sign-in page, or null for a value that is not one of these.</summary>
    public static string? Describe(string? acr)
    {
        return acr switch
        {
            Ial2 => "Identity proofed (IAL2)",
            Ial1 => "Not proofed (IAL1)",
            _ => null
        };
    }

    /// <summary>
    /// Gives each stored test user the level its definition has. The startup seeder creates a missing test user
    /// with all its claims and leaves an existing one alone, so a database seeded before the levels were added
    /// gets them here. A failure is logged and does not stop the server.
    /// </summary>
    public static async Task EnsureForTestUsersAsync(this IServiceProvider services, IEnumerable<TestUser> testUsers)
    {
        using var scope = services.CreateScope();
        var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(AssuranceLevels));

        try
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();

            foreach (var testUser in testUsers)
            {
                var acr = Of(testUser.Claims);
                if (acr == null)
                {
                    continue;
                }

                var user = await users.FindByIdAsync(testUser.SubjectId) ?? await users.FindByNameAsync(testUser.Username);
                if (user == null)
                {
                    continue;
                }

                var stored = (await users.GetClaimsAsync(user))
                    .Where(c => c.Type == JwtClaimTypes.AuthenticationContextClassReference)
                    .ToList();

                if (stored.Count == 1 && stored[0].Value == acr)
                {
                    continue;
                }

                var result = stored.Count == 0 ? IdentityResult.Success : await users.RemoveClaimsAsync(user, stored);
                if (result.Succeeded)
                {
                    result = await users.AddClaimAsync(user, new Claim(JwtClaimTypes.AuthenticationContextClassReference, acr));
                }

                if (result.Succeeded)
                {
                    logger.LogInformation("Test user {Username} now has acr {Acr}", testUser.Username, acr);
                }
                else
                {
                    logger.LogError("Could not give test user {Username} its acr: {Errors}", testUser.Username,
                        string.Join("; ", result.Errors.Select(e => e.Description)));
                }
            }
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Could not give the test users their acr");
        }
    }
}
