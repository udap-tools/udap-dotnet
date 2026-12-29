#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;

namespace Udap.Auth.Server.Admin.Security;

/// <summary>
/// The one authorization rule of the admin tool, applied to every page, the Blazor hub and static files.
/// </summary>
public static class AdminAccessPolicy
{
    public const string Name = "AdminAccess";

    /// <summary>
    /// With IAP required: an identity the IAP handler authenticated whose email is in the allowed list.
    /// Without: anyone (startup only lets that configuration through in Development or by explicit opt-in).
    /// </summary>
    public static AuthorizationPolicy Build(AdminAccessOptions options)
    {
        if (!options.RequireIap)
        {
            return new AuthorizationPolicyBuilder().RequireAssertion(_ => true).Build();
        }

        return new AuthorizationPolicyBuilder(IapDefaults.AuthenticationScheme)
            .RequireAuthenticatedUser()
            .RequireAssertion(context => IsAllowed(context.User, options))
            .Build();
    }

    public static bool IsAllowed(ClaimsPrincipal user, AdminAccessOptions options)
    {
        var identity = user.Identities.FirstOrDefault(i =>
            i.IsAuthenticated && i.AuthenticationType == IapDefaults.AuthenticationScheme);

        var email = identity?.FindFirst(ClaimTypes.Email)?.Value.Trim();

        if (string.IsNullOrEmpty(email))
        {
            return false;
        }

        return options.AllowedEmails.Any(allowed =>
            !string.IsNullOrWhiteSpace(allowed) &&
            string.Equals(allowed.Trim(), email, StringComparison.OrdinalIgnoreCase));
    }
}
