#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityServer.Extensions;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Services;
using Udap.UI.Services;

namespace Udap.UI.AspNetIdentity;

/// <summary>
/// IdentityServer profile service over <see cref="IUdapUserStore"/>: the claims in tokens and at the userinfo
/// endpoint are the stored claims of the signed-in user, and a user who no longer exists is not active.
/// It does for a stored user what IdentityServer's test user profile service does for a test user.
/// </summary>
public class UdapUserProfileService : IProfileService
{
    private readonly IUdapUserStore _users;

    public UdapUserProfileService(IUdapUserStore users)
    {
        _users = users;
    }

    /// <inheritdoc />
    public async Task GetProfileDataAsync(ProfileDataRequestContext context, CancellationToken ct)
    {
        if (context.RequestedClaimTypes.Any())
        {
            var user = await _users.FindBySubjectAsync(context.Subject.GetSubjectId(), ct);

            if (user != null)
            {
                context.AddRequestedClaims(user.Claims);
            }
        }
    }

    /// <inheritdoc />
    public async Task IsActiveAsync(IsActiveContext context, CancellationToken ct)
    {
        context.IsActive = await _users.FindBySubjectAsync(context.Subject.GetSubjectId(), ct) != null;
    }
}
