#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Components.Authorization;
using Udap.Auth.Server.Admin.UI;

namespace Udap.Auth.Server.Admin.Services;

/// <summary>
/// Who the access rule let in, for the pages' header: the email the proxy vouched for. Nobody is signed in
/// when <c>AdminAccess:RequireIap</c> is off.
/// </summary>
public class CurrentAdmin : ICurrentAdmin
{
    private readonly AuthenticationStateProvider _authentication;

    public CurrentAdmin(AuthenticationStateProvider authentication)
    {
        _authentication = authentication;
    }

    public async Task<string?> GetNameAsync()
    {
        var user = (await _authentication.GetAuthenticationStateAsync()).User;

        return user.Identity?.IsAuthenticated == true ? user.Identity.Name : null;
    }
}
