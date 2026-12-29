#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Udap.UI.Services;

namespace Udap.UI.Pages.UdapAccount.UserIdToken;

/// <summary>
/// Where the authorization endpoint sends the browser, instead of the login page, when the pushed
/// authorization request carried a verified <c>udap-user-id-token</c>. It shows nothing: it signs the user in
/// and returns to the authorization request.
/// </summary>
[AllowAnonymous]
[SecurityHeaders]
public class Index : PageModel
{
    private readonly IServiceProvider _services;

    public Index(IServiceProvider services)
    {
        // the sign-in logic lives in IUdapUserIdTokenLoginService; plug in your own identity store by registering an IUdapUserStore
        _services = services;
    }

    public async Task<IActionResult> OnGet(string? returnUrl)
    {
        var result = await _services.GetUdapUserIdTokenLoginService().SignInAsync(HttpContext, returnUrl);
        return this.ToActionResult(result);
    }
}
