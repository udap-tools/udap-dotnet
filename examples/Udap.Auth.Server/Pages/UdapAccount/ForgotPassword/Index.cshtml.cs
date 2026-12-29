#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using Udap.UI.AspNetIdentity.Accounts;
using Udap.UI.Pages;

namespace Udap.Auth.Server.Pages.UdapAccount.ForgotPassword;

/// <summary>Ask for a password reset link. The answer is the same whether or not the address has an account.</summary>
[SecurityHeaders]
[AllowAnonymous]
public class Index : PageModel
{
    private readonly IUdapAccountService? _accounts;
    private readonly UdapAccountOptions _options;

    public Index(IOptions<UdapAccountOptions> options, IUdapAccountService? accounts = null)
    {
        _accounts = accounts;
        _options = options.Value;
    }

    [BindProperty]
    [Required(ErrorMessage = "Enter your email address.")]
    [Display(Name = "Email address")]
    public string? Email { get; set; }

    public bool Sent { get; private set; }

    public IActionResult OnGet()
    {
        return _accounts == null ? NotFound() : Page();
    }

    public async Task<IActionResult> OnPost()
    {
        if (_accounts == null)
        {
            return NotFound();
        }

        if (!ModelState.IsValid)
        {
            return Page();
        }

        await _accounts.RequestPasswordResetAsync(
            Email!,
            (userId, token) => _options.OriginFor(Request) + Url.Page("/UdapAccount/ResetPassword/Index", new { userId, token }),
            HttpContext.RequestAborted);

        Sent = true;
        return Page();
    }
}
