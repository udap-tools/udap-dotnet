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
using Udap.UI.AspNetIdentity.Accounts;
using Udap.UI.Pages;

namespace Udap.Auth.Server.Pages.UdapAccount.ResetPassword;

/// <summary>Where the link in the password reset email lands: choose a new password.</summary>
[SecurityHeaders]
[AllowAnonymous]
public class Index : PageModel
{
    private readonly IUdapAccountService? _accounts;

    public Index(IUdapAccountService? accounts = null)
    {
        _accounts = accounts;
    }

    [BindProperty(SupportsGet = true)]
    public string? UserId { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? Token { get; set; }

    [BindProperty]
    [Required(ErrorMessage = "Choose a password.")]
    [Display(Name = "New password")]
    public string? Password { get; set; }

    [BindProperty]
    [Required(ErrorMessage = "Type the password again.")]
    [Compare(nameof(Password), ErrorMessage = "The two passwords are not the same.")]
    [Display(Name = "New password again")]
    public string? ConfirmPassword { get; set; }

    public bool Done { get; private set; }

    public IActionResult OnGet()
    {
        ModelState.Clear();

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

        var result = await _accounts.ResetPasswordAsync(UserId, Token, Password!, HttpContext.RequestAborted);

        if (!result.Succeeded)
        {
            foreach (var error in result.Errors)
            {
                ModelState.AddModelError(string.Empty, error);
            }

            return Page();
        }

        Done = true;
        return Page();
    }
}
