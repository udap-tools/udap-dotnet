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

namespace Udap.Auth.Server.Pages.UdapAccount.ConfirmEmail;

/// <summary>Where the link in the confirmation email lands.</summary>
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
    [DataType(DataType.Password)]
    [Display(Name = "Password")]
    public string? Password { get; set; }

    /// <summary>Null until the form is sent: the page then asks for the password.</summary>
    public UdapEmailConfirmation? Outcome { get; private set; }

    /// <summary>
    /// Opening the link changes nothing, so a mail scanner that follows it confirms nothing. The page asks
    /// for the password the account was created with.
    /// </summary>
    public IActionResult OnGet() => _accounts == null ? NotFound() : Page();

    public async Task<IActionResult> OnPost()
    {
        if (_accounts == null)
        {
            return NotFound();
        }

        Outcome = await _accounts.ConfirmEmailAsync(UserId, Token, Password, HttpContext.RequestAborted);

        if (Outcome == UdapEmailConfirmation.WrongPassword)
        {
            ModelState.AddModelError(string.Empty, "That is not the password this account was created with.");
        }

        Password = null;

        return Page();
    }
}
