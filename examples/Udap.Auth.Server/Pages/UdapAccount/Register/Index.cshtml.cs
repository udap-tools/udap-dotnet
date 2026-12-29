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

namespace Udap.Auth.Server.Pages.UdapAccount.Register;

/// <summary>
/// Create an account. The answer is the same whether or not the email address already has one; the person
/// finds out from the email. The logic is <see cref="IUdapAccountService"/>.
/// </summary>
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
    public InputModel Input { get; set; } = new();

    /// <summary>The form was accepted; the page now says to look for the email.</summary>
    public bool Sent { get; private set; }

    public IActionResult OnGet()
    {
        return _accounts == null || !_options.AllowSignUp ? NotFound() : Page();
    }

    public async Task<IActionResult> OnPost()
    {
        if (_accounts == null || !_options.AllowSignUp)
        {
            return NotFound();
        }

        if (!ModelState.IsValid)
        {
            return Page();
        }

        var result = await _accounts.SignUpAsync(
            Input.Email!, Input.Password!, Input.Name,
            (userId, token) => _options.OriginFor(Request) + Url.Page("/UdapAccount/ConfirmEmail/Index", new { userId, token }),
            _options.OriginFor(Request) + Url.Page("/UdapAccount/Login/Index"),
            HttpContext.RequestAborted);

        if (!result.Succeeded)
        {
            foreach (var error in result.Errors)
            {
                ModelState.AddModelError(string.Empty, error);
            }

            return Page();
        }

        Sent = true;
        return Page();
    }

    public class InputModel
    {
        [Display(Name = "Your name")]
        [StringLength(100)]
        public string? Name { get; set; }

        [Required(ErrorMessage = "Enter your email address.")]
        [Display(Name = "Email address")]
        public string? Email { get; set; }

        [Required(ErrorMessage = "Choose a password.")]
        [Display(Name = "Password")]
        public string? Password { get; set; }

        [Required(ErrorMessage = "Type the password again.")]
        [Compare(nameof(Password), ErrorMessage = "The two passwords are not the same.")]
        [Display(Name = "Password again")]
        public string? ConfirmPassword { get; set; }
    }
}
