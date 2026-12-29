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
using Udap.UI.AspNetIdentity.Security;
using Udap.UI.Pages;
using Udap.UI.Services;

namespace Udap.Auth.Server.Pages.UdapAccount.SecondStep;

/// <summary>
/// The second step of signing in, after a correct password: a code from the authenticator app, a passkey, or a
/// recovery code. The person has no session until this page accepts one of them. The logic is
/// <see cref="IUdapAccountSecurityService"/>; this page only decides how it looks.
/// </summary>
[SecurityHeaders]
[AllowAnonymous]
public class Index : PageModel
{
    private readonly IUdapAccountSecurityService _security;
    private readonly IUdapLoginService _login;
    private readonly IUdapUserStore _users;

    public Index(IUdapAccountSecurityService security, IUdapLoginService login, IUdapUserStore users)
    {
        _security = security;
        _login = login;
        _users = users;
    }

    public UdapSecondStepStatus Status { get; private set; } = null!;

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    [BindProperty]
    public string? Code { get; set; }

    [BindProperty]
    public string? RecoveryCode { get; set; }

    [BindProperty]
    public string? Credential { get; set; }

    public async Task<IActionResult> OnGet()
    {
        return await LoadAsync() ?? Page();
    }

    public async Task<IActionResult> OnPostCode()
    {
        if (await LoadAsync() is { } leave)
        {
            return leave;
        }

        return await FinishAsync(
            await _security.VerifyAuthenticatorCodeAsync(_pending!.SubjectId, Code, HttpContext.RequestAborted),
            "That code is not right. Enter the newest code from your authenticator app.");
    }

    public async Task<IActionResult> OnPostRecovery()
    {
        if (await LoadAsync() is { } leave)
        {
            return leave;
        }

        return await FinishAsync(
            await _security.RedeemRecoveryCodeAsync(_pending!.SubjectId, RecoveryCode, HttpContext.RequestAborted),
            "That recovery code is not right, or was used already.");
    }

    /// <summary>The options for the browser's passkey prompt, limited to this person's passkeys.</summary>
    public async Task<IActionResult> OnPostPasskeyOptions()
    {
        if (await LoadAsync() != null)
        {
            return Unauthorized();
        }

        return Content(await _security.BeginPasskeySignInAsync(HttpContext, _pending!.SubjectId), "application/json");
    }

    public async Task<IActionResult> OnPostPasskey()
    {
        if (await LoadAsync() is { } leave)
        {
            return leave;
        }

        var signIn = string.IsNullOrEmpty(Credential)
            ? null
            : await _security.CompletePasskeySignInAsync(HttpContext, Credential, _pending!.SubjectId);

        return await FinishAsync(
            signIn == null ? UdapSecondStepResult.Failed : new UdapSecondStepResult(true, false, signIn.Methods),
            "That passkey was not accepted. Try again, or use another way below.");
    }

    private UdapPendingSignIn? _pending;

    /// <summary>Returns where to send the browser when this page is not for it, or null to carry on.</summary>
    private async Task<IActionResult?> LoadAsync()
    {
        _pending = await UdapPendingSignIn.ReadAsync(HttpContext);

        if (_pending == null || await _security.GetStatusAsync(_pending.SubjectId, HttpContext.RequestAborted) is not { } status)
        {
            // No password was given, or it was too long ago.
            return RedirectToPage("/UdapAccount/Login/Index", new { returnUrl = ReturnUrl });
        }

        Status = status;

        // Nothing to ask for yet: the person sets a second step up first.
        return status.HasSecondStep ? null : RedirectToPage("/UdapAccount/Security/Index", new { returnUrl = ReturnUrl });
    }

    private async Task<IActionResult> FinishAsync(UdapSecondStepResult result, string error)
    {
        if (result.Succeeded && await _users.FindBySubjectAsync(_pending!.SubjectId, HttpContext.RequestAborted) is { } user)
        {
            await UdapPendingSignIn.ClearAsync(HttpContext);

            return this.ToActionResult(await _login.SignInUserAsync(
                HttpContext, user, _pending.RememberLogin, ReturnUrl, _pending.Methods.Concat(result.Methods).ToList()));
        }

        if (result.LockedOut)
        {
            await UdapPendingSignIn.ClearAsync(HttpContext);
            error = "Too many wrong attempts. This account is locked for a few minutes; then sign in again.";
        }

        ModelState.AddModelError(string.Empty, error);
        Code = null;
        RecoveryCode = null;

        return Page();
    }
}
