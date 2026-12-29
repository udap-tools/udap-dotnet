#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityModel;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Udap.UI.AspNetIdentity.Security;
using Udap.UI.Pages;
using Udap.UI.Services;

namespace Udap.Auth.Server.Pages.UdapAccount.Security;

/// <summary>
/// Where a person sets up and changes the second step of their sign-in: an authenticator app (from a QR code),
/// passkeys and recovery codes. Two kinds of visitor reach it: someone signed in, and someone who gave a correct
/// password and must set a second step up before the sign-in completes. The logic is
/// <see cref="IUdapAccountSecurityService"/>; this page only decides how it looks.
/// </summary>
[SecurityHeaders]
[AllowAnonymous]
public class Index : PageModel
{
    /// <summary>A signed-in person may change these for this long after signing in; then they sign in again.</summary>
    private static readonly TimeSpan FreshFor = TimeSpan.FromMinutes(15);

    private readonly IUdapAccountSecurityService _security;
    private readonly IUdapLoginService _login;
    private readonly IUdapUserStore _users;
    private readonly TimeProvider _clock;

    public Index(IUdapAccountSecurityService security, IUdapLoginService login, IUdapUserStore users, TimeProvider clock)
    {
        _security = security;
        _login = login;
        _users = users;
        _clock = clock;
    }

    public UdapSecondStepStatus Status { get; private set; } = null!;

    /// <summary>The key and QR code, while no authenticator app is set up.</summary>
    public UdapAuthenticatorSetup? Authenticator { get; private set; }

    /// <summary>Recovery codes just created. They are shown this once.</summary>
    public IReadOnlyList<string>? NewRecoveryCodes { get; private set; }

    /// <summary>The visitor gave a password and has no session yet.</summary>
    public bool SigningIn => _pending != null;

    /// <summary>The visitor is signing in and has now proved a second step, so the sign-in can complete.</summary>
    public bool CanFinish => _pending?.Methods.Contains(OidcConstants.AuthenticationMethods.MultiFactorAuthentication) == true;

    /// <summary>False for a signed-in person whose sign-in was a while ago: they see the page and sign in again to change it.</summary>
    public bool CanChange { get; private set; }

    public string? Notice { get; private set; }

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    [BindProperty]
    public string? Code { get; set; }

    [BindProperty]
    public string? Credential { get; set; }

    [BindProperty]
    public string? PasskeyName { get; set; }

    [BindProperty]
    public string? PasskeyId { get; set; }

    public async Task<IActionResult> OnGet()
    {
        return await LoadAsync() ?? await ShowAsync();
    }

    public async Task<IActionResult> OnPostAuthenticator()
    {
        if (await LoadAsync(changing: true) is { } leave)
        {
            return leave;
        }

        return await AfterAsync(await _security.ConfirmAuthenticatorAsync(_subjectId, Code, HttpContext.RequestAborted), "Your authenticator app is set up.");
    }

    public async Task<IActionResult> OnPostRemoveAuthenticator()
    {
        if (await LoadAsync(changing: true) is { } leave)
        {
            return leave;
        }

        return await AfterAsync(await _security.RemoveAuthenticatorAsync(_subjectId, HttpContext.RequestAborted), "The authenticator app was removed.", proves: false);
    }

    public async Task<IActionResult> OnPostRecoveryCodes()
    {
        if (await LoadAsync(changing: true) is { } leave)
        {
            return leave;
        }

        NewRecoveryCodes = await _security.RegenerateRecoveryCodesAsync(_subjectId, HttpContext.RequestAborted);

        return await ShowAsync();
    }

    /// <summary>The options for the browser's "create a passkey" prompt.</summary>
    public async Task<IActionResult> OnPostPasskeyOptions()
    {
        if (await LoadAsync(changing: true) != null)
        {
            return Unauthorized();
        }

        var options = await _security.BeginPasskeyRegistrationAsync(HttpContext, _subjectId);

        return options == null ? BadRequest() : Content(options, "application/json");
    }

    public async Task<IActionResult> OnPostPasskey()
    {
        if (await LoadAsync(changing: true) is { } leave)
        {
            return leave;
        }

        var result = string.IsNullOrEmpty(Credential)
            ? UdapEnrollmentResult.Failed("The browser did not return a passkey. Try again.")
            : await _security.CompletePasskeyRegistrationAsync(HttpContext, _subjectId, Credential, PasskeyName);

        return await AfterAsync(result, "Your passkey was added.");
    }

    public async Task<IActionResult> OnPostRenamePasskey()
    {
        if (await LoadAsync(changing: true) is { } leave)
        {
            return leave;
        }

        var renamed = await _security.RenamePasskeyAsync(_subjectId, PasskeyId ?? string.Empty, PasskeyName, HttpContext.RequestAborted);

        return await AfterAsync(renamed ? new UdapEnrollmentResult(true) : UdapEnrollmentResult.Failed("Give the passkey a name."), "The passkey was renamed.", proves: false);
    }

    public async Task<IActionResult> OnPostRemovePasskey()
    {
        if (await LoadAsync(changing: true) is { } leave)
        {
            return leave;
        }

        return await AfterAsync(await _security.RemovePasskeyAsync(_subjectId, PasskeyId ?? string.Empty, HttpContext.RequestAborted), "The passkey was removed.", proves: false);
    }

    /// <summary>Completes the sign-in of someone who has just set their second step up.</summary>
    public async Task<IActionResult> OnPostFinish()
    {
        if (await LoadAsync() is { } leave)
        {
            return leave;
        }

        if (!CanFinish || await _users.FindBySubjectAsync(_subjectId, HttpContext.RequestAborted) is not { } user)
        {
            return await ShowAsync();
        }

        await UdapPendingSignIn.ClearAsync(HttpContext);

        return this.ToActionResult(await _login.SignInUserAsync(HttpContext, user, _pending!.RememberLogin, ReturnUrl, _pending.Methods));
    }

    private string _subjectId = string.Empty;
    private UdapPendingSignIn? _pending;

    /// <summary>
    /// Works out who is asking. Returns where to send the browser when this page is not for it, or null to
    /// carry on. <paramref name="changing"/>: the request changes something, which needs a recent sign-in.
    /// </summary>
    private async Task<IActionResult?> LoadAsync(bool changing = false)
    {
        if (User.Identity?.IsAuthenticated == true && User.FindFirst(JwtClaimTypes.Subject)?.Value is { Length: > 0 } subject)
        {
            _subjectId = subject;
            CanChange = long.TryParse(User.FindFirst(JwtClaimTypes.AuthenticationTime)?.Value, out var signedInAt)
                        && _clock.GetUtcNow() - DateTimeOffset.FromUnixTimeSeconds(signedInAt) <= FreshFor;
        }
        else
        {
            _pending = await UdapPendingSignIn.ReadAsync(HttpContext);

            if (_pending == null)
            {
                return RedirectToPage("/UdapAccount/Login/Index", new { returnUrl = ReturnUrl ?? Url.Page("Index") });
            }

            _subjectId = _pending.SubjectId;
            CanChange = true;
        }

        if (await _security.GetStatusAsync(_subjectId, HttpContext.RequestAborted) is not { } status)
        {
            return RedirectToPage("/UdapAccount/Login/Index", new { returnUrl = ReturnUrl });
        }

        Status = status;

        // A correct password alone opens this page only for someone with no second step yet. Once they have
        // one, it must be given (on the second step page, or here in the visit that set it up).
        if (_pending != null && status.HasSecondStep && !CanFinish)
        {
            return RedirectToPage("/UdapAccount/SecondStep/Index", new { returnUrl = ReturnUrl });
        }

        if (status.Exempt)
        {
            CanChange = false;
        }

        return changing && !CanChange ? RedirectToPage("Index", new { returnUrl = ReturnUrl }) : null;
    }

    private async Task<IActionResult> AfterAsync(UdapEnrollmentResult result, string done, bool proves = true)
    {
        if (!result.Succeeded)
        {
            ModelState.AddModelError(string.Empty, result.Error ?? "That did not work. Try again.");
        }
        else
        {
            Notice = done;
            NewRecoveryCodes = result.RecoveryCodes;

            // Setting a second step up proves it: the code came from the app, the passkey from the device.
            if (proves && _pending != null && !CanFinish)
            {
                var methods = _pending.Methods.Append(OidcConstants.AuthenticationMethods.MultiFactorAuthentication).ToList();
                await UdapPendingSignIn.StartAsync(HttpContext, _pending.SubjectId, _pending.RememberLogin, methods);
                _pending = _pending with { Methods = methods };
            }
        }

        Code = null;
        PasskeyName = null;

        return await ShowAsync();
    }

    private async Task<IActionResult> ShowAsync()
    {
        Status = await _security.GetStatusAsync(_subjectId, HttpContext.RequestAborted) ?? Status;

        if (CanChange && !Status.HasAuthenticator)
        {
            Authenticator = await _security.BeginAuthenticatorSetupAsync(_subjectId, HttpContext.RequestAborted);
        }

        return Page();
    }
}
