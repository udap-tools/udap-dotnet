#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Http;

namespace Udap.UI.Services;

/// <summary>
/// Decides what happens between a correct password and a session. A host that asks for a second step
/// (an authenticator app code, a passkey) registers one; without one a correct password signs the user in.
/// Udap.UI.AspNetIdentity's <c>AddUdapAccountSecurity</c> registers an implementation.
/// </summary>
public interface IUdapSecondStepGate
{
    /// <summary>
    /// Called by <see cref="IUdapLoginService.SignInLocalAsync"/> once the password is verified and before any
    /// session cookie is issued. Returns where to send the browser for the second step, or null to sign the
    /// user in now.
    /// </summary>
    Task<UdapInteractionResult?> AfterPasswordAsync(HttpContext httpContext, UdapUser user, bool rememberLogin, string? returnUrl);
}
