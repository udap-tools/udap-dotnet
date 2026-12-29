#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Duende.IdentityModel;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Udap.UI.Services;

namespace Udap.UI.AspNetIdentity.Security;

/// <summary>
/// A user who has given a correct password and not yet the second step. It is kept in its own short-lived
/// cookie, which is not a session: nothing but the second step pages accepts it.
/// </summary>
/// <param name="SubjectId">Who gave the password.</param>
/// <param name="RememberLogin">What the user chose on the login page.</param>
/// <param name="Methods">The <c>amr</c> values so far (<c>pwd</c>).</param>
public sealed record UdapPendingSignIn(string SubjectId, bool RememberLogin, IReadOnlyCollection<string> Methods)
{
    /// <summary>The cookie authentication scheme that holds it.</summary>
    public const string Scheme = "Udap.SecondStep";

    private const string RememberClaim = "remember";

    public static Task StartAsync(HttpContext httpContext, string subjectId, bool rememberLogin, IEnumerable<string> methods)
    {
        var claims = new List<Claim> { new(JwtClaimTypes.Subject, subjectId), new(RememberClaim, rememberLogin ? "1" : "0") };
        claims.AddRange(methods.Select(method => new Claim(JwtClaimTypes.AuthenticationMethod, method)));

        return httpContext.SignInAsync(Scheme, new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme)));
    }

    public static async Task<UdapPendingSignIn?> ReadAsync(HttpContext httpContext)
    {
        var result = await httpContext.AuthenticateAsync(Scheme);
        var subject = result.Principal?.FindFirst(JwtClaimTypes.Subject)?.Value;

        return !result.Succeeded || string.IsNullOrEmpty(subject)
            ? null
            : new UdapPendingSignIn(
                subject,
                result.Principal!.FindFirst(RememberClaim)?.Value == "1",
                result.Principal.FindAll(JwtClaimTypes.AuthenticationMethod).Select(c => c.Value).ToList());
    }

    public static Task ClearAsync(HttpContext httpContext) => httpContext.SignOutAsync(Scheme);
}

/// <summary>
/// After a correct password, sends a user who has a second step, or must set one up, to do that before any
/// session exists.
/// </summary>
public class UdapSecondStepGate : IUdapSecondStepGate
{
    private readonly IUdapAccountSecurityService _security;
    private readonly IOptionsMonitor<UdapAccountSecurityOptions> _options;

    public UdapSecondStepGate(IUdapAccountSecurityService security, IOptionsMonitor<UdapAccountSecurityOptions> options)
    {
        _security = security;
        _options = options;
    }

    public async Task<UdapInteractionResult?> AfterPasswordAsync(HttpContext httpContext, UdapUser user, bool rememberLogin, string? returnUrl)
    {
        var status = await _security.GetStatusAsync(user.SubjectId, httpContext.RequestAborted);

        if (status == null || !status.AsksForSecondStep)
        {
            return null;
        }

        await UdapPendingSignIn.StartAsync(httpContext, user.SubjectId, rememberLogin, [OidcConstants.AuthenticationMethods.Password]);

        var options = _options.CurrentValue;
        var path = status.HasSecondStep ? options.SecondStepPath : options.SetupPath;

        return UdapInteractionResult.Redirect(
            string.IsNullOrEmpty(returnUrl) ? path : QueryHelpers.AddQueryString(path, "returnUrl", returnUrl));
    }
}
