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
using Duende.IdentityServer;
using Duende.IdentityServer.Configuration;
using Duende.IdentityServer.Events;
using Duende.IdentityServer.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Udap.Server.Configuration;
using Udap.Server.Services;
using Udap.Server.Validation;
using Udap.UI.Pages;

namespace Udap.UI.Services;

public interface IUdapUserIdTokenLoginService
{
    /// <summary>
    /// Signs the user in from the identity this server verified at the PAR endpoint (the
    /// <c>udap-user-id-token</c> Authorization Extension Object) and returns to the authorization request.
    /// When there is no such identity, or no local user for it, the browser goes to the login page instead.
    /// </summary>
    /// <param name="httpContext">The current request.</param>
    /// <param name="returnUrl">The authorization request to return to, as the authorization endpoint sent it.</param>
    Task<UdapInteractionResult> SignInAsync(HttpContext httpContext, string? returnUrl);
}

public class UdapUserIdTokenLoginService : IUdapUserIdTokenLoginService
{
    private readonly IIdentityServerInteractionService _interaction;
    private readonly IPushedUserIdentityService _pushedIdentities;
    private readonly IEventService _events;
    private readonly IUdapUserStore _users;
    private readonly IdentityServerOptions _identityServerOptions;
    private readonly IOptionsMonitor<UserIdTokenOptions> _options;
    private readonly ILogger<UdapUserIdTokenLoginService> _logger;

    public UdapUserIdTokenLoginService(
        IIdentityServerInteractionService interaction,
        IPushedUserIdentityService pushedIdentities,
        IEventService events,
        IUdapUserStore users,
        IdentityServerOptions identityServerOptions,
        IOptionsMonitor<UserIdTokenOptions> options,
        ILogger<UdapUserIdTokenLoginService> logger)
    {
        _interaction = interaction;
        _pushedIdentities = pushedIdentities;
        _events = events;
        _users = users;
        _identityServerOptions = identityServerOptions;
        _options = options;
        _logger = logger;
    }

    public async Task<UdapInteractionResult> SignInAsync(HttpContext httpContext, string? returnUrl)
    {
        var ct = httpContext.RequestAborted;

        // Not an authorization request of this server: the URL is not trusted, so it is not followed.
        var context = await _interaction.GetAuthorizationContextAsync(returnUrl, ct);
        if (context == null || string.IsNullOrEmpty(returnUrl) || !UdapReturnUrl.IsLocalUrl(returnUrl))
        {
            return UdapInteractionResult.Redirect("~/");
        }

        var options = _options.CurrentValue;
        if (!options.Enabled || !options.SignInUser)
        {
            return LoginPage(returnUrl);
        }

        var clientId = context.Client.ClientId;

        // The authorization context holds the pushed parameters, which do not include the request_uri itself;
        // it is on the return URL. The identity is then read from the server's pushed request store.
        var requestUri = RequestUriOf(returnUrl);
        var identity = await _pushedIdentities.FindAsync(clientId, requestUri, ct);

        if (identity == null)
        {
            return LoginPage(returnUrl);
        }

        // Local accounts are linked on the issuer and the subject the issuer gave the user.
        var user = await _users.FindByExternalProviderAsync(identity.Issuer, identity.Subject, ct);

        if (user == null)
        {
            if (!options.AutoProvisionUsers)
            {
                _logger.LogInformation(
                    "No local user is linked to the identity {Issuer} verified for client_id {ClientId}; showing the login page",
                    identity.Issuer, clientId);

                return LoginPage(returnUrl);
            }

            user = await _users.AutoProvisionAsync(identity.Issuer, identity.Subject, NameClaimsOf(identity), ct);
        }

        // A user provisioned before the token's name was kept has only a generated user name: show the name the
        // identity service gives now.
        var hasName = user.Claims.Any(c => c.Type == JwtClaimTypes.Name && !string.IsNullOrWhiteSpace(c.Value));

        var identityServerUser = new IdentityServerUser(user.SubjectId)
        {
            DisplayName = hasName ? user.Username : DisplayNameOf(identity) ?? user.Username,
            IdentityProvider = identity.Issuer,
            // When the user authenticated at the identity service, not when this server read the token: this is
            // what max_age is checked against and what this server's own ID token gives as auth_time.
            AuthenticationTime = AuthenticationTimeOf(identity, (httpContext.RequestServices.GetService(typeof(TimeProvider)) as TimeProvider ?? TimeProvider.System).GetUtcNow()),
            // Marks the session as this identity's, so a later request that pushes the same identity uses it.
            AdditionalClaims = { new Claim(UserIdTokenOptions.SessionSubjectClaimType, identity.Subject) }
        };

        await httpContext.SignInAsync(identityServerUser, new AuthenticationProperties());

        await _events.RaiseAsync(
            new UserLoginSuccessEvent(identity.Issuer, identity.Subject, user.SubjectId, user.Username, true, clientId), ct);

        return context.IsNativeClient()
            ? UdapInteractionResult.NativeClientRedirect(returnUrl)
            : UdapInteractionResult.Redirect(returnUrl);
    }

    // Without auth_time the token still says the user had authenticated by the time it was issued.
    private static DateTime AuthenticationTimeOf(PushedUserIdentity identity, DateTimeOffset now)
    {
        var seconds = identity.AuthenticationTime ?? identity.IssuedAt;
        var authenticated = seconds is { } value ? DateTimeOffset.FromUnixTimeSeconds(value) : now;

        return (authenticated > now ? now : authenticated).UtcDateTime;
    }

    private static string? DisplayNameOf(PushedUserIdentity identity)
    {
        if (!string.IsNullOrWhiteSpace(identity.Name))
        {
            return identity.Name;
        }

        var name = string.Join(' ', new[] { identity.GivenName, identity.FamilyName }.Where(n => !string.IsNullOrWhiteSpace(n)));

        return name.Length == 0 ? null : name;
    }

    private static List<Claim> NameClaimsOf(PushedUserIdentity identity)
    {
        var claims = new List<Claim>();

        if (DisplayNameOf(identity) is { } name)
        {
            claims.Add(new Claim(JwtClaimTypes.Name, name));
        }

        if (!string.IsNullOrWhiteSpace(identity.GivenName))
        {
            claims.Add(new Claim(JwtClaimTypes.GivenName, identity.GivenName));
        }

        if (!string.IsNullOrWhiteSpace(identity.FamilyName))
        {
            claims.Add(new Claim(JwtClaimTypes.FamilyName, identity.FamilyName));
        }

        return claims;
    }

    private static string? RequestUriOf(string returnUrl)
    {
        var queryStart = returnUrl.IndexOf('?');

        if (queryStart < 0)
        {
            return null;
        }

        return QueryHelpers.ParseQuery(returnUrl[queryStart..])
            .TryGetValue(OidcConstants.AuthorizeRequest.RequestUri, out var values)
            ? values.FirstOrDefault()
            : null;
    }

    private UdapInteractionResult LoginPage(string returnUrl)
    {
        var interaction = _identityServerOptions.UserInteraction;

        return UdapInteractionResult.Redirect(
            QueryHelpers.AddQueryString(interaction.LoginUrl ?? "/Account/Login", interaction.LoginReturnUrlParameter ?? "ReturnUrl", returnUrl));
    }
}
