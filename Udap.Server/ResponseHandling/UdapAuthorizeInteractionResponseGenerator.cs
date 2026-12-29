#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityModel;
using Duende.IdentityServer.Configuration;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.ResponseHandling;
using Duende.IdentityServer.Services;
using Duende.IdentityServer.Validation;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Udap.Server.Configuration;
using Udap.Server.Services;

namespace Udap.Server.ResponseHandling;

/// <summary>
/// When a pushed authorization request carried a <c>udap-user-id-token</c> that this server verified, sends
/// the browser to <see cref="UserIdTokenOptions.SignInPath"/> instead of the login page, so the user is signed
/// in from that identity and is not asked for credentials again.
/// </summary>
/// <remarks>
/// The login page is still used when the client asked for it (<c>prompt=login</c> or
/// <c>prompt=select_account</c>), when the session made from the pushed identity does not satisfy the request
/// (<c>max_age</c>, an identity provider restriction), and whenever <see cref="UserIdTokenOptions.SignInUser"/>
/// is off. Consent is not affected.
/// <para>
/// A session the browser already had before the request was pushed is not used unless it was made from the
/// same identity: the app was told who the user is by the ID token, so the tokens it gets must be that user's
/// and not those of whoever was signed in at this server. Such a session is replaced by one for the pushed
/// identity. A session the user started at the login page after the push is used as it is.
/// </para>
/// </remarks>
public class UdapAuthorizeInteractionResponseGenerator : AuthorizeInteractionResponseGenerator
{
    private readonly IOptionsMonitor<UserIdTokenOptions> _userIdTokenOptions;
    private readonly TimeProvider _timeProvider;

    public UdapAuthorizeInteractionResponseGenerator(
        IdentityServerOptions options,
        TimeProvider timeProvider,
        ILogger<AuthorizeInteractionResponseGenerator> logger,
        IConsentService consent,
        IProfileService profile,
        IOptionsMonitor<UserIdTokenOptions> userIdTokenOptions)
        : base(options, timeProvider, logger, consent, profile)
    {
        _userIdTokenOptions = userIdTokenOptions;
        _timeProvider = timeProvider;
    }

    protected override async Task<InteractionResponse> ProcessLoginAsync(ValidatedAuthorizeRequest request, CancellationToken ct)
    {
        // Read before the base class runs: it removes the prompt once it has acted on it.
        var clientAskedForLogin = request.PromptModes.Contains(OidcConstants.PromptModes.Login) ||
                                  request.PromptModes.Contains(OidcConstants.PromptModes.SelectAccount);

        var response = await base.ProcessLoginAsync(request, ct);

        if (response.IsError || clientAskedForLogin)
        {
            return response;
        }

        var options = _userIdTokenOptions.CurrentValue;

        if (!options.Enabled || !options.SignInUser || string.IsNullOrEmpty(options.SignInPath))
        {
            return response;
        }

        // Only pushed parameters are trusted: the same entry on a front-channel request means nothing.
        if (request.AuthorizeRequestType != AuthorizeRequestType.AuthorizeWithPushedParameters)
        {
            return response;
        }

        var identity = DefaultPushedUserIdentityService.Read(
            request.Raw.Get(Constants.PushedAuthorization.UserIdentityParameter),
            request.ClientId ?? string.Empty,
            options,
            _timeProvider,
            Logger);

        if (identity == null)
        {
            return response;
        }

        if (request.Subject?.Identity?.IsAuthenticated == true)
        {
            // The session is of the pushed identity, or the user signed in at the login page for this request.
            // When it still does not satisfy the request (max_age, an identity provider restriction), signing
            // in from the pushed identity again would not change that, so the login page decides.
            if (IsSessionOf(request.Subject, identity) || StartedAfterThePush(request.Subject, identity))
            {
                return response;
            }

            Logger.LogInformation(
                "The browser's session is not of the user identified at the pushed authorization endpoint for client_id {ClientId}; it is not used",
                request.ClientId);

            // prompt=none: the user must not see a page, and the sign-in may need the login page.
            if (request.PromptModes.Contains(OidcConstants.PromptModes.None))
            {
                return new InteractionResponse { Error = OidcConstants.AuthorizeErrors.LoginRequired };
            }

            return new InteractionResponse { RedirectUrl = options.SignInPath };
        }

        if (!response.IsLogin)
        {
            return response;
        }

        Logger.LogInformation(
            "Signing the user in from the ID token verified at the pushed authorization endpoint for client_id {ClientId}",
            request.ClientId);

        return new InteractionResponse { RedirectUrl = options.SignInPath };
    }

    private static bool IsSessionOf(System.Security.Claims.ClaimsPrincipal subject, Validation.PushedUserIdentity identity)
    {
        return string.Equals(subject.FindFirst(JwtClaimTypes.IdentityProvider)?.Value, identity.Issuer, StringComparison.Ordinal)
               && string.Equals(subject.FindFirst(UserIdTokenOptions.SessionSubjectClaimType)?.Value, identity.Subject, StringComparison.Ordinal);
    }

    // An identity stored before this server recorded when it was pushed is treated as before: the session is used.
    private static bool StartedAfterThePush(System.Security.Claims.ClaimsPrincipal subject, Validation.PushedUserIdentity identity)
    {
        return identity.ReceivedAt is not { } receivedAt
               || (long.TryParse(subject.FindFirst(JwtClaimTypes.AuthenticationTime)?.Value, out var sessionStarted) && sessionStarted >= receivedAt);
    }
}
