#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityServer.Configuration;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.ResponseHandling;
using Duende.IdentityServer.Services;
using Duende.IdentityServer.Stores;
using Duende.IdentityServer.Validation;
using Microsoft.Extensions.Logging;

namespace Udap.Server.ResponseHandling;

/// <summary>
/// Copies the Authorization Extension Objects that were validated at the pushed authorization endpoint onto
/// the authorization code, so the token endpoint can apply them without the client sending them again.
/// </summary>
public class UdapAuthorizeResponseGenerator : AuthorizeResponseGenerator
{
    public UdapAuthorizeResponseGenerator(
        IdentityServerOptions options,
        TimeProvider timeProvider,
        ITokenService tokenService,
        IKeyMaterialService keyMaterialService,
        IAuthorizationCodeStore authorizationCodeStore,
        ILogger<AuthorizeResponseGenerator> logger,
        IEventService events)
        : base(options, timeProvider, tokenService, keyMaterialService, authorizationCodeStore, logger, events)
    {
    }

    protected override async Task<AuthorizationCode> CreateCodeAsync(ValidatedAuthorizeRequest request, CancellationToken ct)
    {
        var code = await base.CreateCodeAsync(request, ct);

        // Only pushed parameters are trusted: the same entry on a front-channel request means nothing.
        if (request.AuthorizeRequestType == AuthorizeRequestType.AuthorizeWithPushedParameters)
        {
            var extensions = request.Raw.Get(Constants.PushedAuthorization.ExtensionsParameter);

            if (extensions != null)
            {
                code.Properties[Constants.PushedAuthorization.ExtensionsParameter] = extensions;
            }
        }

        return code;
    }
}
