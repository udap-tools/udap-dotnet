#region (c) 2022 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

// Many of these constants originate from Duende.IdentityServer
// Most are to facilitate Unit/Integration tests because they are internal to Duende.IdentityServer

// Copyright (c) Duende Software. All rights reserved.
// See LICENSE in the project root for license information.

namespace Udap.Server
{
    internal static class Constants
    {
        public static class EndpointNames
        {
            public const string Discovery = "Discovery";
        }

        public static class ProtocolRoutePaths
        {
            public const string ConnectPathPrefix = "connect";

            public const string Authorize = ConnectPathPrefix + "/authorize";
            public const string DiscoveryConfiguration = ".well-known/udap";
            public const string Register = ConnectPathPrefix + "/register";
            public const string Token = ConnectPathPrefix + "/token";
            public const string PushedAuthorization = ConnectPathPrefix + "/par";
        }

        public static class PushedAuthorization
        {
            /// <summary>
            /// Entry the server adds to the stored pushed parameters, and then to the authorization code's
            /// properties: the JSON of the Authorization Extension Objects validated at the PAR endpoint.
            /// </summary>
            public const string ExtensionsParameter = "udap_pushed_extensions";

            /// <summary>
            /// Entry the server adds to the stored pushed parameters when it has verified the ID token of a
            /// <c>udap-user-id-token</c> extension object: the JSON of a <c>PushedUserIdentity</c>.
            /// </summary>
            public const string UserIdentityParameter = "udap_pushed_user_identity";

            /// <summary>Prefix of the request_uri values the PAR endpoint issues (RFC 9126).</summary>
            public const string RequestUriPrefix = "urn:ietf:params:oauth:request_uri:";
        }

        public static class TieredOAuthConstants
        {
            public const string ClientRandomState = "client_random_state";
            public const string ResourceHolderRandomState = "resource_holder_random_state";
        }

        public static class EndpointAuthenticationMethods
        {
            public const string UdapPkiJwt = "udap_pki_jwt";
        }

        public static class TokenErrors
        {
            public const string MissingSecurityToken = "Missing security token";
        }

        public static class UIConstants
        {
            // the limit after which old messages are purged
            public const int CookieMessageThreshold = 2;

            public static class DefaultRoutePathParams
            {
                public const string Error = "errorId";
                public const string Login = "returnUrl";
                public const string Consent = "returnUrl";
                public const string Logout = "logoutId";
                public const string EndSessionCallback = "endSessionId";
                public const string Custom = "returnUrl";
                public const string UserCode = "userCode";
            }

            public static class DefaultRoutePaths
            {
                public const string Login = "/account/login";
                public const string Logout = "/account/logout";
                public const string Consent = "/consent";
                public const string Error = "/home/error";
                public const string DeviceVerification = "/device";
            }
        }

        public const string IdentityServerName = "Udap.Authorizaton.Server";
        public const string IdentityServerAuthenticationType = IdentityServerName;
    }
}
