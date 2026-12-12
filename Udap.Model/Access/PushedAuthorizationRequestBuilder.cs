#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Duende.IdentityModel;
using Duende.IdentityModel.Client;
using Microsoft.IdentityModel.Tokens;
using Udap.Model.Statement;
using Udap.Util.Extensions;

namespace Udap.Model.Access;

/// <summary>
/// Builds a Pushed Authorization Request (RFC 9126) for a UDAP client: the authorization request parameters
/// go in the form body, and the client authenticates with a signed Authentication Token exactly as it does at
/// the token endpoint. Authorization Extension Objects ride in that token's <c>extensions</c> claim.
/// </summary>
/// <remarks>
/// Follows the "PAR without JAR" form of the "UDAP JWT-Based Pushed Authorization Requests" working paper
/// (2026-12-07). The paper is a draft.
/// </remarks>
public class PushedAuthorizationRequestBuilder
{
    private readonly List<Claim> _claims;
    private readonly string _pushedAuthorizationRequestEndpoint;
    private readonly string _clientId;
    private readonly DateTime _now;
    private readonly List<X509Certificate2> _certificates;
    private readonly Dictionary<string, object> _extensions = [];
    private readonly Parameters _parameters = [];
    private string? _audience;
    private string _responseType = OidcConstants.ResponseTypes.Code;
    private string? _scope;
    private string? _redirectUri;
    private string? _state;
    private string? _nonce;
    private string? _codeChallenge;
    private string? _codeChallengeMethod;

    private PushedAuthorizationRequestBuilder(string clientId, string pushedAuthorizationRequestEndpoint, List<X509Certificate2> certificates)
    {
        _now = DateTime.UtcNow;
        _clientId = clientId ?? throw new ArgumentNullException(nameof(clientId));
        _pushedAuthorizationRequestEndpoint = pushedAuthorizationRequestEndpoint ?? throw new ArgumentNullException(nameof(pushedAuthorizationRequestEndpoint));
        _certificates = certificates;

        _claims =
        [
            new Claim(JwtClaimTypes.IssuedAt, EpochTime.GetIntDate(_now).ToString(), ClaimValueTypes.Integer),
            new Claim(JwtClaimTypes.JwtId, CryptoRandom.CreateUniqueId()),
            new Claim(JwtClaimTypes.Subject, _clientId)
        ];
    }

    public static PushedAuthorizationRequestBuilder Create(string clientId, string pushedAuthorizationRequestEndpoint, X509Certificate2 certificate)
    {
        return new PushedAuthorizationRequestBuilder(clientId, pushedAuthorizationRequestEndpoint, [certificate]);
    }

    /// <summary>
    /// Create a builder with an ordered certificate chain where the first certificate is the end entity certificate.
    /// </summary>
    public static PushedAuthorizationRequestBuilder Create(string clientId, string pushedAuthorizationRequestEndpoint, List<X509Certificate2> certificates)
    {
        return new PushedAuthorizationRequestBuilder(clientId, pushedAuthorizationRequestEndpoint, certificates);
    }

    /// <summary>
    /// The <c>aud</c> of the Authentication Token. Defaults to the PAR endpoint URL. The working paper has the
    /// server accept its base URL, its token endpoint URL or its PAR endpoint URL.
    /// </summary>
    public PushedAuthorizationRequestBuilder WithAudience(string audience)
    {
        _audience = audience;
        return this;
    }

    public PushedAuthorizationRequestBuilder WithResponseType(string responseType)
    {
        _responseType = responseType;
        return this;
    }

    public PushedAuthorizationRequestBuilder WithScope(string? scope)
    {
        _scope = scope;
        return this;
    }

    public PushedAuthorizationRequestBuilder WithRedirectUri(string? redirectUri)
    {
        _redirectUri = redirectUri;
        return this;
    }

    public PushedAuthorizationRequestBuilder WithState(string? state)
    {
        _state = state;
        return this;
    }

    public PushedAuthorizationRequestBuilder WithNonce(string? nonce)
    {
        _nonce = nonce;
        return this;
    }

    /// <summary>
    /// PKCE (RFC 7636) code challenge.
    /// </summary>
    public PushedAuthorizationRequestBuilder WithCodeChallenge(string? codeChallenge, string? codeChallengeMethod = OidcConstants.CodeChallengeMethods.Sha256)
    {
        _codeChallenge = codeChallenge;
        _codeChallengeMethod = codeChallenge == null ? null : codeChallengeMethod;
        return this;
    }

    /// <summary>
    /// Any other authorization request parameter, e.g. <c>idp</c> for Tiered OAuth.
    /// </summary>
    public PushedAuthorizationRequestBuilder WithParameter(string name, string value)
    {
        _parameters.Add(name, value);
        return this;
    }

    /// <summary>
    /// Add a claim to the Authentication Token.
    /// </summary>
    public PushedAuthorizationRequestBuilder WithClaim(Claim claim)
    {
        _claims.Add(claim);
        return this;
    }

    /// <summary>
    /// Add an Authorization Extension Object to the Authentication Token's <c>extensions</c> claim.
    /// After a pushed request the token request must not repeat it.
    /// </summary>
    public PushedAuthorizationRequestBuilder WithExtension<T>(string key, T value) where T : class
    {
        _extensions[key] = JsonSerializer.Deserialize<JsonElement>(JsonSerializer.Serialize(value));
        return this;
    }

    /// <summary>
    /// Build the request. Send it with <c>HttpClient.PushAuthorizationAsync</c> (Duende.IdentityModel), then
    /// send the returned <c>request_uri</c> and the <c>client_id</c> to the authorization endpoint.
    /// </summary>
    public PushedAuthorizationRequest Build(string? algorithm = UdapConstants.SupportedAlgorithm.RS256)
    {
        var request = new PushedAuthorizationRequest
        {
            Address = _pushedAuthorizationRequestEndpoint,
            ClientId = _clientId,
            ClientCredentialStyle = ClientCredentialStyle.PostBody,
            ClientAssertion = new ClientAssertion
            {
                Type = OidcConstants.ClientAssertionTypes.JwtBearer,
                Value = BuildClientAssertion(algorithm)
            },
            ResponseType = _responseType,
            Scope = _scope,
            RedirectUri = _redirectUri,
            State = _state,
            Nonce = _nonce,
            CodeChallenge = _codeChallenge,
            CodeChallengeMethod = _codeChallengeMethod
        };

        foreach (var parameter in _parameters)
        {
            request.Parameters.Add(parameter.Key, parameter.Value);
        }

        request.Parameters.Add(UdapConstants.TokenRequest.Udap, UdapConstants.UdapVersionsSupportedValue);

        return request;
    }

    private string BuildClientAssertion(string? algorithm)
    {
        var jwtPayload = new JwtPayLoadExtension(
            _clientId,
            _audience ?? _pushedAuthorizationRequestEndpoint,
            _claims,
            _now,
            _now.AddMinutes(5)
        );

        if (_extensions.Count != 0)
        {
            var payload = jwtPayload as Dictionary<string, object>;
            payload.Add(UdapConstants.JwtClaimTypes.Extensions, _extensions);
        }

        var builder = SignedSoftwareStatementBuilder<JwtPayLoadExtension>.Create(_certificates, jwtPayload);

        return algorithm != null && algorithm.IsECDSA()
            ? builder.BuildECDSA(algorithm)
            : builder.Build(algorithm);
    }
}
