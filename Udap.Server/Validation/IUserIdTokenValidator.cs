#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json.Serialization;
using Udap.Model.UdapAuthenticationExtensions;

namespace Udap.Server.Validation;

/// <summary>
/// Verifies the ID token of a <c>udap-user-id-token</c> Authorization Extension Object.
/// <see cref="Default.DefaultUserIdTokenValidator"/> is registered unless the host registers its own.
/// </summary>
public interface IUserIdTokenValidator
{
    Task<UserIdTokenValidationResult> ValidateAsync(UserIdTokenValidationContext context, CancellationToken ct = default);
}

/// <summary>What is known about the request that carries the ID token.</summary>
public class UserIdTokenValidationContext
{
    /// <summary>The extension object as the client sent it.</summary>
    public required UdapUserIdTokenAuthorizationExtension Extension { get; set; }

    /// <summary>The client that authenticated at the PAR endpoint.</summary>
    public required string ClientId { get; set; }

    /// <summary>The client's community id, when known.</summary>
    public string? CommunityId { get; set; }

    /// <summary>The SAN URI the client registered with, when known.</summary>
    public string? SanUri { get; set; }
}

/// <summary>The outcome of verifying an ID token.</summary>
public class UserIdTokenValidationResult
{
    public bool IsValid { get; set; }

    /// <summary>Why the token was refused. Safe to return to the client: it names no user.</summary>
    public string? ErrorDescription { get; set; }

    /// <summary>The verified identity, when <see cref="IsValid"/>.</summary>
    public PushedUserIdentity? Identity { get; set; }

    public static UserIdTokenValidationResult Success(PushedUserIdentity identity) => new() { IsValid = true, Identity = identity };

    public static UserIdTokenValidationResult Failure(string description) => new() { IsValid = false, ErrorDescription = description };
}

/// <summary>
/// A user identity the authorization server verified from an ID token at the PAR endpoint. It is stored with
/// the pushed parameters under <see cref="Constants.PushedAuthorization.UserIdentityParameter"/>, so the
/// authorization endpoint can find it when the browser arrives with the <c>request_uri</c>.
/// </summary>
public class PushedUserIdentity
{
    /// <summary>The identity service: the ID token's <c>iss</c>.</summary>
    [JsonPropertyName("iss")]
    public string Issuer { get; set; } = string.Empty;

    /// <summary>The user at that identity service: the ID token's <c>sub</c>.</summary>
    [JsonPropertyName("sub")]
    public string Subject { get; set; } = string.Empty;

    /// <summary>The client that presented the token. Only that client's authorization request may use it.</summary>
    [JsonPropertyName("client_id")]
    public string ClientId { get; set; } = string.Empty;

    /// <summary>When the ID token expires, in seconds since the epoch.</summary>
    [JsonPropertyName("exp")]
    public long Expires { get; set; }

    /// <summary>When the ID token was issued (<c>iat</c>), in seconds since the epoch.</summary>
    [JsonPropertyName("iat")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? IssuedAt { get; set; }

    /// <summary>When this server verified the ID token at the PAR endpoint, in seconds since the epoch.</summary>
    [JsonPropertyName("received_at")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? ReceivedAt { get; set; }

    /// <summary>When the user authenticated at the identity service, in seconds since the epoch, when the token says.</summary>
    [JsonPropertyName("auth_time")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? AuthenticationTime { get; set; }

    /// <summary>The token's <c>acr</c>, when present (for example an identity assurance level).</summary>
    [JsonPropertyName("acr")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? AuthenticationContextClass { get; set; }

    /// <summary>The token's <c>use_case</c> from the extension object, when present.</summary>
    [JsonPropertyName("use_case")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? UseCase { get; set; }

    /// <summary>The token's <c>name</c>, when present: what to call the user on the pages this server shows them.</summary>
    [JsonPropertyName("name")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Name { get; set; }

    /// <summary>The token's <c>given_name</c>, when present.</summary>
    [JsonPropertyName("given_name")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? GivenName { get; set; }

    /// <summary>The token's <c>family_name</c>, when present.</summary>
    [JsonPropertyName("family_name")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? FamilyName { get; set; }
}
