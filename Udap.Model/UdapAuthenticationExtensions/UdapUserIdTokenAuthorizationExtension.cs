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
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Udap.Model.UdapAuthenticationExtensions;

/// <summary>
/// The <c>udap-user-id-token</c> Authorization Extension Object of the "UDAP JWT-Based Pushed Authorization
/// Requests" working paper (2026-12-07). A client app that has already had the user prove their identity to an
/// identity service presents that service's OpenID Connect ID token to the data holder's authorization server.
/// </summary>
/// <remarks>
/// The paper is a draft. Its example shows <c>version</c> as a number and describes <c>id_token</c> as a JSON
/// object; both are read leniently here. Only the compact, signed form of the ID token can be verified, so
/// <see cref="Validate"/> accepts nothing else.
/// </remarks>
public class UdapUserIdTokenAuthorizationExtension : IAuthorizationExtensionObject
{
    /// <summary>version required. Fixed value "1".</summary>
    [JsonPropertyName(UdapConstants.UdapUserIdTokenAuthorizationExtension.Version)]
    [JsonConverter(typeof(TextOrRawJsonConverter))]
    public string? Version { get; set; } = "1";

    /// <summary>id_token required. The ID token as the identity service issued it: a compact, signed JWT.</summary>
    [JsonPropertyName(UdapConstants.UdapUserIdTokenAuthorizationExtension.IdToken)]
    [JsonConverter(typeof(TextOrRawJsonConverter))]
    public string? IdToken { get; set; }

    /// <summary>use_case optional. An identifier for the use case the client app is invoking.</summary>
    [JsonPropertyName(UdapConstants.UdapUserIdTokenAuthorizationExtension.UseCase)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? UseCase { get; set; }

    /// <summary>purpose_of_use optional. An identifier for the client's purpose of use for the data it will request.</summary>
    [JsonPropertyName(UdapConstants.UdapUserIdTokenAuthorizationExtension.PurposeOfUse)]
    [JsonConverter(typeof(TextOrRawJsonConverter))]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PurposeOfUse { get; set; }

    /// <summary>consent optional. The user's authorization of what may be released, such as a FHIR Consent resource.</summary>
    [JsonPropertyName(UdapConstants.UdapUserIdTokenAuthorizationExtension.Consent)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public JsonElement? Consent { get; set; }

    /// <inheritdoc />
    public List<string> Validate()
    {
        var notes = new List<string>();

        if (string.IsNullOrWhiteSpace(Version))
        {
            notes.Add($"Missing required {UdapConstants.UdapUserIdTokenAuthorizationExtension.Version}");
        }

        if (string.IsNullOrWhiteSpace(IdToken))
        {
            notes.Add($"Missing required {UdapConstants.UdapUserIdTokenAuthorizationExtension.IdToken}");
        }
        else if (!IsCompactSignedJwt(IdToken))
        {
            notes.Add($"{UdapConstants.UdapUserIdTokenAuthorizationExtension.IdToken} must be the ID token as issued: a compact, signed JWT");
        }

        return notes;
    }

    /// <summary>
    /// Null: the draft's <c>purpose_of_use</c> here is a single free-form identifier, and it does not take part in
    /// the hl7-b2b purpose of use rules.
    /// </summary>
    public ICollection<string>? GetPurposeOfUse() => null;

    /// <summary>Serializes to JSON.</summary>
    public string SerializeToJson(bool indent = false)
    {
        return JsonSerializer.Serialize(this, indent ? IndentedOptions : null);
    }

    private static readonly JsonSerializerOptions IndentedOptions = new() { WriteIndented = true };

    // header.payload.signature, each part present. Five parts would be an encrypted token (JWE).
    private static bool IsCompactSignedJwt(string value)
    {
        var parts = value.Split('.');

        return parts.Length == 3 && parts[0].Length > 0 && parts[1].Length > 0 && parts[2].Length > 0;
    }

    /// <summary>
    /// Reads a string as it is, and any other JSON value as its raw text, so a draft-shaped value (a number for
    /// <c>version</c>, an object for <c>id_token</c>) is reported by <see cref="Validate"/> and not as a parse error.
    /// </summary>
    private sealed class TextOrRawJsonConverter : JsonConverter<string?>
    {
        public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType == JsonTokenType.String)
            {
                return reader.GetString();
            }

            if (reader.TokenType == JsonTokenType.Null)
            {
                return null;
            }

            using var document = JsonDocument.ParseValue(ref reader);

            return document.RootElement.GetRawText();
        }

        public override void Write(Utf8JsonWriter writer, string? value, JsonSerializerOptions options)
        {
            writer.WriteStringValue(value);
        }
    }
}
