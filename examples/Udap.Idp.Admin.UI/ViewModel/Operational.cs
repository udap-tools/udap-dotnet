#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.Idp.Admin.UI.ViewModel;

/// <summary>
/// A server-side sign-in session, read-only. The session's ticket (its claims and cookie data) is not read.
/// </summary>
public class UserSession
{
    public string SubjectId { get; set; } = string.Empty;
    public string? DisplayName { get; set; }
    public string SessionId { get; set; } = string.Empty;
    public string Scheme { get; set; } = string.Empty;
    public DateTime Created { get; set; }
    public DateTime Renewed { get; set; }
    public DateTime? Expires { get; set; }

    public bool IsActive(DateTime utcNow) => Expires == null || Expires > utcNow;
}

/// <summary>
/// A persisted grant (a consent, authorization code, refresh token or reference token), read-only.
/// The grant's key and payload are not read.
/// </summary>
public class Grant
{
    public string Type { get; set; } = string.Empty;
    public string? SubjectId { get; set; }
    public string ClientId { get; set; } = string.Empty;
    public string? SessionId { get; set; }
    public string? Description { get; set; }
    public DateTime Created { get; set; }
    public DateTime? Expires { get; set; }
    public DateTime? Consumed { get; set; }

    public string Status(DateTime utcNow) =>
        Consumed != null ? "Consumed" : Expires <= utcNow ? "Expired" : "Active";
}

/// <summary>
/// A key IdentityServer's automatic key management keeps for signing tokens, read-only.
/// The key material is not read.
/// </summary>
public class SigningKey
{
    public string Id { get; set; } = string.Empty;
    public string? Use { get; set; }
    public string Algorithm { get; set; } = string.Empty;
    public DateTime Created { get; set; }
    public bool IsX509Certificate { get; set; }

    /// <summary>The stored key is encrypted with the data protection keys.</summary>
    public bool DataProtected { get; set; }
}
