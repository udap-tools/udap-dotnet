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
/// A user of the identity provider, read-only. The password hash, security stamp and tokens are never read.
/// </summary>
public class IdpUser
{
    /// <summary>The Identity id, which is the <c>sub</c> the identity provider issues.</summary>
    public string Id { get; set; } = string.Empty;

    public string? UserName { get; set; }

    /// <summary>The user's <c>name</c> claim.</summary>
    public string? Name { get; set; }

    public string? Email { get; set; }
    public bool EmailConfirmed { get; set; }

    /// <summary>False for a user who only signs in through an external provider.</summary>
    public bool HasPassword { get; set; }

    public int ExternalLogins { get; set; }
    public DateTimeOffset? LockoutEnd { get; set; }
    public int AccessFailedCount { get; set; }

    public bool IsLockedOut(DateTimeOffset now) => LockoutEnd > now;
}

public class IdpUserDetail
{
    public List<KeyValuePair<string, string>> Claims { get; set; } = [];
    public List<IdpUserLogin> Logins { get; set; } = [];
}

/// <summary>
/// An external provider the user signs in through, and the user's subject there.
/// </summary>
public class IdpUserLogin
{
    public string Provider { get; set; } = string.Empty;
    public string? ProviderDisplayName { get; set; }
    public string ProviderSubject { get; set; } = string.Empty;
}
