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
/// What the overview page shows: how much the identity provider holds, what in it needs a look, and where
/// the data comes from. A number is null when its table could not be read.
/// </summary>
public class Overview
{
    public int? Users { get; set; }
    public int? LockedOutUsers { get; set; }
    public int? Sessions { get; set; }

    /// <summary>Sign-in sessions that have not expired.</summary>
    public int? ActiveSessions { get; set; }

    public int? Grants { get; set; }
    public int? Clients { get; set; }
    public int? DisabledClients { get; set; }
    public int? Communities { get; set; }
    public int? Anchors { get; set; }
    public int? Intermediates { get; set; }

    /// <summary>Enabled anchors and intermediates of enabled communities that are past their end date.</summary>
    public int? ExpiredCertificates { get; set; }

    /// <summary>The same, still valid but within 30 days of their end date.</summary>
    public int? ExpiringCertificates { get; set; }

    /// <summary>Enabled communities without an anchor: no client can register in one.</summary>
    public int? CommunitiesWithoutAnchors { get; set; }

    public int? SigningKeys { get; set; }
    public DateTime? NewestSigningKey { get; set; }

    /// <summary>The tables that could not be read, each with its reason.</summary>
    public IReadOnlyList<string> Problems { get; set; } = [];

    public string DatabaseProvider { get; set; } = string.Empty;
    public string DatabaseHost { get; set; } = string.Empty;
    public string DatabaseName { get; set; } = string.Empty;

    /// <summary>The server the data was read from. A list of name and value, in the order to show them.</summary>
    public List<KeyValuePair<string, string>> Server { get; set; } = [];
}

/// <summary>
/// The newest rows of a table that can grow without limit, and how many rows it has in all.
/// </summary>
public class Listing<T>
{
    public List<T> Items { get; set; } = [];
    public int Total { get; set; }
    public bool Truncated => Total > Items.Count;
}
