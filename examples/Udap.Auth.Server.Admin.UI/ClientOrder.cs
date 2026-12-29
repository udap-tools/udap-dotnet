#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Udap.Auth.Server.Admin.UI.ViewModel;

namespace Udap.Auth.Server.Admin.UI;

/// <summary>
/// The orders the registered clients can be listed in.
/// </summary>
public static class ClientOrder
{
    public const string Name = "Name";
    public const string Registered = "Newest registration";
    public const string Updated = "Latest change";
    public const string Used = "Last used";

    public static readonly IReadOnlyList<string> All = [Name, Registered, Updated, Used];

    /// <summary>
    /// The clients in the chosen order. A client that never registered again counts as changed when it
    /// registered; a client with no use on record comes after every client that has one.
    /// </summary>
    public static List<RegisteredClient> Sort(IEnumerable<RegisteredClient> clients, string? order)
    {
        IOrderedEnumerable<RegisteredClient> sorted = order switch
        {
            Registered => clients.OrderByDescending(client => client.Created),
            Updated => clients.OrderByDescending(client => client.Updated ?? client.Created),
            Used => clients.OrderBy(client => client.LastAccessed == null).ThenByDescending(client => client.LastAccessed),
            _ => clients.OrderBy(_ => 0)
        };

        return sorted
            .ThenBy(client => client.ClientName ?? client.ClientId, StringComparer.OrdinalIgnoreCase)
            .ThenBy(client => client.ClientId, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>The date the chosen order goes by, in words, for a client's row.</summary>
    public static string Fact(RegisteredClient client, string? order, Func<DateTime?, string> utc) => order switch
    {
        Registered => $"registered {utc(client.Created)} UTC",
        Updated => client.Updated is { } updated ? $"changed {utc(updated)} UTC" : $"registered {utc(client.Created)} UTC, not changed since",
        _ => client.LastAccessed is { } used ? $"last used {utc(used)} UTC" : "no use on record"
    };
}
