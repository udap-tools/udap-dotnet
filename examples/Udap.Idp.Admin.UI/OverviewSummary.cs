#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Udap.Idp.Admin.UI.ViewModel;

namespace Udap.Idp.Admin.UI;

/// <summary>
/// The overview page's words: one sentence on whether anything needs the operator, what does, and a row for
/// each kind of thing the identity provider holds.
/// </summary>
public class OverviewSummary
{
    public record Need(string Tone, string Text, string Href);

    public record Row(string Name, string Href, string Facts, string Status, string Tone);

    public string Headline { get; private init; } = string.Empty;
    public string Inventory { get; private init; } = string.Empty;
    public IReadOnlyList<Need> Needs { get; private init; } = [];
    public IReadOnlyList<Row> Rows { get; private init; } = [];

    public static OverviewSummary From(Overview o, DateTime utcNow)
    {
        var needs = new List<Need>();

        foreach (var problem in o.Problems)
        {
            needs.Add(new Need("bad", $"Could not be read: {problem}", string.Empty));
        }

        if (o.ExpiredCertificates > 0)
        {
            needs.Add(new Need("bad",
                $"{Plural(o.ExpiredCertificates.Value, "certificate of a trusted community has", "certificates of trusted communities have")} expired",
                "Communities"));
        }

        if (o.CommunitiesWithoutAnchors > 0)
        {
            needs.Add(new Need("warn",
                $"{Plural(o.CommunitiesWithoutAnchors.Value, "enabled community has", "enabled communities have")} no anchor, so no client can register there",
                "Communities"));
        }

        if (o.ExpiringCertificates > 0)
        {
            needs.Add(new Need("warn",
                $"{Plural(o.ExpiringCertificates.Value, "certificate expires", "certificates expire")} within 30 days",
                "Communities"));
        }

        var attention = needs.Count;

        if (o.LockedOutUsers > 0)
        {
            needs.Add(new Need("note",
                $"{Plural(o.LockedOutUsers.Value, "user is", "users are")} locked out after failed sign-ins",
                "Users"));
        }

        var trustStatus = o.ExpiredCertificates > 0 ? "Expired"
            : o.CommunitiesWithoutAnchors > 0 ? "No anchors"
            : o.ExpiringCertificates > 0 ? "Expiring"
            : o.Communities == null ? "Unknown" : "Healthy";

        return new OverviewSummary
        {
            Headline = attention switch
            {
                0 => "Nothing needs you right now",
                1 => "One thing needs a look",
                _ => $"{attention} things need a look"
            },
            Inventory = $"Kappi holds {Number(o.Users, "user", "users")}, " +
                        $"{Number(o.Clients, "registered client", "registered clients")} and " +
                        $"{Number(o.Communities, "trusted community", "trusted communities")}.",
            Needs = needs,
            Rows =
            [
                new Row("Users", "Users",
                    Join(Number(o.Users, "user", "users"), o.LockedOutUsers > 0 ? $"{o.LockedOutUsers} locked out" : null),
                    o.Users == null ? "Unknown" : o.LockedOutUsers > 0 ? "Locked out" : "Signing in",
                    o.Users == null ? "bad" : o.LockedOutUsers > 0 ? "warn" : string.Empty),
                new Row("Sessions", "Sessions",
                    Join($"{Shown(o.ActiveSessions)} active", o.Sessions > o.ActiveSessions ? $"{o.Sessions - o.ActiveSessions} ended, not yet removed" : null),
                    o.Sessions == null ? "Unknown" : o.ActiveSessions > 0 ? "In use" : "Quiet",
                    o.Sessions == null ? "bad" : o.ActiveSessions > 0 ? string.Empty : "quiet"),
                new Row("Grants", "Grants",
                    $"{Number(o.Grants, "consent, code or token", "consents, codes and tokens")} stored",
                    o.Grants == null ? "Unknown" : "Stored",
                    o.Grants == null ? "bad" : "quiet"),
                new Row("Registered clients", "Clients",
                    Join(Number(o.Clients, "client", "clients"), o.DisabledClients > 0 ? $"{o.DisabledClients} disabled" : null),
                    o.Clients == null ? "Unknown" : o.Clients == 0 ? "None yet" : "Registered",
                    o.Clients == null ? "bad" : o.Clients == 0 ? "quiet" : string.Empty),
                new Row("Communities", "Communities",
                    Join(Number(o.Communities, "community", "communities"), Number(o.Anchors, "anchor", "anchors"),
                        Number(o.Intermediates, "intermediate", "intermediates")),
                    trustStatus,
                    trustStatus == "Unknown" ? "bad" : IdpAdminUI.Tone(trustStatus)),
                new Row("Signing keys", "SigningKeys",
                    Join(Number(o.SigningKeys, "key", "keys"),
                        o.NewestSigningKey is { } newest ? $"newest made {Ago(utcNow - newest)}" : null),
                    o.SigningKeys == null ? "Unknown" : o.SigningKeys == 0 ? "None stored" : "In rotation",
                    o.SigningKeys == null ? "bad" : o.SigningKeys == 0 ? "quiet" : string.Empty)
            ]
        };
    }

    private static string Shown(int? number) => number?.ToString("N0") ?? "an unknown number";

    private static string Number(int? number, string one, string many) =>
        number == null ? $"an unknown number of {many}" : IdpAdminUI.Count(number.Value, one, many);

    private static string Plural(int number, string one, string many) => $"{number:N0} {(number == 1 ? one : many)}";

    private static string Join(params string?[] parts) => string.Join(", ", parts.Where(p => p != null));

    private static string Ago(TimeSpan age) => age.TotalDays switch
    {
        < 1 => "today",
        < 2 => "yesterday",
        _ => $"{(int)age.TotalDays} days ago"
    };
}
