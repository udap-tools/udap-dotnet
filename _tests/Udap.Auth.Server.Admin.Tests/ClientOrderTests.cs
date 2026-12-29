#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Udap.Auth.Server.Admin.UI;
using Udap.Auth.Server.Admin.UI.ViewModel;

namespace Udap.Auth.Server.Admin.Tests;

/// <summary>
/// The orders the registered clients can be listed in, and the date each order shows on a client's row.
/// </summary>
public class ClientOrderTests
{
    private static readonly DateTime Day = new(2026, 12, 1, 9, 30, 0, DateTimeKind.Utc);

    private static readonly RegisteredClient Old = new() { ClientId = "1", ClientName = "beta", Created = Day, Updated = Day.AddDays(20) };
    private static readonly RegisteredClient Middle = new() { ClientId = "2", ClientName = "Alpha", Created = Day.AddDays(5), LastAccessed = Day.AddDays(6) };
    private static readonly RegisteredClient New = new() { ClientId = "3", ClientName = "Gamma", Created = Day.AddDays(10), LastAccessed = Day.AddDays(11) };

    private static string[] Names(string? order) =>
        ClientOrder.Sort([Old, New, Middle], order).Select(client => client.ClientName!).ToArray();

    [Fact]
    public void ByName_IgnoresCase() => Names(ClientOrder.Name).ShouldBe(["Alpha", "beta", "Gamma"]);

    [Fact]
    public void AnUnknownOrder_IsByName() => Names(null).ShouldBe(["Alpha", "beta", "Gamma"]);

    [Fact]
    public void ByRegistration_NewestFirst() => Names(ClientOrder.Registered).ShouldBe(["Gamma", "Alpha", "beta"]);

    [Fact]
    public void ByChange_AClientNeverChangedCountsFromItsRegistration() =>
        Names(ClientOrder.Updated).ShouldBe(["beta", "Gamma", "Alpha"]);

    [Fact]
    public void ByUse_ClientsWithNoUseOnRecordComeLast() => Names(ClientOrder.Used).ShouldBe(["Gamma", "Alpha", "beta"]);

    [Fact]
    public void TheRowShowsTheDateTheOrderGoesBy()
    {
        static string Utc(DateTime? value) => value?.ToString("yyyy-MM-dd HH:mm") ?? string.Empty;

        ClientOrder.Fact(Old, ClientOrder.Name, Utc).ShouldBe("no use on record");
        ClientOrder.Fact(New, ClientOrder.Used, Utc).ShouldBe("last used 2026-12-12 09:30 UTC");
        ClientOrder.Fact(Old, ClientOrder.Registered, Utc).ShouldBe("registered 2026-12-01 09:30 UTC");
        ClientOrder.Fact(Old, ClientOrder.Updated, Utc).ShouldBe("changed 2026-12-21 09:30 UTC");
        ClientOrder.Fact(New, ClientOrder.Updated, Utc).ShouldBe("registered 2026-12-11 09:30 UTC, not changed since");
    }
}
