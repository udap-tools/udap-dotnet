#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;
using Udap.Idp.Admin.UI;
using Udap.Idp.Admin.UI.ViewModel;

namespace Udap.Idp.Admin.Tests;

/// <summary>
/// The overview's words: what counts as needing a look, and how each kind of data is described.
/// </summary>
public class OverviewSummaryTests
{
    private static Overview Quiet() => new()
    {
        Users = 3, LockedOutUsers = 0, Sessions = 2, ActiveSessions = 1, Grants = 3, Clients = 2, DisabledClients = 1,
        Communities = 3, Anchors = 2, Intermediates = 1, ExpiredCertificates = 0, ExpiringCertificates = 0,
        CommunitiesWithoutAnchors = 0, SigningKeys = 2, NewestSigningKey = TestData.Now.AddDays(-20)
    };

    private static OverviewSummary.Row Row(OverviewSummary summary, string name) => summary.Rows.Single(r => r.Name == name);

    [Fact]
    public void WithNothingWrong_SaysSo_AndListsNothing()
    {
        var summary = OverviewSummary.From(Quiet(), TestData.Now);

        summary.Headline.ShouldBe("Nothing needs you right now");
        summary.Inventory.ShouldBe("Kappi holds 3 users, 2 registered clients and 3 trusted communities.");
        summary.Needs.ShouldBeEmpty();
        summary.Rows.Select(r => r.Name).ShouldBe(["Users", "Sessions", "Grants", "Registered clients", "Communities", "Signing keys"]);
        summary.Rows.Select(r => r.Status).ShouldBe(["Signing in", "In use", "Stored", "Registered", "Healthy", "In rotation"]);
        Row(summary, "Sessions").Facts.ShouldBe("1 active, 1 ended, not yet removed");
        Row(summary, "Registered clients").Facts.ShouldBe("2 clients, 1 disabled");
        Row(summary, "Signing keys").Facts.ShouldBe("2 keys, newest made 20 days ago");
    }

    [Fact]
    public void TrustProblems_AreCounted_WorstFirst()
    {
        var overview = Quiet();
        overview.ExpiringCertificates = 2;
        overview.ExpiredCertificates = 1;
        overview.CommunitiesWithoutAnchors = 1;

        var summary = OverviewSummary.From(overview, TestData.Now);

        summary.Headline.ShouldBe("3 things need a look");
        summary.Needs.Select(n => n.Tone).ShouldBe(["bad", "warn", "warn"]);
        summary.Needs[0].Text.ShouldBe("1 certificate of a trusted community has expired");
        summary.Needs[2].Text.ShouldBe("2 certificates expire within 30 days");
        summary.Needs.ShouldAllBe(n => n.Href == "Communities");
        Row(summary, "Communities").Status.ShouldBe("Expired");
        Row(summary, "Communities").Tone.ShouldBe("bad");
    }

    [Fact]
    public void ALockedOutUser_IsMentioned_ButIsNotAProblem()
    {
        var overview = Quiet();
        overview.LockedOutUsers = 1;

        var summary = OverviewSummary.From(overview, TestData.Now);

        summary.Headline.ShouldBe("Nothing needs you right now");
        summary.Needs.ShouldHaveSingleItem().Text.ShouldBe("1 user is locked out after failed sign-ins");
        Row(summary, "Users").Status.ShouldBe("Locked out");
    }

    [Fact]
    public void ATableThatCouldNotBeRead_IsAProblem_AndItsRowSaysUnknown()
    {
        var overview = Quiet();
        overview.Users = null;
        overview.LockedOutUsers = null;
        overview.Problems = ["Users: relation \"AspNetUsers\" does not exist"];

        var summary = OverviewSummary.From(overview, TestData.Now);

        summary.Headline.ShouldBe("One thing needs a look");
        summary.Needs.ShouldHaveSingleItem().Text.ShouldStartWith("Could not be read: Users:");
        summary.Inventory.ShouldStartWith("Kappi holds an unknown number of users,");
        Row(summary, "Users").Status.ShouldBe("Unknown");
    }

    [Fact]
    public void AnEmptyIdentityProvider_ReadsAsEmpty_NotAsBroken()
    {
        var summary = OverviewSummary.From(new Overview
        {
            Users = 0, LockedOutUsers = 0, Sessions = 0, ActiveSessions = 0, Grants = 0, Clients = 0, DisabledClients = 0,
            Communities = 0, Anchors = 0, Intermediates = 0, ExpiredCertificates = 0, ExpiringCertificates = 0,
            CommunitiesWithoutAnchors = 0, SigningKeys = 0
        }, TestData.Now);

        summary.Headline.ShouldBe("Nothing needs you right now");
        summary.Inventory.ShouldBe("Kappi holds no users, no registered clients and no trusted communities.");
        summary.Rows.Select(r => r.Status).ShouldBe(["Signing in", "Quiet", "Stored", "None yet", "Healthy", "None stored"]);
    }
}
