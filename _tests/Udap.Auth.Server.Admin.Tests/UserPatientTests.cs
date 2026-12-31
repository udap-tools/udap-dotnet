#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Udap.Auth.Server.Admin.UI;
using Udap.Auth.Server.Admin.UI.ViewModel;
using Udap.UI.AspNetIdentity;

namespace Udap.Auth.Server.Admin.Tests;

/// <summary>
/// The patient record a user is tied to, as the Users page reads and writes it: the user's <c>patient</c>
/// claim in the authorization server's Identity tables.
/// </summary>
public class UserPatientTests : IAsyncLifetime
{
    private const string Alice = "idp-1-1";
    private const string Bob = "idp-1-2";

    private SqliteConnection _connection = null!;
    private ServiceProvider _provider = null!;
    private IAuthAdminData _data = null!;

    public async Task InitializeAsync()
    {
        _connection = new SqliteConnection("Data Source=:memory:");
        await _connection.OpenAsync();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthAdminData(b => b.UseSqlite(_connection));

        _provider = services.BuildServiceProvider();
        _data = _provider.GetRequiredService<IAuthAdminData>();
    }

    public async Task DisposeAsync()
    {
        await _provider.DisposeAsync();
        await _connection.DisposeAsync();
    }

    private async Task Seed()
    {
        await using var scope = _provider.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<UdapIdentityDbContext>();
        await db.Database.EnsureCreatedAsync();

        db.Users.Add(new IdentityUser { Id = Alice, UserName = "alice@example.com", Email = "alice@example.com", PasswordHash = "hash" });
        db.Users.Add(new IdentityUser { Id = Bob, UserName = "external-1" });
        db.UserClaims.Add(new IdentityUserClaim<string> { UserId = Alice, ClaimType = "name", ClaimValue = "Alice Newman" });
        db.UserClaims.Add(new IdentityUserClaim<string> { UserId = Alice, ClaimType = "email", ClaimValue = "alice@example.com" });
        db.UserLogins.Add(new IdentityUserLogin<string> { UserId = Bob, LoginProvider = "TieredOAuth", ProviderKey = "sub-1" });
        await db.SaveChangesAsync();
    }

    private async Task<List<string?>> PatientClaims(string userId)
    {
        await using var scope = _provider.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<UdapIdentityDbContext>();

        return await db.UserClaims.Where(c => c.UserId == userId && c.ClaimType == "patient").Select(c => c.ClaimValue).ToListAsync();
    }

    [Fact]
    public async Task Users_ListWithHowTheySignIn_AndNoPatientAtFirst()
    {
        await Seed();

        var users = await _data.GetUsers();

        users.Select(u => u.Id).ShouldBe([Alice, Bob]);

        var alice = users[0];
        alice.Name.ShouldBe("Alice Newman");
        alice.HasPassword.ShouldBeTrue();
        alice.ExternalLogins.ShouldBe(0);
        alice.Patient.ShouldBeNull();

        var bob = users[1];
        bob.Name.ShouldBeNull();
        bob.HasPassword.ShouldBeFalse();
        bob.ExternalLogins.ShouldBe(1);
    }

    [Fact]
    public async Task Patient_IsSet_Replaced_AndCleared_LeavingOtherClaimsAlone()
    {
        await Seed();

        await _data.SetUserPatient(Alice, "  patient-1  ");
        (await _data.GetUsers()).Single(u => u.Id == Alice).Patient.ShouldBe("patient-1");

        await _data.SetUserPatient(Alice, "patient-2");
        (await PatientClaims(Alice)).ShouldBe(["patient-2"]);

        await _data.SetUserPatient(Alice, " ");
        (await PatientClaims(Alice)).ShouldBeEmpty();

        var alice = (await _data.GetUsers()).Single(u => u.Id == Alice);
        alice.Patient.ShouldBeNull();
        alice.Name.ShouldBe("Alice Newman");
        (await _data.GetUsers()).Single(u => u.Id == Bob).Patient.ShouldBeNull();
    }

    [Fact]
    public async Task AUserWithTwoPatientClaims_EndsWithTheOneSaved()
    {
        await Seed();

        await using (var scope = _provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<UdapIdentityDbContext>();
            db.UserClaims.Add(new IdentityUserClaim<string> { UserId = Alice, ClaimType = "patient", ClaimValue = "old-1" });
            db.UserClaims.Add(new IdentityUserClaim<string> { UserId = Alice, ClaimType = "patient", ClaimValue = "old-2" });
            await db.SaveChangesAsync();
        }

        await _data.SetUserPatient(Alice, "old-2");

        (await PatientClaims(Alice)).ShouldBe(["old-2"]);
    }

    [Theory]
    [InlineData("Patient/123")]
    [InlineData("https://fhir.example.com/Patient/123")]
    [InlineData("abc def")]
    [InlineData("abc\r\nX-Injected: 1")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public async Task WhatIsNotAFhirId_IsRefused_AndNothingIsStored(string patient)
    {
        await Seed();
        await _data.SetUserPatient(Alice, "patient-1");

        await Should.ThrowAsync<InvalidOperationException>(() => _data.SetUserPatient(Alice, patient));

        (await PatientClaims(Alice)).ShouldBe(["patient-1"]);
    }

    [Fact]
    public async Task AUserWhoIsGone_IsRefused()
    {
        await Seed();

        var problem = await Should.ThrowAsync<InvalidOperationException>(() => _data.SetUserPatient("nobody", "patient-1"));

        problem.Message.ShouldContain("no longer exists");
        (await PatientClaims("nobody")).ShouldBeEmpty();
    }

    [Fact]
    public async Task ADatabaseWithoutTheUsersTable_FailsTheRead_ForThePageToReport()
    {
        // No Seed: the Identity tables were never created.
        await Should.ThrowAsync<Exception>(() => _data.GetUsers());
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("", true)]
    [InlineData("   ", true)]
    [InlineData("3f1c2a9e-0b7d-4c1e-9a55-2d6f8e4b1c70", true)]
    [InlineData(" A.b-9 ", true)]
    [InlineData("Patient/123", false)]
    [InlineData("a_b", false)]
    [InlineData("a b", false)]
    public void ThePageChecksTheTypedId_BeforeItAsksTheHost(string? typed, bool valid)
    {
        (AuthUser.ValidatePatient(typed) == null).ShouldBe(valid);
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData("  ", null)]
    [InlineData(" abc ", "abc")]
    public void TheTypedId_IsTrimmed_AndEmptyMeansNone(string? typed, string? stored)
    {
        AuthUser.NormalizePatient(typed).ShouldBe(stored);
    }
}
