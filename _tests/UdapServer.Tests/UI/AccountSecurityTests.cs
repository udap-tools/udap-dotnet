#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Udap.UI.AspNetIdentity;
using Udap.UI.AspNetIdentity.Security;
using Udap.UI.Services;

namespace UdapServer.Tests.UI;

/// <summary>The second step of signing in: authenticator app codes, recovery codes, and who is asked for one.</summary>
public sealed class AccountSecurityTests : IDisposable
{
    private const string TestAccount = "test-account";

    private readonly SqliteConnection _connection = new("DataSource=:memory:");
    private readonly ServiceProvider _services;
    private readonly Clock _clock = new();

    public AccountSecurityTests()
    {
        _connection.Open();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(_clock);
        services.AddUdapAspNetIdentity(b => b.UseSqlite(_connection))
            .AddUdapAccountSecurity(options =>
            {
                options.Required = true;
                options.Issuer = "Test Server";
                options.ExemptSubjects.Add(TestAccount);
            });
        _services = services.BuildServiceProvider();

        using var scope = _services.CreateScope();
        scope.ServiceProvider.GetRequiredService<UdapIdentityDbContext>().Database.EnsureCreated();
    }

    public void Dispose()
    {
        _services.Dispose();
        _connection.Dispose();
    }

    // ---- RFC 6238 ----

    [Theory]
    [InlineData(59, "287082")]
    [InlineData(1111111109, "081804")]
    [InlineData(1111111111, "050471")]
    [InlineData(1234567890, "005924")]
    [InlineData(2000000000, "279037")]
    public void Totp_MatchesTheRfc6238TestVectors(long unixTime, string expected)
    {
        // The RFC's SHA-1 vectors are 8 digits; an authenticator app shows the last 6.
        var key = Encoding.ASCII.GetBytes("12345678901234567890");
        var time = DateTimeOffset.FromUnixTimeSeconds(unixTime);

        Totp.Compute(key, Totp.StepAt(time)).ShouldBe(expected);
        Totp.Match(key, expected, time).ShouldBe(Totp.StepAt(time));
    }

    [Fact]
    public void Totp_AcceptsOneStepEitherSide_AndNothingFurther()
    {
        var key = Encoding.ASCII.GetBytes("12345678901234567890");
        var now = DateTimeOffset.FromUnixTimeSeconds(1234567890);
        var step = Totp.StepAt(now);

        Totp.Match(key, Totp.Compute(key, step - 1), now).ShouldBe(step - 1);
        Totp.Match(key, Totp.Compute(key, step + 1), now).ShouldBe(step + 1);
        Totp.Match(key, Totp.Compute(key, step - 2), now).ShouldBeNull();
        Totp.Match(key, Totp.Compute(key, step + 2), now).ShouldBeNull();
        Totp.Match(key, "12345", now).ShouldBeNull();
        Totp.Match(key, "abcdef", now).ShouldBeNull();
        Totp.Match(key, null, now).ShouldBeNull();
    }

    [Fact]
    public void Totp_DecodesBase32Keys()
    {
        // RFC 4648 test vector.
        Totp.DecodeKey("MZXW6YTBOI======").ShouldBe(Encoding.ASCII.GetBytes("foobar"));
        Totp.DecodeKey("mzxw 6ytb oi").ShouldBe(Encoding.ASCII.GetBytes("foobar"));
        Totp.DecodeKey("not base32!").ShouldBeNull();
        Totp.DecodeKey(null).ShouldBeNull();
    }

    // ---- who is asked ----

    [Fact]
    public async Task AUserWithAPassword_MustHaveASecondStep_WhenItIsRequired()
    {
        using var scope = _services.CreateScope();
        var user = await CreateUser(scope, "carol");

        var status = await Security(scope).GetStatusAsync(user.Id);

        status.ShouldNotBeNull();
        status.Required.ShouldBeTrue();
        status.HasSecondStep.ShouldBeFalse();
        status.AsksForSecondStep.ShouldBeTrue();
    }

    [Fact]
    public async Task ATestAccount_IsNeverAsked_AndCannotSetOneUp()
    {
        using var scope = _services.CreateScope();
        await CreateUser(scope, "shared", id: TestAccount);
        var security = Security(scope);

        var status = await security.GetStatusAsync(TestAccount);

        status!.Exempt.ShouldBeTrue();
        status.AsksForSecondStep.ShouldBeFalse();
        (await security.BeginAuthenticatorSetupAsync(TestAccount)).ShouldBeNull();
        (await security.BeginPasskeyRegistrationAsync(new DefaultHttpContext { RequestServices = scope.ServiceProvider }, TestAccount)).ShouldBeNull();
    }

    [Fact]
    public async Task AUserWhoSignsInThroughAnIdentityProvider_IsNotAsked()
    {
        using var scope = _services.CreateScope();
        var external = await scope.ServiceProvider.GetRequiredService<IUdapUserStore>()
            .AutoProvisionAsync("https://idp.example", "user-1", []);

        (await Security(scope).GetStatusAsync(external.SubjectId))!.Exempt.ShouldBeTrue();
    }

    [Fact]
    public async Task AfterThePassword_TheUserIsSentToSetUp_ThenToTheSecondStep_AndATestAccountStraightIn()
    {
        using var scope = _services.CreateScope();
        var carol = await CreateUser(scope, "carol");
        await CreateUser(scope, "shared", id: TestAccount);
        var gate = scope.ServiceProvider.GetRequiredService<IUdapSecondStepGate>();
        var users = scope.ServiceProvider.GetRequiredService<IUdapUserStore>();

        var http = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        var setUp = await gate.AfterPasswordAsync(http, (await users.FindBySubjectAsync(carol.Id))!, false, "/connect/authorize/callback?x=1");

        setUp.ShouldNotBeNull();
        setUp.Url.ShouldBe("/UdapAccount/Security?returnUrl=%2Fconnect%2Fauthorize%2Fcallback%3Fx%3D1");
        http.Response.Headers.SetCookie.ToString().ShouldContain("udap.secondstep=");

        await TurnOnAuthenticator(scope, carol.Id);

        var secondStep = await gate.AfterPasswordAsync(
            new DefaultHttpContext { RequestServices = scope.ServiceProvider }, (await users.FindBySubjectAsync(carol.Id))!, false, null);
        secondStep!.Url.ShouldBe("/UdapAccount/SecondStep");

        var testHttp = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        (await gate.AfterPasswordAsync(testHttp, (await users.FindBySubjectAsync(TestAccount))!, false, null)).ShouldBeNull();
        testHttp.Response.Headers.SetCookie.Count.ShouldBe(0);
    }

    // ---- authenticator app ----

    [Fact]
    public async Task SettingUpAnAuthenticator_GivesAQrCode_AndTurnsOnOnceACodeFromItIsEntered()
    {
        using var scope = _services.CreateScope();
        var user = await CreateUser(scope, "carol");
        var security = Security(scope);

        var setup = await security.BeginAuthenticatorSetupAsync(user.Id);

        setup.ShouldNotBeNull();
        setup.Uri.ShouldStartWith("otpauth://totp/Test%20Server:carol?secret=");
        setup.Uri.ShouldContain("&issuer=Test%20Server");
        setup.QrCodeSvg.ShouldStartWith("<svg");
        (await security.BeginAuthenticatorSetupAsync(user.Id))!.Key.ShouldBe(setup.Key, "the key stays the same until it is confirmed");

        (await security.ConfirmAuthenticatorAsync(user.Id, "000000")).Succeeded.ShouldBeFalse();
        (await security.GetStatusAsync(user.Id))!.HasAuthenticator.ShouldBeFalse();

        var confirmed = await security.ConfirmAuthenticatorAsync(user.Id, CodeFor(setup));

        confirmed.Succeeded.ShouldBeTrue();
        confirmed.RecoveryCodes.ShouldNotBeNull();
        confirmed.RecoveryCodes.Count.ShouldBe(10);

        var status = await security.GetStatusAsync(user.Id);
        status!.HasAuthenticator.ShouldBeTrue();
        status.RecoveryCodesLeft.ShouldBe(10);
    }

    [Fact]
    public async Task AnAuthenticatorCode_WorksOnce()
    {
        using var scope = _services.CreateScope();
        var user = await CreateUser(scope, "carol");
        var security = Security(scope);
        var setup = await TurnOnAuthenticator(scope, user.Id);

        // The code that turned the app on is used up.
        (await security.VerifyAuthenticatorCodeAsync(user.Id, CodeFor(setup))).Succeeded.ShouldBeFalse();

        _clock.Advance(TimeSpan.FromSeconds(30));
        var code = CodeFor(setup);

        var first = await security.VerifyAuthenticatorCodeAsync(user.Id, code[..3] + " " + code[3..]);
        first.Succeeded.ShouldBeTrue();
        first.Methods.ShouldBe(["otp", "mfa"]);

        (await security.VerifyAuthenticatorCodeAsync(user.Id, code)).Succeeded.ShouldBeFalse("the same code again is a replay");

        // Nor does an older code that is still inside the clock allowance.
        _clock.Advance(TimeSpan.FromSeconds(30));
        (await security.VerifyAuthenticatorCodeAsync(user.Id, code)).Succeeded.ShouldBeFalse();
        (await security.VerifyAuthenticatorCodeAsync(user.Id, CodeFor(setup))).Succeeded.ShouldBeTrue();
    }

    [Fact]
    public async Task WrongCodes_LockTheAccount()
    {
        using var scope = _services.CreateScope();
        var user = await CreateUser(scope, "carol");
        var security = Security(scope);
        var setup = await TurnOnAuthenticator(scope, user.Id);
        _clock.Advance(TimeSpan.FromSeconds(30));

        UdapSecondStepResult last = UdapSecondStepResult.Failed;
        for (var attempt = 0; attempt < 5; attempt++)
        {
            last = await security.VerifyAuthenticatorCodeAsync(user.Id, "000000");
            last.Succeeded.ShouldBeFalse();
        }

        last.LockedOut.ShouldBeTrue();

        // A right code does not get through a locked account.
        (await security.VerifyAuthenticatorCodeAsync(user.Id, CodeFor(setup))).LockedOut.ShouldBeTrue();
    }

    [Fact]
    public async Task TheRightPassword_DoesNotGiveMoreGuessesAtTheCode()
    {
        using var scope = _services.CreateScope();
        var user = await CreateUser(scope, "carol");
        var security = Security(scope);
        var store = scope.ServiceProvider.GetRequiredService<IUdapUserStore>();
        await TurnOnAuthenticator(scope, user.Id);
        _clock.Advance(TimeSpan.FromSeconds(30));

        // Whoever knows the password sends it again between guesses.
        for (var attempt = 0; attempt < 4; attempt++)
        {
            (await store.ValidateCredentialsAsync("carol", "Correct-Horse-9")).ShouldNotBeNull();
            (await security.VerifyAuthenticatorCodeAsync(user.Id, "000000")).LockedOut.ShouldBeFalse();
        }

        (await store.ValidateCredentialsAsync("carol", "Correct-Horse-9")).ShouldNotBeNull();
        (await security.VerifyAuthenticatorCodeAsync(user.Id, "000000")).LockedOut.ShouldBeTrue();
        (await store.ValidateCredentialsAsync("carol", "Correct-Horse-9")).ShouldBeNull("a locked account does not get past the password");
    }

    [Fact]
    public async Task APassedSecondStep_ClearsTheWrongGuesses()
    {
        using var scope = _services.CreateScope();
        var user = await CreateUser(scope, "carol");
        var security = Security(scope);
        var setup = await TurnOnAuthenticator(scope, user.Id);
        _clock.Advance(TimeSpan.FromSeconds(30));

        for (var attempt = 0; attempt < 4; attempt++)
        {
            (await security.VerifyAuthenticatorCodeAsync(user.Id, "000000")).LockedOut.ShouldBeFalse();
        }

        (await security.VerifyAuthenticatorCodeAsync(user.Id, CodeFor(setup))).Succeeded.ShouldBeTrue();

        for (var attempt = 0; attempt < 4; attempt++)
        {
            (await security.VerifyAuthenticatorCodeAsync(user.Id, "000000")).LockedOut.ShouldBeFalse();
        }
    }

    [Fact]
    public async Task ARecoveryCode_WorksOnce()
    {
        using var scope = _services.CreateScope();
        var user = await CreateUser(scope, "carol");
        var security = Security(scope);
        var setup = await security.BeginAuthenticatorSetupAsync(user.Id);
        var codes = (await security.ConfirmAuthenticatorAsync(user.Id, CodeFor(setup!))).RecoveryCodes!;

        var first = await security.RedeemRecoveryCodeAsync(user.Id, " " + codes[0] + " ");
        first.Succeeded.ShouldBeTrue();
        first.Methods.ShouldBe(["mfa"]);

        (await security.RedeemRecoveryCodeAsync(user.Id, codes[0])).Succeeded.ShouldBeFalse();
        (await security.GetStatusAsync(user.Id))!.RecoveryCodesLeft.ShouldBe(9);

        var replaced = await security.RegenerateRecoveryCodesAsync(user.Id);
        replaced.Count.ShouldBe(10);
        (await security.RedeemRecoveryCodeAsync(user.Id, codes[1])).Succeeded.ShouldBeFalse("the old codes stop working");
        (await security.RedeemRecoveryCodeAsync(user.Id, replaced[0])).Succeeded.ShouldBeTrue();
    }

    [Fact]
    public async Task TheOnlySecondStep_CannotBeRemoved_WhenOneIsRequired()
    {
        using var scope = _services.CreateScope();
        var user = await CreateUser(scope, "carol");
        var security = Security(scope);
        await TurnOnAuthenticator(scope, user.Id);

        var removed = await security.RemoveAuthenticatorAsync(user.Id);

        removed.Succeeded.ShouldBeFalse();
        removed.Error.ShouldNotBeNull();
        (await security.GetStatusAsync(user.Id))!.HasAuthenticator.ShouldBeTrue();
    }

    [Fact]
    public async Task APasskeyAnswer_WithoutARequestFromThisServer_IsRefused()
    {
        using var scope = _services.CreateScope();
        var user = await CreateUser(scope, "carol");
        var security = Security(scope);
        var http = new DefaultHttpContext { RequestServices = scope.ServiceProvider };

        (await security.CompletePasskeySignInAsync(http, "{}")).ShouldBeNull();
        (await security.CompletePasskeyRegistrationAsync(http, user.Id, "{}", "My phone")).Succeeded.ShouldBeFalse();
    }

    // ---- helpers ----

    private static IUdapAccountSecurityService Security(IServiceScope scope)
        => scope.ServiceProvider.GetRequiredService<IUdapAccountSecurityService>();

    private static async Task<IdentityUser> CreateUser(IServiceScope scope, string username, string? id = null)
    {
        var user = new IdentityUser { UserName = username };
        if (id != null)
        {
            user.Id = id;
        }

        var result = await scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>().CreateAsync(user, "Correct-Horse-9");
        result.Succeeded.ShouldBeTrue(string.Join("; ", result.Errors.Select(e => e.Description)));

        return user;
    }

    private async Task<UdapAuthenticatorSetup> TurnOnAuthenticator(IServiceScope scope, string subjectId)
    {
        var security = Security(scope);
        var setup = await security.BeginAuthenticatorSetupAsync(subjectId);
        (await security.ConfirmAuthenticatorAsync(subjectId, CodeFor(setup!))).Succeeded.ShouldBeTrue();

        return setup!;
    }

    /// <summary>What an authenticator app holding this key shows now.</summary>
    private string CodeFor(UdapAuthenticatorSetup setup)
        => Totp.Compute(Totp.DecodeKey(setup.Key)!, Totp.StepAt(_clock.GetUtcNow()));

    private sealed class Clock : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UtcNow;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }
}
