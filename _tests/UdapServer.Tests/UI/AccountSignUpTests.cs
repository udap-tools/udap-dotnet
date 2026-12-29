#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Udap.UI.AspNetIdentity;
using Udap.UI.AspNetIdentity.Accounts;
using Udap.UI.AspNetIdentity.Security;
using Udap.UI.Services;

namespace UdapServer.Tests.UI;

/// <summary>Sign-up, email confirmation and password reset.</summary>
public sealed class AccountSignUpTests : IDisposable
{
    private const string Email = "dana@example.org";
    private const string Password = "a long enough password";

    private readonly SqliteConnection _connection = new("DataSource=:memory:");
    private readonly ServiceProvider _services;
    private readonly Mailbox _mailbox = new();
    private readonly Clock _clock = new();

    public AccountSignUpTests()
    {
        _connection.Open();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(_clock);
        services.AddSingleton<IUdapEmailSender>(_mailbox);
        services.AddUdapAspNetIdentity(b => b.UseSqlite(_connection), identity =>
            {
                identity.Password.RequiredLength = 12;
                identity.Password.RequireDigit = false;
                identity.Password.RequireLowercase = false;
                identity.Password.RequireUppercase = false;
                identity.Password.RequireNonAlphanumeric = false;
            })
            .AddUdapAccounts(options =>
            {
                options.AllowSignUp = true;
                options.ServerName = "Test Server";
            })
            .AddUdapAccountSecurity(options => options.Required = true);
        _services = services.BuildServiceProvider();

        using var scope = _services.CreateScope();
        scope.ServiceProvider.GetRequiredService<UdapIdentityDbContext>().Database.EnsureCreated();

        _services.GetRequiredService<UdapEmailOutbox>().StartAsync(CancellationToken.None).GetAwaiter().GetResult();
    }

    public void Dispose()
    {
        _services.GetRequiredService<UdapEmailOutbox>().StopAsync(CancellationToken.None).GetAwaiter().GetResult();
        _services.Dispose();
        _connection.Dispose();
    }

    [Fact]
    public async Task ANewAccount_CannotSignIn_UntilItsEmailAddressIsConfirmed()
    {
        using var scope = _services.CreateScope();
        var accounts = Accounts(scope);
        var store = scope.ServiceProvider.GetRequiredService<IUdapUserStore>();

        (await SignUp(accounts)).Succeeded.ShouldBeTrue();

        (await store.ValidateCredentialsAsync(Email, Password)).ShouldBeNull();

        var mail = await _mailbox.Next();
        mail.To.ShouldBe(Email);
        mail.Subject.ShouldContain("Confirm");
        var (userId, token) = LinkIn(mail.Body);

        (await accounts.ConfirmEmailAsync(userId, token + "x", Password)).ShouldBe(UdapEmailConfirmation.LinkNotValid);
        (await store.ValidateCredentialsAsync(Email, Password)).ShouldBeNull();

        // The link alone is not enough: whoever opens it must know the password the account was created with.
#pragma warning disable CS0618
        (await accounts.ConfirmEmailAsync(userId, token)).ShouldBeFalse();
#pragma warning restore CS0618
        (await accounts.ConfirmEmailAsync(userId, token, "somebody else's password")).ShouldBe(UdapEmailConfirmation.WrongPassword);
        (await accounts.ConfirmEmailAsync(userId, token, null)).ShouldBe(UdapEmailConfirmation.WrongPassword);
        (await store.ValidateCredentialsAsync(Email, Password)).ShouldBeNull();

        (await accounts.ConfirmEmailAsync(userId, token, Password)).ShouldBe(UdapEmailConfirmation.Confirmed);

        var user = await store.ValidateCredentialsAsync(Email, Password);
        user.ShouldNotBeNull();
        user.SubjectId.ShouldBe(userId);
        user.Claims.ShouldContain(c => c.Type == "email" && c.Value == Email);
        user.Claims.ShouldContain(c => c.Type == "email_verified" && c.Value == "true");
        user.Claims.ShouldContain(c => c.Type == "name" && c.Value == "Dana Example");

        // The new account still owes a second step.
        (await scope.ServiceProvider.GetRequiredService<IUdapAccountSecurityService>().GetStatusAsync(userId))!
            .AsksForSecondStep.ShouldBeTrue();
    }

    [Fact]
    public async Task SigningUpWithAnAddressThatHasAnAccount_AnswersTheSame_AndChangesNothing()
    {
        using var scope = _services.CreateScope();
        var accounts = Accounts(scope);
        var store = scope.ServiceProvider.GetRequiredService<IUdapUserStore>();

        await SignUp(accounts);
        var (userId, token) = LinkIn((await _mailbox.Next()).Body);
        await accounts.ConfirmEmailAsync(userId, token, Password);

        var again = await SignUp(accounts, password: "another long password");

        again.Succeeded.ShouldBeTrue();
        again.Errors.ShouldBeEmpty();

        var mail = await _mailbox.Next();
        mail.To.ShouldBe(Email);
        mail.Subject.ShouldContain("already");
        mail.Body.ShouldNotContain("token=");

        (await store.ValidateCredentialsAsync(Email, "another long password")).ShouldBeNull();
        (await store.ValidateCredentialsAsync(Email, Password)).ShouldNotBeNull();
        (await Users(scope).Users.CountAsync()).ShouldBe(1);
    }

    [Fact]
    public async Task AnAccountSomeoneElseCreatedWithMyAddress_BecomesMine_WhenISignUp()
    {
        using var scope = _services.CreateScope();
        var accounts = Accounts(scope);
        var store = scope.ServiceProvider.GetRequiredService<IUdapUserStore>();
        const string theirs = "the first person's password";

        // Someone who does not hold the mailbox signs up with the address first.
        await SignUp(accounts, password: theirs);
        var (userId, firstToken) = LinkIn((await _mailbox.Next()).Body);

        // Its owner opens that link without having asked for it: it confirms nothing for them.
        (await accounts.ConfirmEmailAsync(userId, firstToken, Password)).ShouldBe(UdapEmailConfirmation.WrongPassword);
        (await store.ValidateCredentialsAsync(Email, theirs)).ShouldBeNull();

        // The owner signs up: the account takes their password and the earlier link stops working.
        await SignUp(accounts);
        var (again, token) = LinkIn((await _mailbox.Next()).Body);
        again.ShouldBe(userId);

        (await accounts.ConfirmEmailAsync(userId, firstToken, theirs)).ShouldBe(UdapEmailConfirmation.LinkNotValid);
        (await accounts.ConfirmEmailAsync(userId, token, theirs)).ShouldBe(UdapEmailConfirmation.WrongPassword);
        (await accounts.ConfirmEmailAsync(userId, token, Password)).ShouldBe(UdapEmailConfirmation.Confirmed);

        (await store.ValidateCredentialsAsync(Email, theirs)).ShouldBeNull();
        (await store.ValidateCredentialsAsync(Email, Password)).ShouldNotBeNull();
        (await Users(scope).Users.CountAsync()).ShouldBe(1);
    }

    [Fact]
    public async Task ALinkSentForSomeoneElsesSignUp_DoesNotConfirmTheirPassword_ForTheOwner()
    {
        using var scope = _services.CreateScope();
        var accounts = Accounts(scope);
        var store = scope.ServiceProvider.GetRequiredService<IUdapUserStore>();
        const string theirs = "the second person's password";

        // The owner signs up, and before confirming, someone else signs up with the same address.
        await SignUp(accounts);
        var (userId, mine) = LinkIn((await _mailbox.Next()).Body);
        await SignUp(accounts, password: theirs);
        var (_, latest) = LinkIn((await _mailbox.Next()).Body);

        // The owner's own link is dead, and the newest one does not take the owner's password: the other
        // person's password is never confirmed by the owner.
        (await accounts.ConfirmEmailAsync(userId, mine, Password)).ShouldBe(UdapEmailConfirmation.LinkNotValid);
        (await accounts.ConfirmEmailAsync(userId, latest, Password)).ShouldBe(UdapEmailConfirmation.WrongPassword);
        (await store.ValidateCredentialsAsync(Email, theirs)).ShouldBeNull();
        (await store.ValidateCredentialsAsync(Email, Password)).ShouldBeNull();
    }

    [Theory]
    [InlineData("dana@example.org", "short")]
    [InlineData("not an address", Password)]
    [InlineData("dana@localhost", Password)]
    [InlineData("Dana <dana@example.org>", Password)]
    public async Task AWeakPasswordOrAMalformedAddress_IsRefused_WithoutAnAccountOrAnEmail(string email, string password)
    {
        using var scope = _services.CreateScope();

        var result = await SignUp(Accounts(scope), email, password);

        result.Succeeded.ShouldBeFalse();
        result.Errors.ShouldNotBeEmpty();
        (await Users(scope).Users.CountAsync()).ShouldBe(0);
        await _mailbox.ShouldStayEmpty();
    }

    [Fact]
    public async Task SignUp_IsRefused_WhenTheServerDoesNotAllowIt()
    {
        using var scope = _services.CreateScope();
        scope.ServiceProvider.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<UdapAccountOptions>>()
            .CurrentValue.AllowSignUp = false;

        (await SignUp(Accounts(scope))).Succeeded.ShouldBeFalse();
        (await Users(scope).Users.CountAsync()).ShouldBe(0);
    }

    [Fact]
    public async Task APasswordReset_NeedsTheLinkFromTheEmail_WorksOnce_AndLeavesTheSecondStepAlone()
    {
        using var scope = _services.CreateScope();
        var accounts = Accounts(scope);
        var store = scope.ServiceProvider.GetRequiredService<IUdapUserStore>();
        var users = Users(scope);

        await SignUp(accounts);
        var (userId, confirm) = LinkIn((await _mailbox.Next()).Body);
        await accounts.ConfirmEmailAsync(userId, confirm, Password);

        var user = (await users.FindByIdAsync(userId))!;
        await users.SetTwoFactorEnabledAsync(user, true);
        await users.SetLockoutEndDateAsync(user, _clock.GetUtcNow().AddMinutes(5));

        await accounts.RequestPasswordResetAsync(Email, ResetLink);
        var mail = await _mailbox.Next();
        mail.Subject.ShouldContain("Reset");
        var (resetUser, reset) = LinkIn(mail.Body);
        resetUser.ShouldBe(userId);

        // A confirmation token is not a reset token.
        (await accounts.ResetPasswordAsync(userId, confirm, "a brand new password")).Succeeded.ShouldBeFalse();
        (await accounts.ResetPasswordAsync(userId, reset, "short")).Succeeded.ShouldBeFalse();
        (await accounts.ResetPasswordAsync(userId, reset, "a brand new password")).Succeeded.ShouldBeTrue();

        (await store.ValidateCredentialsAsync(Email, Password)).ShouldBeNull();
        (await store.ValidateCredentialsAsync(Email, "a brand new password")).ShouldNotBeNull();

        // The link is spent, and the second step is as it was.
        (await accounts.ResetPasswordAsync(userId, reset, "yet another password")).Succeeded.ShouldBeFalse();
        (await users.GetTwoFactorEnabledAsync((await users.FindByIdAsync(userId))!)).ShouldBeTrue();
    }

    [Fact]
    public async Task APasswordReset_IsNotSent_ToAnUnknownAddress_AnUnconfirmedAccount_OrAUserFromAnIdentityProvider()
    {
        using var scope = _services.CreateScope();
        var accounts = Accounts(scope);

        await accounts.RequestPasswordResetAsync("nobody@example.org", ResetLink);

        await SignUp(accounts);
        await _mailbox.Next();
        await accounts.RequestPasswordResetAsync(Email, ResetLink);

        var external = await scope.ServiceProvider.GetRequiredService<IUdapUserStore>()
            .AutoProvisionAsync("https://idp.example", "user-1", []);
        await accounts.RequestPasswordResetAsync(external.Username!, ResetLink);

        await _mailbox.ShouldStayEmpty();
    }

    [Fact]
    public async Task OneAddress_IsSentAFewEmailsAnHour_AndNoMore()
    {
        using var scope = _services.CreateScope();
        var accounts = Accounts(scope);

        for (var i = 0; i < 6; i++)
        {
            (await SignUp(accounts)).Succeeded.ShouldBeTrue();
        }

        for (var i = 0; i < 3; i++)
        {
            await _mailbox.Next();
        }

        await _mailbox.ShouldStayEmpty();

        _clock.Now += TimeSpan.FromMinutes(61);
        await SignUp(accounts);
        await _mailbox.Next();
    }

    [Fact]
    public void EmailedLinks_StartWithTheConfiguredAddress_NotTheRequestsHost()
    {
        var request = new DefaultHttpContext().Request;
        request.Scheme = "https";
        request.Host = new HostString("attacker.example");

        new UdapAccountOptions { PublicOrigin = "https://login.example.org/" }.OriginFor(request).ShouldBe("https://login.example.org");
        new UdapAccountOptions().OriginFor(request).ShouldBe("https://attacker.example");
    }

    private static Task<UdapAccountResult> SignUp(IUdapAccountService accounts, string email = Email, string password = Password)
    {
        return accounts.SignUpAsync(email, password, "Dana Example",
            (userId, token) => $"https://server.example/confirm?userId={userId}&token={token}",
            "https://server.example/login");
    }

    private static string ResetLink(string userId, string token) => $"https://server.example/reset?userId={userId}&token={token}";

    private static (string UserId, string Token) LinkIn(string body)
    {
        var match = Regex.Match(body, @"userId=([^&\s]+)&token=([^\s]+)");
        match.Success.ShouldBeTrue(body);

        return (match.Groups[1].Value, match.Groups[2].Value);
    }

    private static IUdapAccountService Accounts(IServiceScope scope) => scope.ServiceProvider.GetRequiredService<IUdapAccountService>();

    private static UserManager<IdentityUser> Users(IServiceScope scope) => scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();

    private sealed class Mailbox : IUdapEmailSender
    {
        private readonly ConcurrentQueue<(string To, string Subject, string Body)> _mail = new();

        public Task SendAsync(string to, string subject, string body, CancellationToken ct = default)
        {
            _mail.Enqueue((to, subject, body));
            return Task.CompletedTask;
        }

        public async Task<(string To, string Subject, string Body)> Next()
        {
            for (var i = 0; i < 200; i++)
            {
                if (_mail.TryDequeue(out var mail))
                {
                    return mail;
                }

                await Task.Delay(25);
            }

            throw new ShouldAssertException("No email arrived.");
        }

        public async Task ShouldStayEmpty()
        {
            await Task.Delay(300);
            _mail.ShouldBeEmpty();
        }
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
