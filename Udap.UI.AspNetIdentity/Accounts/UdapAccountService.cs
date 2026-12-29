#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using System.Text;
using Duende.IdentityModel;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Udap.UI.AspNetIdentity.Accounts;

/// <summary>How people get an account of their own on a server that signs users in with Udap.UI.AspNetIdentity.</summary>
public class UdapAccountOptions
{
    /// <summary>People may create an account themselves. Default false.</summary>
    public bool AllowSignUp { get; set; }

    /// <summary>The server's name in the emails it sends.</summary>
    public string ServerName { get; set; } = "UDAP";

    /// <summary>
    /// The server's address as people reach it, for example <c>https://login.example.org</c>: the start of
    /// the links in the emails. Set it on a deployed server. When it is not set the links start with the
    /// address of the request that asked for the email, which a server that answers to any Host header must
    /// not rely on: a forged Host would put someone else's address in a reset email.
    /// </summary>
    public string? PublicOrigin { get; set; }

    /// <summary>The start of an emailed link: <see cref="PublicOrigin"/>, or else the request's own address.</summary>
    public string OriginFor(HttpRequest request)
    {
        return string.IsNullOrWhiteSpace(PublicOrigin)
            ? $"{request.Scheme}://{request.Host}"
            : PublicOrigin.TrimEnd('/');
    }

    /// <summary>
    /// The most account emails one address is sent in an hour, so the forms cannot be used to flood someone's
    /// mailbox. Default 3.
    /// </summary>
    public int MaxEmailsPerAddressPerHour { get; set; } = 3;

    /// <summary>
    /// The most account emails this server instance sends in an hour, to everyone. It bounds what a script
    /// filling in the forms can make the server send, and how many unconfirmed accounts it can create. Default 200.
    /// </summary>
    public int MaxEmailsPerHour { get; set; } = 200;
}

/// <summary>Counts the account emails of the last hour. One per server instance.</summary>
public class UdapEmailBudget
{
    private readonly Lock _lock = new();
    private readonly Queue<(DateTimeOffset At, string To)> _sent = new();
    private readonly TimeProvider _clock;

    public UdapEmailBudget(TimeProvider clock)
    {
        _clock = clock;
    }

    /// <summary>Records an email to <paramref name="to"/> when both limits allow one more, and says whether it did.</summary>
    public bool TrySpend(string to, UdapAccountOptions options)
    {
        var now = _clock.GetUtcNow();
        var address = to.Trim().ToLowerInvariant();

        lock (_lock)
        {
            while (_sent.Count != 0 && now - _sent.Peek().At >= TimeSpan.FromHours(1))
            {
                _sent.Dequeue();
            }

            if (_sent.Count >= options.MaxEmailsPerHour || _sent.Count(e => e.To == address) >= options.MaxEmailsPerAddressPerHour)
            {
                return false;
            }

            _sent.Enqueue((now, address));
            return true;
        }
    }

    /// <summary>Whether the server may still send to anyone this hour.</summary>
    public bool HasRoom(UdapAccountOptions options)
    {
        var now = _clock.GetUtcNow();

        lock (_lock)
        {
            return _sent.Count(e => now - e.At < TimeSpan.FromHours(1)) < options.MaxEmailsPerHour;
        }
    }
}

/// <summary>
/// Sign-up, email confirmation and password reset for users kept in ASP.NET Core Identity. Pages call it; it
/// holds no markup decisions. It never says whether an email address has an account: the answer to "sign up"
/// and to "I forgot my password" is the same whoever asks, and what differs is the email that address receives.
/// </summary>
public interface IUdapAccountService
{
    /// <summary>
    /// Creates an account that cannot sign in until its email address is confirmed, and emails the confirmation
    /// link. When the address already has an account, that address is told so instead. Fails only when the
    /// input itself is not acceptable (a weak password, a malformed address).
    /// </summary>
    /// <param name="email">The person's email address. It is also their username.</param>
    /// <param name="password">The password they chose.</param>
    /// <param name="name">Their name, as tokens will carry it.</param>
    /// <param name="confirmationLink">Builds the link in the email from the user id and the encoded token.</param>
    /// <param name="signInLink">The login page, for the email to someone who already has an account.</param>
    Task<UdapAccountResult> SignUpAsync(string email, string password, string? name, Func<string, string, string> confirmationLink, string signInLink, CancellationToken ct = default);

    /// <summary>
    /// Confirms the address from the link in the email, without asking who opened it. An account that has a
    /// password is refused: use the overload that takes the password.
    /// </summary>
    [Obsolete("The link alone does not show that the person who opened it chose the account's password. Use the overload that takes the password.")]
    Task<bool> ConfirmEmailAsync(string? userId, string? token, CancellationToken ct = default);

    /// <summary>
    /// Confirms the address from the link in the email, for the person who chose the account's password. The
    /// link shows they hold the mailbox, the password that the account is theirs: an account someone else
    /// created with this address cannot be confirmed by its owner opening a link they did not ask for.
    /// </summary>
    Task<UdapEmailConfirmation> ConfirmEmailAsync(string? userId, string? token, string? password, CancellationToken ct = default)
        => throw new NotSupportedException("This account service does not confirm an email address with the account's password.");

    /// <summary>Emails a password reset link when the address has an account with a password. Says nothing either way.</summary>
    Task RequestPasswordResetAsync(string email, Func<string, string, string> resetLink, CancellationToken ct = default);

    /// <summary>
    /// Sets a new password from the link in the email. The second step of the person's sign-in is not
    /// affected: a new password alone still does not sign them in.
    /// </summary>
    Task<UdapAccountResult> ResetPasswordAsync(string? userId, string? token, string newPassword, CancellationToken ct = default);
}

/// <summary>What became of a request to confirm an email address.</summary>
public enum UdapEmailConfirmation
{
    /// <summary>The address is confirmed; the account can sign in.</summary>
    Confirmed,

    /// <summary>The link is not one this server sent for this account, or it is too old.</summary>
    LinkNotValid,

    /// <summary>The link is good and the password is not the account's.</summary>
    WrongPassword
}

/// <param name="Succeeded">The request was accepted.</param>
/// <param name="Errors">What is wrong with the input, in words that can be shown to the person.</param>
public sealed record UdapAccountResult(bool Succeeded, IReadOnlyList<string> Errors)
{
    public static readonly UdapAccountResult Success = new(true, []);

    public static UdapAccountResult Failed(IEnumerable<string> errors) => new(false, errors.ToList());
}

/// <inheritdoc />
public class UdapAccountService<TUser> : IUdapAccountService
    where TUser : IdentityUser, new()
{
    private readonly UserManager<TUser> _users;
    private readonly UdapEmailOutbox _outbox;
    private readonly UdapEmailBudget _budget;
    private readonly IOptionsMonitor<UdapAccountOptions> _options;
    private readonly ILogger<UdapAccountService<TUser>> _logger;

    public UdapAccountService(
        UserManager<TUser> users,
        UdapEmailOutbox outbox,
        UdapEmailBudget budget,
        IOptionsMonitor<UdapAccountOptions> options,
        ILogger<UdapAccountService<TUser>> logger)
    {
        _users = users;
        _outbox = outbox;
        _budget = budget;
        _options = options;
        _logger = logger;
    }

    public async Task<UdapAccountResult> SignUpAsync(string email, string password, string? name, Func<string, string, string> confirmationLink, string signInLink, CancellationToken ct = default)
    {
        var options = _options.CurrentValue;

        if (!options.AllowSignUp)
        {
            return UdapAccountResult.Failed(["Accounts cannot be created here."]);
        }

        email = email.Trim();

        if (!MailAddressIsPlain(email))
        {
            return UdapAccountResult.Failed(["Enter an email address, like name@example.org."]);
        }

        // Checked before looking the address up, so a weak password gets the same answer whether or not the
        // address has an account.
        var passwordErrors = await PasswordErrors(new TUser { UserName = email, Email = email }, password);
        if (passwordErrors.Count != 0)
        {
            return UdapAccountResult.Failed(passwordErrors);
        }

        // An account made here has its email address as its username, which is unique. Users who came through
        // an identity provider may share an address; they are not looked at.
        var existing = await _users.FindByNameAsync(email);

        if (existing != null)
        {
            // The work a new account costs, so the answer takes as long either way.
            _users.PasswordHasher.HashPassword(existing, password);

            if (existing.Email != null && !existing.EmailConfirmed && existing.PasswordHash != null)
            {
                // Signed up before and never confirmed: nobody has shown yet that the address is theirs, so
                // the account is whoever signs up last. It takes this password, and the links sent before
                // stop working with the security stamp, so a link only ever confirms the password of the
                // sign-up it was sent for.
                existing.PasswordHash = _users.PasswordHasher.HashPassword(existing, password);
                await _users.UpdateSecurityStampAsync(existing);
                await SendConfirmation(existing, confirmationLink);
            }
            else if (existing.Email != null)
            {
                Send(existing.Email, $"You already have a {options.ServerName} account",
                    $"Someone, probably you, tried to create a {options.ServerName} account with this email address. " +
                    $"It already has one.\n\nSign in here:\n{signInLink}\n\n" +
                    "If you forgot your password, choose \"Forgot your password?\" on that page.\n\n" +
                    "If this was not you, you can ignore this email. Nothing was changed.");
            }

            return UdapAccountResult.Success;
        }

        // No account is made that could not be sent its confirmation link.
        if (!_budget.HasRoom(options))
        {
            _logger.LogWarning("The hourly limit of account emails is reached; a sign-up was not acted on");
            return UdapAccountResult.Success;
        }

        var user = new TUser { UserName = email, Email = email };
        var created = await _users.CreateAsync(user, password);

        if (!created.Succeeded)
        {
            return UdapAccountResult.Failed(created.Errors.Select(e => e.Description));
        }

        var claims = new List<Claim> { new(JwtClaimTypes.Email, email) };
        if (CleanName(name) is { } cleaned)
        {
            claims.Add(new Claim(JwtClaimTypes.Name, cleaned));
        }

        await _users.AddClaimsAsync(user, claims);

        _logger.LogInformation("Account {SubjectId} was created by sign-up; its email address is not confirmed yet", user.Id);

        await SendConfirmation(user, confirmationLink);

        return UdapAccountResult.Success;
    }

    [Obsolete("Use the overload that takes the password.")]
    public async Task<bool> ConfirmEmailAsync(string? userId, string? token, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(userId) || Decode(token) is not { } decoded || await _users.FindByIdAsync(userId) is not { } user)
        {
            return false;
        }

        if (user.EmailConfirmed)
        {
            return true;
        }

        // An account with a password is confirmed by the person who chose it, and by nobody else.
        return user.PasswordHash == null && await Confirm(user, decoded);
    }

    public async Task<UdapEmailConfirmation> ConfirmEmailAsync(string? userId, string? token, string? password, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(userId) || Decode(token) is not { } decoded || await _users.FindByIdAsync(userId) is not { } user)
        {
            return UdapEmailConfirmation.LinkNotValid;
        }

        if (user.EmailConfirmed)
        {
            return UdapEmailConfirmation.Confirmed;
        }

        // The link first: the password is only looked at for someone who holds the mailbox.
        if (!await _users.VerifyUserTokenAsync(user, _users.Options.Tokens.EmailConfirmationTokenProvider, UserManager<TUser>.ConfirmEmailTokenPurpose, decoded))
        {
            return UdapEmailConfirmation.LinkNotValid;
        }

        if (string.IsNullOrEmpty(password) || !await _users.CheckPasswordAsync(user, password))
        {
            _logger.LogInformation("Account {SubjectId} was not confirmed: the link is good and the password is not the account's", user.Id);
            return UdapEmailConfirmation.WrongPassword;
        }

        return await Confirm(user, decoded) ? UdapEmailConfirmation.Confirmed : UdapEmailConfirmation.LinkNotValid;
    }

    private async Task<bool> Confirm(TUser user, string decoded)
    {
        var result = await _users.ConfirmEmailAsync(user, decoded);

        if (result.Succeeded)
        {
            await _users.AddClaimAsync(user, new Claim(JwtClaimTypes.EmailVerified, "true", ClaimValueTypes.Boolean));
            _logger.LogInformation("Account {SubjectId} confirmed its email address", user.Id);
        }

        return result.Succeeded;
    }

    public async Task RequestPasswordResetAsync(string email, Func<string, string, string> resetLink, CancellationToken ct = default)
    {
        var options = _options.CurrentValue;
        var user = await _users.FindByNameAsync(email.Trim());

        // Only an account that has a password and a confirmed address: a reset link must not become a way to
        // confirm an address, or to put a password on an account that signs in through an identity provider.
        if (user?.Email == null || !user.EmailConfirmed || user.PasswordHash == null)
        {
            return;
        }

        var token = Encode(await _users.GeneratePasswordResetTokenAsync(user));

        Send(user.Email, $"Reset your {options.ServerName} password",
            $"Someone, probably you, asked to reset the password of your {options.ServerName} account.\n\n" +
            $"Choose a new password here:\n{resetLink(user.Id, token)}\n\n" +
            "The link works once and for a limited time. Your second step (authenticator app or passkey) is not changed.\n\n" +
            "If this was not you, you can ignore this email. Your password stays as it is.");
    }

    public async Task<UdapAccountResult> ResetPasswordAsync(string? userId, string? token, string newPassword, CancellationToken ct = default)
    {
        const string badLink = "This link is not valid any more. Ask for a new one.";

        if (string.IsNullOrEmpty(userId) || Decode(token) is not { } decoded || await _users.FindByIdAsync(userId) is not { } user)
        {
            return UdapAccountResult.Failed([badLink]);
        }

        if (!user.EmailConfirmed || user.PasswordHash == null)
        {
            return UdapAccountResult.Failed([badLink]);
        }

        var result = await _users.ResetPasswordAsync(user, decoded, newPassword);

        if (!result.Succeeded)
        {
            return UdapAccountResult.Failed(result.Errors.Select(e => e.Code == "InvalidToken" ? badLink : e.Description));
        }

        // The person proved they hold the mailbox; an earlier lockout from wrong passwords ends.
        if (_users.SupportsUserLockout)
        {
            await _users.SetLockoutEndDateAsync(user, null);
            await _users.ResetAccessFailedCountAsync(user);
        }

        _logger.LogInformation("Account {SubjectId} reset its password", user.Id);

        return UdapAccountResult.Success;
    }

    private async Task SendConfirmation(TUser user, Func<string, string, string> confirmationLink)
    {
        var options = _options.CurrentValue;
        var token = Encode(await _users.GenerateEmailConfirmationTokenAsync(user));

        Send(user.Email!, $"Confirm your email address for {options.ServerName}",
            $"Welcome. To finish creating your {options.ServerName} account, confirm this email address:\n\n" +
            $"{confirmationLink(user.Id, token)}\n\n" +
            "You will be asked for the password you chose. After that, sign in and set up the second step of your sign-in (an authenticator app or a passkey).\n\n" +
            "If you did not create this account, you can ignore this email: nobody can use it without this link and its password.");
    }

    /// <summary>Queued, not awaited: the answer must not depend on whose address it was, in words or in time.</summary>
    private void Send(string to, string subject, string body)
    {
        if (!_budget.TrySpend(to, _options.CurrentValue) || !_outbox.Post(to, subject, body))
        {
            _logger.LogWarning("The limit of account emails is reached; \"{Subject}\" was not sent", subject);
        }
    }

    private async Task<List<string>> PasswordErrors(TUser user, string password)
    {
        var errors = new List<string>();

        foreach (var validator in _users.PasswordValidators)
        {
            var result = await validator.ValidateAsync(_users, user, password);
            errors.AddRange(result.Errors.Select(e => e.Description));
        }

        return errors;
    }

    private static bool MailAddressIsPlain(string email)
    {
        return email.Length <= 254
               && !email.Any(char.IsWhiteSpace)
               && System.Net.Mail.MailAddress.TryCreate(email, out var parsed)
               && parsed.Address == email
               && parsed.Host.Contains('.');
    }

    private static string? CleanName(string? name)
    {
        var cleaned = new string((name ?? string.Empty).Where(c => !char.IsControl(c)).ToArray()).Trim();

        return cleaned.Length == 0 ? null : cleaned.Length > 100 ? cleaned[..100] : cleaned;
    }

    private static string Encode(string token) => WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(token));

    private static string? Decode(string? token)
    {
        if (string.IsNullOrEmpty(token))
        {
            return null;
        }

        try
        {
            return Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(token));
        }
        catch (FormatException)
        {
            return null;
        }
    }
}
