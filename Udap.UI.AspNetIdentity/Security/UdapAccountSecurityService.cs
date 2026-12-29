#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Buffers.Text;
using System.Text.Json;
using Duende.IdentityModel;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using QRCoder;
using Udap.UI.Services;

namespace Udap.UI.AspNetIdentity.Security;

/// <inheritdoc />
public class UdapAccountSecurityService<TUser> : IUdapAccountSecurityService
    where TUser : IdentityUser, new()
{
    // Where this service keeps its own values among the user's Identity tokens (AspNetUserTokens).
    private const string TokenProvider = "[UdapAccountSecurity]";
    private const string LastStepToken = "AuthenticatorLastStep";

    private const string PasskeyCookie = "udap.passkey";
    private const string RegistrationPurpose = "create";
    private const string SignInPurpose = "get";

    private readonly UserManager<TUser> _users;
    private readonly IPasskeyHandler<TUser> _passkeys;
    private readonly IUdapUserStore _udapUsers;
    private readonly ITimeLimitedDataProtector _protector;
    private readonly IOptionsMonitor<UdapAccountSecurityOptions> _options;
    private readonly TimeProvider _clock;
    private readonly ILogger<UdapAccountSecurityService<TUser>> _logger;

    public UdapAccountSecurityService(
        UserManager<TUser> users,
        IPasskeyHandler<TUser> passkeys,
        IUdapUserStore udapUsers,
        IDataProtectionProvider dataProtection,
        IOptionsMonitor<UdapAccountSecurityOptions> options,
        TimeProvider clock,
        ILogger<UdapAccountSecurityService<TUser>> logger)
    {
        _users = users;
        _passkeys = passkeys;
        _udapUsers = udapUsers;
        _protector = dataProtection.CreateProtector("Udap.UI.AspNetIdentity.Passkey.v1").ToTimeLimitedDataProtector();
        _options = options;
        _clock = clock;
        _logger = logger;
    }

    public async Task<UdapSecondStepStatus?> GetStatusAsync(string subjectId, CancellationToken ct = default)
    {
        var user = await _users.FindByIdAsync(subjectId);

        return user == null ? null : await StatusOf(user);
    }

    private async Task<UdapSecondStepStatus> StatusOf(TUser user)
    {
        var options = _options.CurrentValue;

        // A user without a password signs in through an identity provider; the second step is that provider's.
        var exempt = options.ExemptSubjects.Contains(user.Id) || user.PasswordHash == null;

        if (exempt)
        {
            // Nothing is read for a user who is never asked: such a user signs in the same way whether or not
            // the database has the passkey table yet.
            return new UdapSecondStepStatus(true, false, false, [], 0);
        }

        var passkeys = (await _users.GetPasskeysAsync(user))
            .OrderBy(p => p.CreatedAt)
            .Select(p => new UdapPasskey(
                Base64Url.EncodeToString(p.CredentialId),
                string.IsNullOrWhiteSpace(p.Name) ? "Passkey" : p.Name,
                p.CreatedAt,
                p.IsBackedUp))
            .ToList();

        return new UdapSecondStepStatus(
            exempt,
            options.Required && !exempt,
            await _users.GetTwoFactorEnabledAsync(user),
            passkeys,
            await _users.CountRecoveryCodesAsync(user));
    }

    // ---- authenticator app ----

    public async Task<UdapAuthenticatorSetup?> BeginAuthenticatorSetupAsync(string subjectId, CancellationToken ct = default)
    {
        var user = await _users.FindByIdAsync(subjectId);

        if (user == null || (await StatusOf(user)).Exempt)
        {
            return null;
        }

        var key = await _users.GetAuthenticatorKeyAsync(user);

        if (string.IsNullOrEmpty(key))
        {
            await _users.ResetAuthenticatorKeyAsync(user);
            key = await _users.GetAuthenticatorKeyAsync(user);
        }

        var options = _options.CurrentValue;
        var account = user.UserName ?? user.Id;
        var uri = $"otpauth://totp/{Uri.EscapeDataString(options.Issuer)}:{Uri.EscapeDataString(account)}" +
                  $"?secret={key}&issuer={Uri.EscapeDataString(options.Issuer)}&digits={Totp.Digits}&period={Totp.StepSeconds}";

        return new UdapAuthenticatorSetup(Grouped(key!), uri, QrCodeSvg(uri));
    }

    public async Task<UdapEnrollmentResult> ConfirmAuthenticatorAsync(string subjectId, string? code, CancellationToken ct = default)
    {
        var user = await _users.FindByIdAsync(subjectId);

        if (user == null || (await StatusOf(user)).Exempt)
        {
            return UdapEnrollmentResult.Failed("An authenticator app cannot be set up for this account.");
        }

        if (await AcceptAuthenticatorCode(user, code) == null)
        {
            return UdapEnrollmentResult.Failed("That code is not right. Check the app shows this account, and enter the newest code.");
        }

        Require(await _users.SetTwoFactorEnabledAsync(user, true), "turn the authenticator app on");

        _logger.LogInformation("User {SubjectId} set up an authenticator app", user.Id);

        return new UdapEnrollmentResult(true, RecoveryCodes: await RecoveryCodesIfNone(user));
    }

    public async Task<UdapEnrollmentResult> RemoveAuthenticatorAsync(string subjectId, CancellationToken ct = default)
    {
        var user = await _users.FindByIdAsync(subjectId);

        if (user == null)
        {
            return UdapEnrollmentResult.Failed("Unknown account.");
        }

        var status = await StatusOf(user);

        if (status.Required && status.Passkeys.Count == 0)
        {
            return UdapEnrollmentResult.Failed("This is your only second step. Add a passkey first, then remove the authenticator app.");
        }

        Require(await _users.SetTwoFactorEnabledAsync(user, false), "turn the authenticator app off");

        // A new key next time: the old one may be why the user is removing it.
        Require(await _users.ResetAuthenticatorKeyAsync(user), "reset the authenticator key");
        await _users.RemoveAuthenticationTokenAsync(user, TokenProvider, LastStepToken);

        _logger.LogInformation("User {SubjectId} removed their authenticator app", user.Id);

        return new UdapEnrollmentResult(true);
    }

    public async Task<IReadOnlyList<string>> RegenerateRecoveryCodesAsync(string subjectId, CancellationToken ct = default)
    {
        var user = await _users.FindByIdAsync(subjectId);

        if (user == null || !(await StatusOf(user)).HasSecondStep)
        {
            return [];
        }

        return await NewRecoveryCodes(user);
    }

    // ---- at sign-in ----

    public async Task<UdapSecondStepResult> VerifyAuthenticatorCodeAsync(string subjectId, string? code, CancellationToken ct = default)
    {
        var user = await _users.FindByIdAsync(subjectId);

        if (user == null || !await _users.GetTwoFactorEnabledAsync(user))
        {
            return UdapSecondStepResult.Failed;
        }

        return await Attempt(user, async () => await AcceptAuthenticatorCode(user, code) != null,
            [OidcConstants.AuthenticationMethods.OneTimePassword, OidcConstants.AuthenticationMethods.MultiFactorAuthentication]);
    }

    public async Task<UdapSecondStepResult> RedeemRecoveryCodeAsync(string subjectId, string? code, CancellationToken ct = default)
    {
        var user = await _users.FindByIdAsync(subjectId);

        if (user == null || string.IsNullOrWhiteSpace(code))
        {
            return UdapSecondStepResult.Failed;
        }

        // A recovery code is something the user has, like the authenticator it stands in for.
        return await Attempt(user, async () => (await _users.RedeemTwoFactorRecoveryCodeAsync(user, code.Trim())).Succeeded,
            [OidcConstants.AuthenticationMethods.MultiFactorAuthentication]);
    }

    private async Task<UdapSecondStepResult> Attempt(TUser user, Func<Task<bool>> check, IReadOnlyCollection<string> methods)
    {
        var lockout = _users.SupportsUserLockout && await _users.GetLockoutEnabledAsync(user);

        if (lockout && await _users.IsLockedOutAsync(user))
        {
            return UdapSecondStepResult.Locked;
        }

        if (await check())
        {
            if (lockout)
            {
                await _users.ResetAccessFailedCountAsync(user);
            }

            return new UdapSecondStepResult(true, false, methods);
        }

        if (lockout)
        {
            await _users.AccessFailedAsync(user);

            if (await _users.IsLockedOutAsync(user))
            {
                _logger.LogWarning("User {SubjectId} is locked out after wrong second step attempts", user.Id);
                return UdapSecondStepResult.Locked;
            }
        }

        return UdapSecondStepResult.Failed;
    }

    /// <summary>
    /// Returns the time step the code is valid for when it is right and that step, or a later one, has not been
    /// used already. The step is then recorded, so the same code does not work twice.
    /// </summary>
    private async Task<long?> AcceptAuthenticatorCode(TUser user, string? code)
    {
        var key = Totp.DecodeKey(await _users.GetAuthenticatorKeyAsync(user));
        var digits = code?.Replace(" ", string.Empty).Replace("-", string.Empty);

        if (key == null || Totp.Match(key, digits, _clock.GetUtcNow()) is not { } step)
        {
            return null;
        }

        var last = await _users.GetAuthenticationTokenAsync(user, TokenProvider, LastStepToken);

        if (long.TryParse(last, out var lastStep) && step <= lastStep)
        {
            _logger.LogWarning("User {SubjectId} presented an authenticator code that was already used", user.Id);
            return null;
        }

        Require(await _users.SetAuthenticationTokenAsync(user, TokenProvider, LastStepToken, step.ToString()), "record the authenticator code");

        return step;
    }

    private async Task<IReadOnlyList<string>?> RecoveryCodesIfNone(TUser user)
    {
        return await _users.CountRecoveryCodesAsync(user) == 0 ? await NewRecoveryCodes(user) : null;
    }

    private async Task<IReadOnlyList<string>> NewRecoveryCodes(TUser user)
    {
        var codes = await _users.GenerateNewTwoFactorRecoveryCodesAsync(user, _options.CurrentValue.RecoveryCodeCount);

        return codes?.ToList() ?? [];
    }

    // ---- passkeys ----

    public async Task<string?> BeginPasskeyRegistrationAsync(HttpContext httpContext, string subjectId)
    {
        var user = await _users.FindByIdAsync(subjectId);

        if (user == null)
        {
            return null;
        }

        var status = await StatusOf(user);

        if (status.Exempt || status.Passkeys.Count >= _options.CurrentValue.MaxPasskeys)
        {
            return null;
        }

        var udapUser = await _udapUsers.FindBySubjectAsync(user.Id, httpContext.RequestAborted);
        var displayName = udapUser?.Claims.FirstOrDefault(c => c.Type == JwtClaimTypes.Name)?.Value;
        var account = user.UserName ?? user.Id;

        var result = await _passkeys.MakeCreationOptionsAsync(
            new PasskeyUserEntity { Id = user.Id, Name = account, DisplayName = string.IsNullOrWhiteSpace(displayName) ? account : displayName },
            httpContext);

        KeepCeremony(httpContext, new Ceremony(RegistrationPurpose, user.Id, result.AttestationState));

        return result.CreationOptionsJson;
    }

    public async Task<UdapEnrollmentResult> CompletePasskeyRegistrationAsync(HttpContext httpContext, string subjectId, string credentialJson, string? name)
    {
        var ceremony = TakeCeremony(httpContext, RegistrationPurpose);
        var user = await _users.FindByIdAsync(subjectId);

        if (ceremony == null || user == null || ceremony.SubjectId != user.Id)
        {
            return UdapEnrollmentResult.Failed("The passkey request ran out of time. Try again.");
        }

        var status = await StatusOf(user);

        if (status.Exempt || status.Passkeys.Count >= _options.CurrentValue.MaxPasskeys)
        {
            return UdapEnrollmentResult.Failed("A passkey cannot be added to this account.");
        }

        var result = await _passkeys.PerformAttestationAsync(new PasskeyAttestationContext
        {
            HttpContext = httpContext,
            CredentialJson = credentialJson,
            AttestationState = ceremony.State
        });

        // The passkey is created for the user id this server put in the options; it must be this user's.
        if (!result.Succeeded || result.UserEntity.Id != user.Id)
        {
            _logger.LogWarning(result.Succeeded ? null : result.Failure, "A passkey for user {SubjectId} was not accepted", user.Id);
            return UdapEnrollmentResult.Failed("That passkey could not be added. Try again, or use another device.");
        }

        result.Passkey.Name = CleanName(name) ?? $"Passkey added {_clock.GetUtcNow():yyyy-MM-dd}";
        Require(await _users.AddOrUpdatePasskeyAsync(user, result.Passkey), "store the passkey");

        _logger.LogInformation("User {SubjectId} added a passkey", user.Id);

        return new UdapEnrollmentResult(true, RecoveryCodes: await RecoveryCodesIfNone(user));
    }

    public async Task<string> BeginPasskeySignInAsync(HttpContext httpContext, string? subjectId = null)
    {
        var user = subjectId == null ? null : await _users.FindByIdAsync(subjectId);
        var result = await _passkeys.MakeRequestOptionsAsync(user, httpContext);

        KeepCeremony(httpContext, new Ceremony(SignInPurpose, user?.Id, result.AssertionState));

        return result.RequestOptionsJson;
    }

    public async Task<UdapPasskeySignIn?> CompletePasskeySignInAsync(HttpContext httpContext, string credentialJson, string? expectedSubjectId = null)
    {
        var ceremony = TakeCeremony(httpContext, SignInPurpose);

        if (ceremony == null || ceremony.SubjectId != expectedSubjectId)
        {
            return null;
        }

        var result = await _passkeys.PerformAssertionAsync(new PasskeyAssertionContext
        {
            HttpContext = httpContext,
            CredentialJson = credentialJson,
            AssertionState = ceremony.State
        });

        if (!result.Succeeded)
        {
            _logger.LogInformation(result.Failure, "A passkey sign-in was not accepted");
            return null;
        }

        var user = result.User;

        if (expectedSubjectId != null && user.Id != expectedSubjectId)
        {
            return null;
        }

        if ((await StatusOf(user)).Exempt)
        {
            return null;
        }

        if (_users.SupportsUserLockout && await _users.GetLockoutEnabledAsync(user) && await _users.IsLockedOutAsync(user))
        {
            return null;
        }

        // Keeps the signature counter, which is how a copied passkey is noticed.
        Require(await _users.AddOrUpdatePasskeyAsync(user, result.Passkey), "update the passkey");

        // A passed second step: earlier wrong passwords and codes no longer count against the account.
        if (_users.SupportsUserLockout && await _users.GetLockoutEnabledAsync(user))
        {
            await _users.ResetAccessFailedCountAsync(user);
        }

        var udapUser = await _udapUsers.FindBySubjectAsync(user.Id, httpContext.RequestAborted);

        if (udapUser == null)
        {
            return null;
        }

        // "swk": a key a password manager keeps and copies between devices; "hwk": a key that stays on one
        // device. "user": the person was present. With the device's own check of the person (a PIN, a
        // fingerprint), which this server requires by default, that is two factors.
        var methods = new List<string> { result.Passkey.IsBackupEligible ? "swk" : "hwk", "user" };

        if (result.Passkey.IsUserVerified)
        {
            methods.Add(OidcConstants.AuthenticationMethods.MultiFactorAuthentication);
        }

        return new UdapPasskeySignIn(udapUser, methods);
    }

    public async Task<bool> RenamePasskeyAsync(string subjectId, string passkeyId, string? name, CancellationToken ct = default)
    {
        var user = await _users.FindByIdAsync(subjectId);
        var credentialId = CredentialId(passkeyId);
        var cleaned = CleanName(name);

        if (user == null || credentialId == null || cleaned == null || await _users.GetPasskeyAsync(user, credentialId) is not { } passkey)
        {
            return false;
        }

        passkey.Name = cleaned;

        return (await _users.AddOrUpdatePasskeyAsync(user, passkey)).Succeeded;
    }

    public async Task<UdapEnrollmentResult> RemovePasskeyAsync(string subjectId, string passkeyId, CancellationToken ct = default)
    {
        var user = await _users.FindByIdAsync(subjectId);
        var credentialId = CredentialId(passkeyId);

        if (user == null || credentialId == null || await _users.GetPasskeyAsync(user, credentialId) == null)
        {
            return UdapEnrollmentResult.Failed("That passkey is not on this account.");
        }

        var status = await StatusOf(user);

        if (status.Required && !status.HasAuthenticator && status.Passkeys.Count == 1)
        {
            return UdapEnrollmentResult.Failed("This is your only second step. Add another passkey or an authenticator app first.");
        }

        Require(await _users.RemovePasskeyAsync(user, credentialId), "remove the passkey");

        _logger.LogInformation("User {SubjectId} removed a passkey", user.Id);

        return new UdapEnrollmentResult(true);
    }

    // ---- helpers ----

    private sealed record Ceremony(string Purpose, string? SubjectId, string? State);

    /// <summary>
    /// The challenge of a passkey request is kept in the browser, encrypted and for a few minutes, so any
    /// instance of the server can finish what another started.
    /// </summary>
    private void KeepCeremony(HttpContext httpContext, Ceremony ceremony)
    {
        var lifetime = _options.CurrentValue.PasskeyCeremonyLifetime;

        httpContext.Response.Cookies.Append(
            PasskeyCookie,
            _protector.Protect(JsonSerializer.Serialize(ceremony), lifetime),
            new CookieOptions
            {
                HttpOnly = true,
                Secure = true,
                SameSite = SameSiteMode.Strict,
                IsEssential = true,
                MaxAge = lifetime,
                Path = "/"
            });
    }

    /// <summary>Reads the kept challenge and removes it: an answer is checked once.</summary>
    private Ceremony? TakeCeremony(HttpContext httpContext, string purpose)
    {
        if (!httpContext.Request.Cookies.TryGetValue(PasskeyCookie, out var value) || string.IsNullOrEmpty(value))
        {
            return null;
        }

        httpContext.Response.Cookies.Delete(PasskeyCookie, new CookieOptions { Secure = true, SameSite = SameSiteMode.Strict, Path = "/" });

        try
        {
            var ceremony = JsonSerializer.Deserialize<Ceremony>(_protector.Unprotect(value));

            return ceremony?.Purpose == purpose ? ceremony : null;
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or JsonException)
        {
            return null;
        }
    }

    private static byte[]? CredentialId(string passkeyId)
    {
        try
        {
            return Base64Url.DecodeFromChars(passkeyId);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static string? CleanName(string? name)
    {
        var cleaned = new string((name ?? string.Empty).Where(c => !char.IsControl(c)).ToArray()).Trim();

        return cleaned.Length == 0 ? null : cleaned.Length > 64 ? cleaned[..64] : cleaned;
    }

    private static string Grouped(string key)
    {
        return string.Join(' ', key.ToLowerInvariant().Chunk(4).Select(chunk => new string(chunk)));
    }

    private static string QrCodeSvg(string text)
    {
        using var data = QRCodeGenerator.GenerateQrCode(text, QRCodeGenerator.ECCLevel.M);
        using var code = new SvgQRCode(data);

        // Black on white whatever the page's colours are: phone cameras need the contrast.
        return code.GetGraphic(6, "#000000", "#ffffff", drawQuietZones: true, SvgQRCode.SizingMode.ViewBoxAttribute);
    }

    private static void Require(IdentityResult result, string action)
    {
        if (!result.Succeeded)
        {
            throw new InvalidOperationException(
                $"Could not {action}: {string.Join("; ", result.Errors.Select(e => e.Description))}");
        }
    }
}
