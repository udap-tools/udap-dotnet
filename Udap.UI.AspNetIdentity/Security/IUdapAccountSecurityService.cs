#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Http;
using Udap.UI.Services;

namespace Udap.UI.AspNetIdentity.Security;

/// <summary>
/// The second step of signing in, for users kept in ASP.NET Core Identity: an authenticator app (one-time
/// codes), passkeys, and recovery codes. Pages call it; it holds no markup decisions. Users are named by their
/// subject id.
/// </summary>
public interface IUdapAccountSecurityService
{
    /// <summary>What the user has set up, and whether a second step is asked of them. Null for an unknown user.</summary>
    Task<UdapSecondStepStatus?> GetStatusAsync(string subjectId, CancellationToken ct = default);

    // ---- authenticator app ----

    /// <summary>
    /// The key to put in an authenticator app, as text and as a QR code. The key is created on the first call and
    /// stays the same until the app is confirmed or removed. Null when the user may not set one up.
    /// </summary>
    Task<UdapAuthenticatorSetup?> BeginAuthenticatorSetupAsync(string subjectId, CancellationToken ct = default);

    /// <summary>
    /// Turns the authenticator app on once the user proves the app works by entering a code from it. Returns new
    /// recovery codes when the user had none; they are shown once.
    /// </summary>
    Task<UdapEnrollmentResult> ConfirmAuthenticatorAsync(string subjectId, string? code, CancellationToken ct = default);

    /// <summary>Removes the authenticator app. Refused when it is the user's only second step and one is required.</summary>
    Task<UdapEnrollmentResult> RemoveAuthenticatorAsync(string subjectId, CancellationToken ct = default);

    /// <summary>Replaces the user's recovery codes. The old ones stop working.</summary>
    Task<IReadOnlyList<string>> RegenerateRecoveryCodesAsync(string subjectId, CancellationToken ct = default);

    // ---- at sign-in ----

    /// <summary>
    /// Checks a code from the authenticator app. A code is accepted once. Wrong codes count toward the
    /// account's lockout, as wrong passwords do.
    /// </summary>
    Task<UdapSecondStepResult> VerifyAuthenticatorCodeAsync(string subjectId, string? code, CancellationToken ct = default);

    /// <summary>Uses up one recovery code.</summary>
    Task<UdapSecondStepResult> RedeemRecoveryCodeAsync(string subjectId, string? code, CancellationToken ct = default);

    // ---- passkeys ----

    /// <summary>
    /// Starts creating a passkey: returns the options for <c>navigator.credentials.create()</c> as JSON and keeps
    /// the challenge in a short-lived, protected cookie. Null when the user may not create one.
    /// </summary>
    Task<string?> BeginPasskeyRegistrationAsync(HttpContext httpContext, string subjectId);

    /// <summary>Checks what the browser returned and stores the passkey under <paramref name="name"/>.</summary>
    Task<UdapEnrollmentResult> CompletePasskeyRegistrationAsync(HttpContext httpContext, string subjectId, string credentialJson, string? name);

    /// <summary>
    /// Starts a passkey sign-in: returns the options for <c>navigator.credentials.get()</c> as JSON. With a
    /// <paramref name="subjectId"/> only that user's passkeys are asked for (a second step after the password);
    /// without one the browser offers whichever passkeys it holds for this server.
    /// </summary>
    Task<string> BeginPasskeySignInAsync(HttpContext httpContext, string? subjectId = null);

    /// <summary>
    /// Checks what the browser returned. With <paramref name="expectedSubjectId"/> the passkey must be that
    /// user's. Null when the passkey is not accepted.
    /// </summary>
    Task<UdapPasskeySignIn?> CompletePasskeySignInAsync(HttpContext httpContext, string credentialJson, string? expectedSubjectId = null);

    Task<bool> RenamePasskeyAsync(string subjectId, string passkeyId, string? name, CancellationToken ct = default);

    /// <summary>Removes a passkey. Refused when it is the user's only second step and one is required.</summary>
    Task<UdapEnrollmentResult> RemovePasskeyAsync(string subjectId, string passkeyId, CancellationToken ct = default);
}

/// <param name="Exempt">A second step is never asked of this user and they cannot set one up (a shared test account, or a user who signs in through an identity provider).</param>
/// <param name="Required">This user must have a second step before a password sign-in completes.</param>
/// <param name="HasAuthenticator">An authenticator app is set up and confirmed.</param>
/// <param name="Passkeys">The user's passkeys.</param>
/// <param name="RecoveryCodesLeft">Unused recovery codes.</param>
public sealed record UdapSecondStepStatus(
    bool Exempt,
    bool Required,
    bool HasAuthenticator,
    IReadOnlyList<UdapPasskey> Passkeys,
    int RecoveryCodesLeft)
{
    public bool HasSecondStep => HasAuthenticator || Passkeys.Count != 0;

    /// <summary>The password alone is not enough for this user: they have a second step, or must set one up.</summary>
    public bool AsksForSecondStep => !Exempt && (Required || HasSecondStep);
}

/// <param name="Id">The credential id, base64url. Names the passkey when renaming or removing it.</param>
/// <param name="Name">The name the user gave it.</param>
/// <param name="CreatedAt">When it was created.</param>
/// <param name="Synced">The passkey is kept by a password manager and copied between the user's devices, not held on one device.</param>
public sealed record UdapPasskey(string Id, string Name, DateTimeOffset CreatedAt, bool Synced);

/// <param name="Key">The key in groups of four, for typing into an app that cannot scan.</param>
/// <param name="Uri">The <c>otpauth://</c> address the QR code holds.</param>
/// <param name="QrCodeSvg">The QR code as an SVG element, ready to put in a page.</param>
public sealed record UdapAuthenticatorSetup(string Key, string Uri, string QrCodeSvg);

/// <param name="Succeeded">The change was made.</param>
/// <param name="Error">Why not, in words that can be shown to the user.</param>
/// <param name="RecoveryCodes">New recovery codes to show the user once, when this change created them.</param>
public sealed record UdapEnrollmentResult(bool Succeeded, string? Error = null, IReadOnlyList<string>? RecoveryCodes = null)
{
    public static UdapEnrollmentResult Failed(string error) => new(false, error);
}

/// <param name="Succeeded">The second step was accepted.</param>
/// <param name="LockedOut">The account is locked after too many wrong attempts.</param>
/// <param name="Methods">The <c>amr</c> values this step adds to the sign-in (RFC 8176).</param>
public sealed record UdapSecondStepResult(bool Succeeded, bool LockedOut, IReadOnlyCollection<string> Methods)
{
    public static readonly UdapSecondStepResult Failed = new(false, false, []);
    public static readonly UdapSecondStepResult Locked = new(false, true, []);
}

/// <param name="User">Whose passkey it was.</param>
/// <param name="Methods">The <c>amr</c> values of a passkey sign-in (RFC 8176).</param>
public sealed record UdapPasskeySignIn(UdapUser User, IReadOnlyCollection<string> Methods);
