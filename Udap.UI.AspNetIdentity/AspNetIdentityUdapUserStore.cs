#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Duende.IdentityModel;
using Duende.IdentityServer;
using Microsoft.AspNetCore.Identity;
using Udap.UI.Services;

namespace Udap.UI.AspNetIdentity;

/// <summary>
/// <see cref="IUdapUserStore"/> over ASP.NET Core Identity's <see cref="UserManager{TUser}"/>.
/// The user's Identity id is the subject (<c>sub</c>); the user's Identity claims are the claims.
/// </summary>
public class AspNetIdentityUdapUserStore<TUser> : IUdapUserStore
    where TUser : IdentityUser, new()
{
    private readonly UserManager<TUser> _users;

    public AspNetIdentityUdapUserStore(UserManager<TUser> users)
    {
        _users = users;
    }

    /// <inheritdoc />
    public async Task<UdapUser?> ValidateCredentialsAsync(string username, string password, CancellationToken cancellationToken = default)
    {
        var user = await _users.FindByNameAsync(username);

        if (user == null)
        {
            return null;
        }

        var lockout = _users.SupportsUserLockout && await _users.GetLockoutEnabledAsync(user);

        if (lockout && await _users.IsLockedOutAsync(user))
        {
            return null;
        }

        if (!await _users.CheckPasswordAsync(user, password))
        {
            if (lockout)
            {
                await _users.AccessFailedAsync(user);
            }

            return null;
        }

        // The same count limits wrong guesses at an authenticator app's codes. With such an app, only a
        // passed second step clears it: otherwise whoever knows the password could send it again after
        // every few guesses and never be locked out.
        if (lockout && !await _users.GetTwoFactorEnabledAsync(user))
        {
            await _users.ResetAccessFailedCountAsync(user);
        }

        // An account made by sign-up cannot be used until its email address is confirmed. Checked after the
        // password, so the answer says nothing to someone who does not know it. A user without an email
        // address has nothing to confirm and is let through.
        if (_users.Options.SignIn.RequireConfirmedEmail && !string.IsNullOrEmpty(user.Email) && !await _users.IsEmailConfirmedAsync(user))
        {
            return null;
        }

        return await Map(user);
    }

    /// <inheritdoc />
    public async Task<UdapUser?> FindBySubjectAsync(string subjectId, CancellationToken cancellationToken = default)
        => await Map(await _users.FindByIdAsync(subjectId));

    /// <inheritdoc />
    public async Task<UdapUser?> FindByUsernameAsync(string username, CancellationToken cancellationToken = default)
        => await Map(await _users.FindByNameAsync(username));

    /// <inheritdoc />
    public async Task<UdapUser?> FindByExternalProviderAsync(string provider, string providerUserId, CancellationToken cancellationToken = default)
        => await Map(await _users.FindByLoginAsync(provider, providerUserId));

    /// <summary>
    /// Creates a local user, without a password, linked to the external login. The claims are stored under their
    /// JWT names, and a <c>name</c> claim is built from the given and family names when the provider sent none,
    /// as Duende's test user store does.
    /// </summary>
    public async Task<UdapUser> AutoProvisionAsync(string provider, string providerUserId, IReadOnlyCollection<Claim> claims, CancellationToken cancellationToken = default)
    {
        var filtered = new List<Claim>();

        foreach (var claim in claims)
        {
            if (claim.Type == ClaimTypes.Name)
            {
                filtered.Add(new Claim(JwtClaimTypes.Name, claim.Value));
            }
            else if (JwtSecurityTokenHandler.DefaultOutboundClaimTypeMap.TryGetValue(claim.Type, out var jwtType))
            {
                filtered.Add(new Claim(jwtType, claim.Value));
            }
            else
            {
                filtered.Add(claim);
            }
        }

        if (filtered.All(c => c.Type != JwtClaimTypes.Name))
        {
            var first = filtered.FirstOrDefault(c => c.Type == JwtClaimTypes.GivenName)?.Value;
            var last = filtered.FirstOrDefault(c => c.Type == JwtClaimTypes.FamilyName)?.Value;
            var name = string.Join(' ', new[] { first, last }.Where(n => !string.IsNullOrEmpty(n)));

            if (name.Length != 0)
            {
                filtered.Add(new Claim(JwtClaimTypes.Name, name));
            }
        }

        // The user name must be unique and is never typed by this user, who signs in through the provider.
        var user = new TUser
        {
            Id = CryptoRandom.CreateUniqueId(format: CryptoRandom.OutputFormat.Hex),
            UserName = $"external-{CryptoRandom.CreateUniqueId(format: CryptoRandom.OutputFormat.Hex)}",
            Email = filtered.FirstOrDefault(c => c.Type == JwtClaimTypes.Email)?.Value
        };

        ThrowIfFailed(await _users.CreateAsync(user), "create the user");

        if (filtered.Count != 0)
        {
            ThrowIfFailed(await _users.AddClaimsAsync(user, filtered), "store the user's claims");
        }

        ThrowIfFailed(
            await _users.AddLoginAsync(user, new UserLoginInfo(provider, providerUserId, provider)),
            "link the external login");

        return (await Map(user))!;
    }

    private async Task<UdapUser?> Map(TUser? user)
    {
        if (user == null)
        {
            return null;
        }

        var claims = (await _users.GetClaimsAsync(user)).Select(RestoreValueType).ToList();

        // A user without a password signs in through an external provider and has a generated user name; show
        // the name the provider sent instead.
        var username = user.PasswordHash == null
            ? claims.FirstOrDefault(c => c.Type == JwtClaimTypes.Name)?.Value ?? user.UserName ?? user.Id
            : user.UserName ?? user.Id;

        return new UdapUser(user.Id, username, claims);
    }

    /// <summary>
    /// Identity stores a claim's type and value only. The standard OpenID Connect claims that are not strings get
    /// their value type back, so tokens carry <c>email_verified</c> as a boolean and <c>address</c> as an object.
    /// </summary>
    private static Claim RestoreValueType(Claim claim)
    {
        return claim.Type switch
        {
            JwtClaimTypes.EmailVerified or JwtClaimTypes.PhoneNumberVerified when bool.TryParse(claim.Value, out _)
                => new Claim(claim.Type, claim.Value, ClaimValueTypes.Boolean),
            JwtClaimTypes.Address when claim.Value.TrimStart().StartsWith('{')
                => new Claim(claim.Type, claim.Value, IdentityServerConstants.ClaimValueTypes.Json),
            _ => claim
        };
    }

    private static void ThrowIfFailed(IdentityResult result, string action)
    {
        if (!result.Succeeded)
        {
            throw new InvalidOperationException(
                $"Could not {action}: {string.Join("; ", result.Errors.Select(e => e.Description))}");
        }
    }
}
