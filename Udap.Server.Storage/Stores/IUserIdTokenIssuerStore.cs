#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Udap.Server.Storage.DbContexts;
using Udap.Server.Storage.Entities;

namespace Udap.Server.Storage.Stores;

/// <summary>
/// Looks up the identity services whose ID tokens the authorization server accepts in a
/// <c>udap-user-id-token</c> Authorization Extension Object.
/// </summary>
public interface IUserIdTokenIssuerStore
{
    /// <summary>The enabled entry for <paramref name="issuer"/> (exact match), or null.</summary>
    Task<UserIdTokenIssuer?> FindEnabledByIssuerAsync(string issuer, CancellationToken ct = default);
}

/// <summary><see cref="IUserIdTokenIssuerStore"/> over the UDAP database.</summary>
public class UserIdTokenIssuerStore : IUserIdTokenIssuerStore
{
    private readonly IUdapDbContext _dbContext;

    public UserIdTokenIssuerStore(IUdapDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task<UserIdTokenIssuer?> FindEnabledByIssuerAsync(string issuer, CancellationToken ct = default)
    {
        var entries = await _dbContext.UserIdTokenIssuers
            .AsNoTracking()
            .Where(i => i.Issuer == issuer && i.Enabled)
            .ToListAsync(ct);

        // The database may compare without regard to case; an issuer is matched exactly.
        return entries.FirstOrDefault(i => string.Equals(i.Issuer, issuer, StringComparison.Ordinal));
    }
}
