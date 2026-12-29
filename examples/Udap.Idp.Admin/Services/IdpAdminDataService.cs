#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Udap.Idp.Admin.UI;
using Udap.Idp.Admin.UI.ViewModel;
using Udap.Server.Storage;
using Udap.Server.Storage.DbContexts;
using Udap.UI.AspNetIdentity;

namespace Udap.Idp.Admin.Services;

/// <summary>
/// What the pages read (<see cref="IIdpAdminData"/>), from the database and in process. Everything here is a read: this version of the tool changes
/// nothing in the identity provider's database. Every call runs in its own service scope, so it gets fresh
/// contexts: a Blazor Server circuit lives for as long as the browser tab, far too long to share one.
/// </summary>
/// <remarks>
/// Queries select only the columns shown. The columns that hold secrets or tokens (password hashes, client
/// secrets, grant payloads, session tickets, key material) are never selected.
/// </remarks>
public class IdpAdminDataService : IIdpAdminData
{
    /// <summary>The most rows read from a table that grows with use (sessions, grants).</summary>
    public const int MaxRows = 1000;

    private const string NameClaim = "name";

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly TimeProvider _timeProvider;

    public IdpAdminDataService(IServiceScopeFactory scopeFactory, TimeProvider timeProvider)
    {
        _scopeFactory = scopeFactory;
        _timeProvider = timeProvider;
    }

    private DateTime UtcNow => _timeProvider.GetUtcNow().UtcDateTime;

    /// <summary>
    /// How much the identity provider holds, what in it needs a look, and where the data lives. A table that
    /// cannot be read (a database a migration behind, say) leaves its numbers empty and its reason in
    /// <see cref="Overview.Problems"/>, not a failed page.
    /// </summary>
    public Task<Overview> GetOverview(CancellationToken token = default) =>
        Run(async services =>
        {
            var udap = services.GetRequiredService<UdapDbContext>();
            var operational = services.GetRequiredService<NpgsqlPersistedGrantDbContext>();
            var identity = services.GetRequiredService<UdapIdentityDbContext>();
            var problems = new List<string>();
            var now = UtcNow;
            var nowOffset = _timeProvider.GetUtcNow();

            async Task<TValue?> Read<TValue>(string table, Func<Task<TValue>> read) where TValue : struct
            {
                try
                {
                    return await read();
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    if (!problems.Any(p => p.StartsWith($"{table}: ", StringComparison.Ordinal)))
                    {
                        problems.Add($"{table}: {ex.GetBaseException().Message}");
                    }

                    return null;
                }
            }

            Task<int?> Count<T>(string table, IQueryable<T> rows) => Read(table, () => rows.CountAsync(token));

            // The connection's host and database name only: never the connection string or its password.
            string host = string.Empty, database = string.Empty;
            if (udap.Database.IsRelational())
            {
                var connection = udap.Database.GetDbConnection();
                host = connection.DataSource;
                database = connection.Database;
            }

            var overview = new Overview
            {
                DatabaseProvider = udap.Database.ProviderName ?? "unknown",
                DatabaseHost = host,
                DatabaseName = database,
                Server =
                [
                    new("Kappi Admin", BuildInfo.Version),
                    new("Udap.Server library", BuildInfo.UdapVersion),
                    new("Running since", $"{IdpAdminUI.Utc(BuildInfo.Started.UtcDateTime)} UTC"),
                    new("Operating system", BuildInfo.OperatingSystem),
                    new("Runtime", BuildInfo.Runtime),
                    new("Cryptography", BuildInfo.Cryptography)
                ],
                Users = await Count("Users", identity.Users),
                LockedOutUsers = await Count("Users", identity.Users.Where(u => u.LockoutEnd > nowOffset)),
                Sessions = await Count("Sessions", operational.ServerSideSessions),
                ActiveSessions = await Count("Sessions",
                    operational.ServerSideSessions.Where(s => s.Expires == null || s.Expires > now)),
                Grants = await Count("Grants", operational.PersistedGrants),
                Clients = await Count("Clients", udap.Clients),
                DisabledClients = await Count("Clients", udap.Clients.Where(c => !c.Enabled)),
                SigningKeys = await Count("Signing keys", operational.Keys),
                NewestSigningKey = await Read("Signing keys",
                    async () => await operational.Keys.MaxAsync(k => (DateTime?)k.Created, token) ?? default)
            };

            if (overview.NewestSigningKey == default(DateTime))
            {
                overview.NewestSigningKey = null;
            }

            // The communities are few, so their state comes from the same read and the same rules as the
            // Communities page: the two cannot disagree.
            try
            {
                var communities = await ReadCommunities(udap, token);
                var certificates = communities
                    .Where(c => c.Enabled)
                    .SelectMany(c => c.Certificates())
                    .Select(c => c.Certificate.Status(now))
                    .ToList();

                overview.Communities = communities.Count;
                overview.Anchors = communities.Sum(c => c.Anchors.Count);
                overview.Intermediates = communities.Sum(c => c.IntermediateCount);
                overview.ExpiredCertificates = certificates.Count(s => s == "Expired");
                overview.ExpiringCertificates = certificates.Count(s => s == "Expiring");
                overview.CommunitiesWithoutAnchors = communities.Count(c => c.Enabled && c.Anchors.Count == 0);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                problems.Add($"Communities: {ex.GetBaseException().Message}");
            }

            overview.Problems = problems;

            return overview;
        });

    /// <summary>
    /// The users, without their claims and external logins: <see cref="GetUserDetail"/> reads those for one user.
    /// </summary>
    public Task<List<IdpUser>> GetUsers(CancellationToken token = default) =>
        Run(async services =>
        {
            var db = services.GetRequiredService<UdapIdentityDbContext>();

            var users = await db.Users
                .AsNoTracking()
                .OrderBy(u => u.UserName)
                .Select(u => new IdpUser
                {
                    Id = u.Id,
                    UserName = u.UserName,
                    Email = u.Email,
                    EmailConfirmed = u.EmailConfirmed,
                    HasPassword = u.PasswordHash != null,
                    LockoutEnd = u.LockoutEnd,
                    AccessFailedCount = u.AccessFailedCount
                })
                .ToListAsync(token);

            var names = await db.UserClaims
                .AsNoTracking()
                .Where(c => c.ClaimType == NameClaim)
                .Select(c => new { c.UserId, c.ClaimValue })
                .ToListAsync(token);

            var logins = await db.UserLogins
                .AsNoTracking()
                .Select(l => l.UserId)
                .ToListAsync(token);

            var nameByUser = names.ToLookup(n => n.UserId, n => n.ClaimValue);
            var loginsByUser = logins.GroupBy(id => id).ToDictionary(g => g.Key, g => g.Count());

            foreach (var user in users)
            {
                user.Name = nameByUser[user.Id].FirstOrDefault();
                user.ExternalLogins = loginsByUser.GetValueOrDefault(user.Id);
            }

            return users;
        });

    /// <summary>
    /// One user's claims and external logins.
    /// </summary>
    public Task<IdpUserDetail> GetUserDetail(string userId, CancellationToken token = default) =>
        Run(async services =>
        {
            var db = services.GetRequiredService<UdapIdentityDbContext>();

            var claims = await db.UserClaims
                .AsNoTracking()
                .Where(c => c.UserId == userId)
                .Select(c => new { c.ClaimType, c.ClaimValue })
                .ToListAsync(token);

            var logins = await db.UserLogins
                .AsNoTracking()
                .Where(l => l.UserId == userId)
                .Select(l => new IdpUserLogin
                {
                    Provider = l.LoginProvider,
                    ProviderDisplayName = l.ProviderDisplayName,
                    ProviderSubject = l.ProviderKey
                })
                .ToListAsync(token);

            return new IdpUserDetail
            {
                Claims = claims
                    .OrderBy(c => c.ClaimType, StringComparer.Ordinal)
                    .Select(c => new KeyValuePair<string, string>(c.ClaimType ?? string.Empty, c.ClaimValue ?? string.Empty))
                    .ToList(),
                Logins = logins.OrderBy(l => l.Provider, StringComparer.Ordinal).ToList()
            };
        });

    /// <summary>
    /// The sign-in sessions, most recently used first, at most <see cref="MaxRows"/> of them.
    /// </summary>
    public Task<Listing<UserSession>> GetSessions(CancellationToken token = default) =>
        Run(async services =>
        {
            var db = services.GetRequiredService<NpgsqlPersistedGrantDbContext>();

            return new Listing<UserSession>
            {
                Total = await db.ServerSideSessions.CountAsync(token),
                Items = await db.ServerSideSessions
                    .AsNoTracking()
                    .OrderByDescending(s => s.Renewed)
                    .Take(MaxRows)
                    .Select(s => new UserSession
                    {
                        SubjectId = s.SubjectId,
                        DisplayName = s.DisplayName,
                        SessionId = s.SessionId,
                        Scheme = s.Scheme,
                        Created = s.Created,
                        Renewed = s.Renewed,
                        Expires = s.Expires
                    })
                    .ToListAsync(token)
            };
        });

    /// <summary>
    /// The persisted grants, newest first, at most <see cref="MaxRows"/> of them.
    /// </summary>
    public Task<Listing<Grant>> GetGrants(CancellationToken token = default) =>
        Run(async services =>
        {
            var db = services.GetRequiredService<NpgsqlPersistedGrantDbContext>();

            return new Listing<Grant>
            {
                Total = await db.PersistedGrants.CountAsync(token),
                Items = await db.PersistedGrants
                    .AsNoTracking()
                    .OrderByDescending(g => g.CreationTime)
                    .Take(MaxRows)
                    .Select(g => new Grant
                    {
                        Type = g.Type,
                        SubjectId = g.SubjectId,
                        ClientId = g.ClientId,
                        SessionId = g.SessionId,
                        Description = g.Description,
                        Created = g.CreationTime,
                        Expires = g.Expiration,
                        Consumed = g.ConsumedTime
                    })
                    .ToListAsync(token)
            };
        });

    /// <summary>
    /// The signing keys IdentityServer manages, newest first.
    /// </summary>
    public Task<List<SigningKey>> GetSigningKeys(CancellationToken token = default) =>
        Run(services => services.GetRequiredService<NpgsqlPersistedGrantDbContext>().Keys
            .AsNoTracking()
            .OrderByDescending(k => k.Created)
            .Select(k => new SigningKey
            {
                Id = k.Id,
                Use = k.Use,
                Algorithm = k.Algorithm,
                Created = k.Created,
                IsX509Certificate = k.IsX509Certificate,
                DataProtected = k.DataProtected
            })
            .ToListAsync(token));

    /// <summary>
    /// The communities with their anchors and the anchors' intermediates. The certificates themselves are
    /// not read, only what was stored about them.
    /// </summary>
    public Task<List<TrustCommunity>> GetCommunities(CancellationToken token = default) =>
        Run(services => ReadCommunities(services.GetRequiredService<UdapDbContext>(), token));

    private static async Task<List<TrustCommunity>> ReadCommunities(UdapDbContext db, CancellationToken token)
    {
        var communities = await db.Communities
            .AsNoTracking()
            .OrderBy(c => c.Name)
            .Select(c => new TrustCommunity { Id = c.Id, Name = c.Name, Enabled = c.Enabled, Default = c.Default })
            .ToListAsync(token);

        var anchors = await db.Anchors
            .AsNoTracking()
            .OrderBy(a => a.Name)
            .Select(a => new { a.Id, a.CommunityId, a.Name, a.Thumbprint, a.BeginDate, a.EndDate, a.Enabled })
            .ToListAsync(token);

        var intermediates = await db.IntermediateCertificates
            .AsNoTracking()
            .OrderBy(i => i.Name)
            .Select(i => new { i.AnchorId, i.Name, i.Thumbprint, i.BeginDate, i.EndDate, i.Enabled })
            .ToListAsync(token);

        var intermediatesByAnchor = intermediates.ToLookup(i => i.AnchorId);
        var anchorsByCommunity = anchors.ToLookup(a => a.CommunityId);

        foreach (var community in communities)
        {
            community.Anchors = anchorsByCommunity[community.Id]
                .Select(a => new TrustCertificate
                {
                    Name = a.Name,
                    Thumbprint = a.Thumbprint,
                    BeginDate = a.BeginDate,
                    EndDate = a.EndDate,
                    Enabled = a.Enabled,
                    Intermediates = intermediatesByAnchor[a.Id]
                        .Select(i => new TrustCertificate
                        {
                            Name = i.Name,
                            Thumbprint = i.Thumbprint,
                            BeginDate = i.BeginDate,
                            EndDate = i.EndDate,
                            Enabled = i.Enabled
                        })
                        .ToList()
                })
                .ToList();
        }

        return communities;
    }

    /// <summary>
    /// The clients registered with the identity provider (authorization servers that send their users here,
    /// through UDAP dynamic client registration), each with the certificates it has registered with.
    /// The same read as Udap.Auth.Server.Admin's client page. Secrets are not read.
    /// </summary>
    public Task<List<RegisteredClient>> GetClients(CancellationToken token = default) =>
        Run(async services =>
        {
            var db = services.GetRequiredService<UdapDbContext>();

            // Only the columns shown: the client tables belong to IdentityServer, and a database a version
            // behind lacks its newest columns.
            var clients = await db.Clients
                .AsNoTracking()
                .AsSplitQuery()
                .OrderBy(c => c.ClientName)
                .Select(c => new
                {
                    c.ClientId,
                    c.ClientName,
                    c.Enabled,
                    c.Created,
                    c.Updated,
                    c.LastAccessed,
                    GrantTypes = c.AllowedGrantTypes.Select(g => g.GrantType).ToList(),
                    Scopes = c.AllowedScopes.Select(s => s.Scope).ToList(),
                    RedirectUris = c.RedirectUris.Select(r => r.RedirectUri).ToList(),
                    Properties = c.Properties.Select(p => new { p.Key, p.Value }).ToList()
                })
                .ToListAsync(token);

            var communities = await db.Communities
                .AsNoTracking()
                .ToDictionaryAsync(c => c.Id.ToString(), c => c.Name, token);

            // Databases from before the certificate table existed have none; the clients still list.
            var certificates = new List<RegisteredClientCertificateRow>();
            string? certificateProblem = null;
            try
            {
                certificates = await db.ClientCertificates
                    .AsNoTracking()
                    .Select(c => new RegisteredClientCertificateRow(
                        c.ClientId, c.Subject, c.Issuer, c.Thumbprint, c.KeyAlgorithm,
                        c.NotBefore, c.NotAfter, c.IsCurrent, c.CreatedUtc, c.RetiredUtc))
                    .ToListAsync(token);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                certificateProblem = ex.GetBaseException().Message;
            }

            var certificatesByClient = certificates.ToLookup(c => c.ClientId);

            var lastGrants = await LastGrants(services.GetRequiredService<NpgsqlPersistedGrantDbContext>(), token);

            return clients.Select(client =>
            {
                string? Property(string key) => client.Properties.FirstOrDefault(p => p.Key == key)?.Value;

                var communityId = Property(UdapServerConstants.ClientPropertyConstants.CommunityId);

                return new RegisteredClient
                {
                    ClientId = client.ClientId,
                    ClientName = client.ClientName,
                    Enabled = client.Enabled,
                    Created = client.Created,
                    Updated = client.Updated,
                    LastAccessed = LastUsed(client.LastAccessed, client.ClientId, lastGrants),
                    Issuer = Property(UdapServerConstants.ClientPropertyConstants.Issuer),
                    Community = communityId != null && communities.TryGetValue(communityId, out var name)
                        ? name
                        : communityId,
                    GrantTypes = client.GrantTypes.Order().ToList(),
                    Scopes = client.Scopes.Order().ToList(),
                    RedirectUris = client.RedirectUris.Order().ToList(),
                    Properties = client.Properties
                        .OrderBy(p => p.Key)
                        .Select(p => new KeyValuePair<string, string>(p.Key, p.Value))
                        .ToList(),
                    Certificates = certificatesByClient[client.ClientId]
                        .OrderByDescending(c => c.IsCurrent)
                        .ThenByDescending(c => c.CreatedUtc)
                        .Select(c => new RegisteredClientCertificate
                        {
                            Subject = c.Subject,
                            Issuer = c.Issuer,
                            Thumbprint = c.Thumbprint,
                            KeyAlgorithm = c.KeyAlgorithm,
                            NotBefore = c.NotBefore,
                            NotAfter = c.NotAfter,
                            IsCurrent = c.IsCurrent,
                            RetiredUtc = c.RetiredUtc
                        })
                        .ToList(),
                    CertificateProblem = certificateProblem
                };
            }).ToList();
        });

    /// <summary>
    /// When each client last had a token grant stored. IdentityServer never fills its own last-accessed column,
    /// so this is the only trace of use. A database without the grants table gives none; the clients still list.
    /// </summary>
    private static async Task<Dictionary<string, DateTime>> LastGrants(NpgsqlPersistedGrantDbContext db, CancellationToken token)
    {
        try
        {
            return await db.PersistedGrants
                .AsNoTracking()
                .GroupBy(g => g.ClientId)
                .Select(g => new { ClientId = g.Key, Last = g.Max(x => x.CreationTime) })
                .ToDictionaryAsync(g => g.ClientId, g => g.Last, token);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return [];
        }
    }

    private static DateTime? LastUsed(DateTime? lastAccessed, string clientId, Dictionary<string, DateTime> lastGrants) =>
        lastGrants.TryGetValue(clientId, out var grant) && (lastAccessed == null || grant > lastAccessed) ? grant : lastAccessed;

    private sealed record RegisteredClientCertificateRow(
        string ClientId, string Subject, string Issuer, string Thumbprint, string KeyAlgorithm,
        DateTime NotBefore, DateTime NotAfter, bool IsCurrent, DateTime CreatedUtc, DateTime? RetiredUtc);

    private async Task<TResult> Run<TResult>(Func<IServiceProvider, Task<TResult>> work)
    {
        await using var scope = _scopeFactory.CreateAsyncScope();

        return await work(scope.ServiceProvider);
    }
}
