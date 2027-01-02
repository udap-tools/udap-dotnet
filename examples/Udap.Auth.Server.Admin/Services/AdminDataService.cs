#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Udap.Auth.Server.Admin.Mappers;
using Udap.Auth.Server.Admin.Services.DataBase;
using Udap.Auth.Server.Admin.UI;
using Udap.Auth.Server.Admin.UI.ViewModel;
using Udap.Server.Storage;
using Udap.Server.Storage.DbContexts;
using Udap.Server.Storage.Mappers;
using Udap.Server.Smart;
using Udap.UI.AspNetIdentity;

namespace Udap.Auth.Server.Admin.Services
{
    /// <summary>
    /// What the pages read and write, called in process. Every call runs in its own service scope, so it gets
    /// a fresh DbContext: a Blazor Server circuit lives for as long as the browser tab, far too long to share one.
    /// </summary>
    public class AdminDataService : IAuthAdminData
    {
        private const string NameClaim = "name";

        private readonly IServiceScopeFactory _scopeFactory;

        public AdminDataService(IServiceScopeFactory scopeFactory)
        {
            _scopeFactory = scopeFactory;
        }

        public Task<ICollection<Community>> GetCommunities(CancellationToken token = default) =>
            Run<ICommunityService, ICollection<Community>>(async service =>
                (await service.Get(token)).Select(entity => entity.ToModel()).ToViewModels());

        public Task<Community> Save(Community communityView, CancellationToken token = default) =>
            Run<ICommunityService, Community>(async service =>
                (await service.Add(communityView.ToModel().ToEntity(), token)).ToModel().ToViewModel());

        public Task Update(Community communityView, CancellationToken token = default) =>
            Run<ICommunityService>(service => service.Update(communityView.ToModel().ToEntity(), token));

        public Task<bool> DeleteCommunity(long communityId, CancellationToken token = default) =>
            Run<ICommunityService, bool>(service => service.Delete((int)communityId, token));

        public Task<Anchor> Save(Anchor anchorView, CancellationToken token = default) =>
            Run<IAnchorService, Anchor>(async service =>
                (await service.Add(anchorView.ToModel().ToEntity(), token)).ToModel().ToViewModel());

        public Task Update(Anchor anchorView, CancellationToken token = default) =>
            Run<IAnchorService>(service => service.Update(anchorView.ToModel().ToEntity(), token));

        public Task<bool> DeleteAnchor(long anchorId, CancellationToken token = default) =>
            Run<IAnchorService, bool>(service => service.Delete(anchorId, token));

        public Task<IntermediateCertificate> Save(IntermediateCertificate intermediateView, CancellationToken token = default) =>
            Run<IIntermediateCertificateService, IntermediateCertificate>(async service =>
                (await service.Add(intermediateView.ToModel().ToEntity(), token)).ToModel().ToViewModel());

        public Task Update(IntermediateCertificate intermediateView, CancellationToken token = default) =>
            Run<IIntermediateCertificateService>(service => service.Update(intermediateView.ToModel().ToEntity(), token));

        public Task<bool> DeleteIntermediateCertificate(long intermediateId, CancellationToken token = default) =>
            Run<IIntermediateCertificateService, bool>(service => service.Delete(intermediateId, token));

        /// <summary>
        /// Row counts and where the data lives. A table that cannot be read (a database a migration behind,
        /// say) leaves its count empty and its reason in <see cref="Overview.Problems"/>, not a failed page.
        /// </summary>
        public Task<Overview> GetOverview(CancellationToken token = default) =>
            Run<UdapDbContext, Overview>(async db =>
            {
                var problems = new List<string>();

                async Task<int?> Count<T>(string table, IQueryable<T> rows)
                {
                    try
                    {
                        return await rows.CountAsync(token);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        problems.Add($"{table}: {ex.GetBaseException().Message}");
                        return null;
                    }
                }

                // The connection's host and database name only: never the connection string or its password.
                var connection = db.Database.GetDbConnection();

                return new Overview
                {
                    DatabaseProvider = db.Database.ProviderName ?? "unknown",
                    DatabaseHost = connection.DataSource,
                    DatabaseName = connection.Database,
                    Communities = await Count("Communities", db.Communities),
                    Anchors = await Count("Anchors", db.Anchors),
                    Intermediates = await Count("Intermediates", db.IntermediateCertificates),
                    Clients = await Count("Clients", db.Clients),
                    TieredClients = await Count("Tiered clients", db.TieredClients),
                    Problems = problems
                };
            });

        /// <summary>
        /// The clients registered with the auth server, from IdentityServer's client tables, each with the
        /// certificates it has registered with. Secrets are not read.
        /// </summary>
        public Task<List<RegisteredClient>> GetClients(CancellationToken token = default) =>
            Run<IServiceProvider, List<RegisteredClient>>(async services =>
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
                var certificates = new List<Udap.Server.Storage.Entities.ClientCertificate>();
                string? certificateProblem = null;
                try
                {
                    certificates = await db.ClientCertificates.AsNoTracking().ToListAsync(token);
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
        /// The registrations this auth server holds at upstream identity providers (Tiered OAuth).
        /// </summary>
        public Task<List<TieredClientRegistration>> GetTieredClients(CancellationToken token = default) =>
            Run<UdapDbContext, List<TieredClientRegistration>>(async db =>
            {
                var communities = await db.Communities
                    .AsNoTracking()
                    .ToDictionaryAsync(c => c.Id, c => c.Name, token);

                var tieredClients = await db.TieredClients
                    .AsNoTracking()
                    .OrderBy(t => t.IdPBaseUrl)
                    .ToListAsync(token);

                return tieredClients.Select(t => new TieredClientRegistration
                {
                    ClientName = t.ClientName,
                    ClientId = t.ClientId,
                    IdPBaseUrl = t.IdPBaseUrl,
                    RedirectUri = t.RedirectUri,
                    ClientUriSan = t.ClientUriSan,
                    Community = communities.TryGetValue(t.CommunityId, out var name) ? name : t.CommunityId.ToString(),
                    Enabled = t.Enabled,
                    TokenEndpoint = t.TokenEndpoint
                }).ToList();
            });

        /// <summary>
        /// The identity services whose ID tokens the auth server accepts (udap-user-id-token).
        /// </summary>
        public Task<List<TrustedIdentityService>> GetTrustedIdentityServices(CancellationToken token = default) =>
            Run<UdapDbContext, List<TrustedIdentityService>>(async db =>
                (await db.UserIdTokenIssuers.AsNoTracking().OrderBy(i => i.Issuer).ToListAsync(token))
                .Select(i => new TrustedIdentityService
                {
                    Id = i.Id,
                    Issuer = i.Issuer,
                    Name = i.Name,
                    JwksUri = i.JwksUri,
                    Audiences = i.Audiences,
                    AuthenticationContextClasses = i.AuthenticationContextClasses,
                    Enabled = i.Enabled
                }).ToList());

        /// <summary>
        /// Adds the entry (Id 0) or updates it. Throws <see cref="InvalidOperationException"/> with a message
        /// for the administrator when it is not valid or the issuer is already listed.
        /// </summary>
        public Task<TrustedIdentityService> Save(TrustedIdentityService view, CancellationToken token = default) =>
            Run<UdapDbContext, TrustedIdentityService>(async db =>
            {
                var problem = view.Validate();
                if (problem != null)
                {
                    throw new InvalidOperationException(problem);
                }

                var issuer = view.Issuer.Trim();

                // Compared in memory: the database may ignore case, an issuer does not.
                var others = await db.UserIdTokenIssuers.AsNoTracking()
                    .Where(i => i.Id != view.Id)
                    .Select(i => i.Issuer)
                    .ToListAsync(token);

                if (others.Any(other => string.Equals(other, issuer, StringComparison.OrdinalIgnoreCase)))
                {
                    throw new InvalidOperationException("That issuer is already listed.");
                }

                Udap.Server.Storage.Entities.UserIdTokenIssuer entity;

                if (view.Id == 0)
                {
                    entity = new Udap.Server.Storage.Entities.UserIdTokenIssuer();
                    db.UserIdTokenIssuers.Add(entity);
                }
                else
                {
                    entity = await db.UserIdTokenIssuers.SingleOrDefaultAsync(i => i.Id == view.Id, token)
                             ?? throw new InvalidOperationException("That entry no longer exists.");
                }

                entity.Issuer = issuer;
                entity.Name = string.IsNullOrWhiteSpace(view.Name) ? null : view.Name.Trim();
                entity.JwksUri = string.IsNullOrWhiteSpace(view.JwksUri) ? null : view.JwksUri.Trim();
                entity.Audiences = view.NormalizedAudiences();
                entity.AuthenticationContextClasses = view.NormalizedAuthenticationContextClasses();
                entity.Enabled = view.Enabled;

                await db.SaveChangesAsync(token);

                return new TrustedIdentityService
                {
                    Id = entity.Id,
                    Issuer = entity.Issuer,
                    Name = entity.Name,
                    JwksUri = entity.JwksUri,
                    Audiences = entity.Audiences,
                    AuthenticationContextClasses = entity.AuthenticationContextClasses,
                    Enabled = entity.Enabled
                };
            });

        public Task<bool> DeleteTrustedIdentityService(int id, CancellationToken token = default) =>
            Run<UdapDbContext, bool>(async db =>
            {
                var entity = await db.UserIdTokenIssuers.SingleOrDefaultAsync(i => i.Id == id, token);
                if (entity == null)
                {
                    return false;
                }

                db.UserIdTokenIssuers.Remove(entity);
                await db.SaveChangesAsync(token);

                return true;
            });

        /// <summary>
        /// The users with the patient record each is tied to: the user's <c>patient</c> claim.
        /// </summary>
        public Task<List<AuthUser>> GetUsers(CancellationToken token = default) =>
            Run<UdapIdentityDbContext, List<AuthUser>>(async db =>
            {
                var users = await db.Users
                    .AsNoTracking()
                    .OrderBy(u => u.UserName)
                    .Select(u => new AuthUser
                    {
                        Id = u.Id,
                        UserName = u.UserName,
                        Email = u.Email,
                        HasPassword = u.PasswordHash != null
                    })
                    .ToListAsync(token);

                var claims = await db.UserClaims
                    .AsNoTracking()
                    .Where(c => c.ClaimType == NameClaim || c.ClaimType == SmartLaunchContext.Patient)
                    .Select(c => new { c.UserId, c.ClaimType, c.ClaimValue })
                    .ToListAsync(token);

                var logins = await db.UserLogins
                    .AsNoTracking()
                    .GroupBy(l => l.UserId)
                    .Select(g => new { UserId = g.Key, Count = g.Count() })
                    .ToDictionaryAsync(g => g.UserId, g => g.Count, token);

                var claimsByUser = claims.ToLookup(c => c.UserId);

                foreach (var user in users)
                {
                    foreach (var claim in claimsByUser[user.Id])
                    {
                        if (claim.ClaimType == NameClaim)
                        {
                            user.Name ??= claim.ClaimValue;
                        }
                        else
                        {
                            user.Patient ??= claim.ClaimValue;
                        }
                    }

                    user.ExternalLogins = logins.GetValueOrDefault(user.Id);
                }

                return users;
            });

        /// <summary>
        /// Ties the user to one patient record, or to none. Every <c>patient</c> claim the user has is replaced,
        /// so a user never ends up with two. Throws <see cref="InvalidOperationException"/> with a message for
        /// the administrator when the id is not a FHIR id or the user is gone.
        /// </summary>
        public Task SetUserPatient(string userId, string? patient, CancellationToken token = default) =>
            Run<UdapIdentityDbContext>(async db =>
            {
                patient = AuthUser.NormalizePatient(patient);

                if (patient != null && !SmartLaunchContext.IsFhirId(patient))
                {
                    throw new InvalidOperationException(
                        AuthUser.ValidatePatient(patient) ?? "That is not a Patient id.");
                }

                if (!await db.Users.AnyAsync(u => u.Id == userId, token))
                {
                    throw new InvalidOperationException("That user no longer exists.");
                }

                var existing = await db.UserClaims
                    .Where(c => c.UserId == userId && c.ClaimType == SmartLaunchContext.Patient)
                    .ToListAsync(token);

                if (patient != null && existing.Count == 1 && existing[0].ClaimValue == patient)
                {
                    return;
                }

                db.UserClaims.RemoveRange(existing);

                if (patient != null)
                {
                    db.UserClaims.Add(new IdentityUserClaim<string>
                    {
                        UserId = userId,
                        ClaimType = SmartLaunchContext.Patient,
                        ClaimValue = patient
                    });
                }

                await db.SaveChangesAsync(token);
            });

        public Task<About> GetAbout(CancellationToken token = default) =>
            Task.FromResult(new About
            {
                Version = BuildInfo.Version,
                UdapVersion = BuildInfo.UdapVersion,
                Started = BuildInfo.Started,
                OperatingSystem = BuildInfo.OperatingSystem,
                Runtime = BuildInfo.Runtime,
                Cryptography = BuildInfo.Cryptography,
                MlDsaSupported = BuildInfo.MlDsaSupported
            });

        public Task<IdentityServiceKeys> ReadIdentityServiceKeys(string issuer, string? jwksUri, CancellationToken token = default) =>
            Run<IdentityServiceKeyReader, IdentityServiceKeys>(reader => reader.ReadAsync(issuer, jwksUri, token));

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

        private async Task<TResult> Run<TService, TResult>(Func<TService, Task<TResult>> work) where TService : notnull
        {
            await using var scope = _scopeFactory.CreateAsyncScope();

            return await work(scope.ServiceProvider.GetRequiredService<TService>());
        }

        private async Task Run<TService>(Func<TService, Task> work) where TService : notnull
        {
            await using var scope = _scopeFactory.CreateAsyncScope();

            await work(scope.ServiceProvider.GetRequiredService<TService>());
        }
    }
}
