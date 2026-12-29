#region (c) 2024-2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Duende.IdentityServer.EntityFramework.Entities;
using Duende.IdentityServer.EntityFramework.Mappers;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Udap.Common;
using Udap.Common.Models;
using Udap.Server.Storage.DbContexts;
using Udap.Server.Storage.Extensions;
using Udap.Server.Storage.Mappers;
using Udap.Util.Extensions;
using Secret = Duende.IdentityServer.Models.Secret;

namespace Udap.Server.Storage.Stores
{
    /// <inheritdoc /> 
    public class UdapClientRegistrationStore : IUdapClientRegistrationStore
    {
        private readonly IUdapDbAdminContext _dbContext;
        private readonly ILogger<UdapClientRegistrationStore> _logger;

        /// <summary>How far the stored last use of a client may trail its real last use.</summary>
        internal static readonly TimeSpan ClientUseResolution = TimeSpan.FromHours(1);

        // When this process last wrote each client's last use, so a busy client costs one write an hour, not
        // one for every token request.
        private static readonly ConcurrentDictionary<string, DateTime> ClientUseWritten = new();

        public UdapClientRegistrationStore(IUdapDbAdminContext dbContext, ILogger<UdapClientRegistrationStore> logger)
        {
            _dbContext = dbContext;
            _logger = logger;
        }

        public async Task<Duende.IdentityServer.Models.Client?> GetClient(Duende.IdentityServer.Models.Client client, CancellationToken token = default)
        {
            // With the secrets and properties: they hold the UDAP registration (see ClientExtensions).
            var entity = await _dbContext.Clients
                .Include(c => c.ClientSecrets)
                .Include(c => c.Properties)
                .SingleOrDefaultAsync(c => c.ClientId == client.ClientId, token);

            return entity?.ToModel();
        }

        /// <inheritdoc />
        public async Task<UdapClientRegistration?> GetUdapRegistration(string clientId, CancellationToken token = default)
        {
            using var activity = Tracing.StoreActivitySource.StartActivity();
            activity?.SetTag(Tracing.Properties.ClientId, clientId);

            var entity = await _dbContext.Clients
                .AsNoTracking()
                .Include(c => c.ClientSecrets)
                .Include(c => c.Properties)
                .OrderBy(c => c.Id)
                .FirstOrDefaultAsync(c => c.ClientId == clientId, token);

            return entity?.ToModel().ToUdapRegistration();
        }

        /// <inheritdoc />
        public async Task<bool> RecordClientCertificate(string clientId, X509Certificate2 certificate, int? communityId, CancellationToken token = default)
        {
            using var activity = Tracing.StoreActivitySource.StartActivity();
            activity?.SetTag(Tracing.Properties.ClientId, clientId);

            // Read-then-insert: concurrent requests presenting the same new certificate would otherwise both insert.
            using var recordLock = await StripedAsyncLock.AcquireAsync($"clientcert|{clientId}", token);

            var entity = await _dbContext.Clients
                .Include(c => c.ClientSecrets)
                .Include(c => c.Properties)
                .OrderBy(c => c.Id)
                .FirstOrDefaultAsync(c => c.ClientId == clientId, token);

            if (entity == null)
            {
                return false;
            }

            try
            {
                var changed = await UdapClientRegistrationLayout.ApplyAsync(_dbContext, entity, certificate, communityId, DateTime.UtcNow, token);

                if (changed)
                {
                    await _dbContext.SaveChangesAsync(token);
                    _logger.LogInformation("Recorded certificate {Thumbprint} as current for client: {ClientId}", certificate.GetUdapThumbprint(), clientId);
                }

                activity?.SetTag("Recorded", changed);
                return changed;
            }
            catch (DbUpdateException ex)
            {
                // Another server instance recorded the same certificate first (the unique index refused this one).
                _logger.LogWarning(ex, "Could not record certificate {Thumbprint} for client: {ClientId}", certificate.GetUdapThumbprint(), clientId);

                // Leave nothing half-written behind for the next save on this context.
                (_dbContext as DbContext)?.ChangeTracker.Clear();
                return false;
            }
        }

        /// <inheritdoc />
        public async Task RecordClientUse(string clientId, CancellationToken token = default)
        {
            var utcNow = DateTime.UtcNow;
            var cutoff = utcNow - ClientUseResolution;

            if (ClientUseWritten.TryGetValue(clientId, out var written) && written > cutoff)
            {
                return;
            }

            // One statement, and only when the stored time is old: another server instance may have written it.
            await _dbContext.Clients
                .Where(c => c.ClientId == clientId && (c.LastAccessed == null || c.LastAccessed < cutoff))
                .ExecuteUpdateAsync(set => set.SetProperty(c => c.LastAccessed, utcNow), token);

            ClientUseWritten[clientId] = utcNow;
        }

        /// <inheritdoc />
        public async Task<IReadOnlyCollection<Entities.ClientCertificate>> GetClientCertificates(string clientId, CancellationToken token = default)
        {
            return await _dbContext.ClientCertificates
                .AsNoTracking()
                .Where(c => c.ClientId == clientId)
                .OrderByDescending(c => c.IsCurrent)
                .ThenByDescending(c => c.Id)
                .ToListAsync(token);
        }

        
        public async Task<bool> UpsertClient(Duende.IdentityServer.Models.Client client, CancellationToken token = default)
        {
            using var activity = Tracing.StoreActivitySource.StartActivity();
            activity?.SetTag(Tracing.Properties.ClientId, client.ClientId);

            var iss = client.GetUdapIssuer();
            var community = client.GetUdapCommunityId();

            client.Properties.TryGetValue(UdapServerConstants.ClientPropertyConstants.Organization, out var org);
            client.Properties.TryGetValue(UdapServerConstants.ClientPropertyConstants.DataHolder, out var dataHolder);

            // Find-then-insert: concurrent registrations of the same client would otherwise both insert.
            using var upsertLock = await StripedAsyncLock.AcquireAsync($"client|{iss}|{community}|{org}|{dataHolder}", token);

            var existingClient = await _dbContext.Clients
                .Include(c => c.AllowedScopes)
                .Include(c => c.RedirectUris)
                .Include(c => c.PostLogoutRedirectUris)
                .Include(c => c.AllowedGrantTypes)
                .Include(c => c.ClientSecrets)
                .Include(c => c.Properties)
                // First, not Single: a store that already holds duplicates keeps updating the oldest
                // instead of failing every later registration for this client.
                .OrderBy(c => c.Id)
                .FirstOrDefaultAsync(
                    UdapClientRegistrationLayout.MatchesRegistration(iss, community, org, dataHolder),
                    cancellationToken: token);

            if (existingClient != null)
            {
                client.ClientId = existingClient.ClientId;
                existingClient.AllowedScopes = client.AllowedScopes
                    .Select(s => new ClientScope(){ClientId = existingClient.Id, Scope = s})
                    .ToList();
                existingClient.RedirectUris = client.ToEntity().RedirectUris;
                existingClient.PostLogoutRedirectUris = client.ToEntity().PostLogoutRedirectUris;
                existingClient.AllowedGrantTypes = client.ToEntity().AllowedGrantTypes;
                existingClient.AllowOfflineAccess = client.AllowOfflineAccess;
                existingClient.RequirePkce = client.RequirePkce;
                existingClient.RequireDPoP = client.RequireDPoP;
                existingClient.LogoUri = client.LogoUri;
                // When the client last registered again. Created stays the first registration.
                existingClient.Updated = DateTime.UtcNow;

                // A client found by its legacy secrets gets the properties new registrations are keyed by.
                // Its secrets are left to RecordClientCertificate, which the registration calls next: the
                // thumbprint secret and the certificate history change together there, and a certificate that
                // was not recorded is still picked up when the client next authenticates.
                UdapClientRegistrationLayout.EnsureProperty(existingClient, UdapServerConstants.ClientPropertyConstants.Issuer, iss);
                UdapClientRegistrationLayout.EnsureProperty(existingClient, UdapServerConstants.ClientPropertyConstants.CommunityId, community);

                await _dbContext.SaveChangesAsync(token);
                _logger.LogInformation("Updated client: {Id}", existingClient.Id);
                return true;
            }

            _dbContext.Clients.Add(client.ToEntity());
            await _dbContext.SaveChangesAsync(token);
            _logger.LogInformation("Created client");
            return false;
        }

        public async Task<bool> UpsertTieredClient(TieredClient client, CancellationToken token = default)
        {
            using var activity = Tracing.StoreActivitySource.StartActivity();
            activity?.SetTag(Tracing.Properties.ClientId, client.ClientId);
            activity?.SetTag(Tracing.Properties.ClientId, client.IdPBaseUrl);

            using var upsertLock = await StripedAsyncLock.AcquireAsync($"tiered|{client.IdPBaseUrl}|{client.CommunityId}", token);

            var existingClient = await _dbContext.TieredClients
                .OrderBy(t => t.Id)
                .FirstOrDefaultAsync(t =>
                    t.IdPBaseUrl == client.IdPBaseUrl  &&
                    t.CommunityId == client.CommunityId, 
                    cancellationToken: token);
            
            if (existingClient != null)
            {
                // A re-registration (or a disable after invalid_client) replaces what the IdP issued and the
                // enabled flag; only values the caller left empty are kept.
                existingClient.ClientId = string.IsNullOrEmpty(client.ClientId) ? existingClient.ClientId : client.ClientId;
                existingClient.ClientName = client.ClientName ?? existingClient.ClientName;
                existingClient.RedirectUri = client.RedirectUri ?? existingClient.RedirectUri;
                existingClient.ClientUriSan = client.ClientUriSan ?? existingClient.ClientUriSan;
                existingClient.TokenEndpoint = string.IsNullOrEmpty(client.TokenEndpoint) ? existingClient.TokenEndpoint : client.TokenEndpoint;
                existingClient.Enabled = client.Enabled;
                client.ClientId = existingClient.ClientId;

                await _dbContext.SaveChangesAsync(token);
                _logger.LogInformation("Updated client: {Id}", existingClient.Id);
                return true;
            }

            _dbContext.TieredClients.Add(client.ToEntity());

            await _dbContext.SaveChangesAsync(token);
            _logger.LogInformation("Created client");
            return false;
        }

        public async Task<TieredClient?> FindTieredClientById(string clientId, CancellationToken token = default)
        {
            // Rows written before IdP URLs were normalized can share a client_id; prefer the newest enabled one
            // rather than throw.
            var entity = await _dbContext.TieredClients
                .Where(t => t.ClientId == clientId)
                .OrderByDescending(t => t.Enabled)
                .ThenByDescending(t => t.Id)
                .FirstOrDefaultAsync(token);

            // ToModel() returns a non-null empty object for a null entity, so map only when found.
            return entity?.ToModel();
        }

        public async Task<TieredClient?> FindTieredClientByIdPBaseUrl(string idpBaseUrl, CancellationToken token = default)
        {
            var entity = await _dbContext.TieredClients
                .Where(t => t.IdPBaseUrl == idpBaseUrl)
                .OrderByDescending(t => t.Enabled)
                .ThenByDescending(t => t.Id)
                .FirstOrDefaultAsync(token);

            return entity?.ToModel();
        }

        public async Task<TieredClient?> FindTieredClient(string idpBaseUrl, int communityId, CancellationToken token = default)
        {
            var entity = await _dbContext.TieredClients
                .Where(t => t.IdPBaseUrl == idpBaseUrl && t.CommunityId == communityId)
                .OrderByDescending(t => t.Enabled)
                .ThenByDescending(t => t.Id)
                .FirstOrDefaultAsync(token);

            return entity?.ToModel();
        }

        public async Task<TieredClient?> FindTieredClientById(string clientId, string idpBaseUrl, CancellationToken token = default)
        {
            var entity = await _dbContext.TieredClients
                .Where(t => t.ClientId == clientId && t.IdPBaseUrl == idpBaseUrl)
                .OrderByDescending(t => t.Enabled)
                .ThenByDescending(t => t.Id)
                .FirstOrDefaultAsync(token);

            return entity?.ToModel();
        }

        public async Task<int> CancelRegistration(Duende.IdentityServer.Models.Client client, CancellationToken token = default)
        {
            return (await CancelRegistrationWithClientIds(client, token)).Count;
        }

        public async Task<CancelledRegistrations> CancelRegistrationWithClientIds(Duende.IdentityServer.Models.Client client, CancellationToken token = default)
        {
            var iss = client.GetUdapIssuer();
            var community = client.GetUdapCommunityId();

            client.Properties.TryGetValue(UdapServerConstants.ClientPropertyConstants.Organization, out var org);
            client.Properties.TryGetValue(UdapServerConstants.ClientPropertyConstants.DataHolder, out var dataHolder);

            var clientsFound = await _dbContext.Clients
                .Where(UdapClientRegistrationLayout.MatchesRegistration(iss, community, org, dataHolder))
                .ToListAsync(cancellationToken: token);

            if (clientsFound.Count != 0)
            {
                foreach (var clientFound in clientsFound)
                {
                    _dbContext.Clients.Remove(clientFound);
                }

                // The certificate history is kept; nothing is current for a client that is gone.
                await UdapClientRegistrationLayout.RetireAllAsync(
                    _dbContext, clientsFound.Select(c => c.ClientId).ToList(), DateTime.UtcNow, token);

                await _dbContext.SaveChangesAsync(token);
                return new CancelledRegistrations(clientsFound.Count, clientsFound.Select(c => c.ClientId).ToList());
            }

            return new CancelledRegistrations(0, []);
        }

        public async Task<IEnumerable<Anchor>> GetAnchors(string? community, CancellationToken token = default)
        {
            using var activity = Tracing.StoreActivitySource.StartActivity();
            activity?.SetTag(Tracing.Properties.Community, community);

            List<Udap.Server.Storage.Entities.Anchor> anchors;

            if (community == null)
            {
                anchors = await _dbContext.Anchors
                    .Include(a => a.Community)
                    .Include(a => a.Intermediates)
                    .Where(a => a.Community != null && a.Community.Enabled && a.Enabled)
                    .Select(a => a)
                    .ToListAsync(token);
            }
            else
            {
                anchors = await _dbContext.Anchors
                    .Include(a => a.Community)
                    .Include(a => a.Intermediates)
                    .Where(a => a.Community != null && a.Community.Enabled && a.Community.Name == community && a.Enabled)
                    .Select(a => a)
                    .ToListAsync(token);
            }

            return anchors.Select(a => a.ToModel());
        }

        public async Task<IEnumerable<X509Certificate2>?> GetCommunityCertificates(long communityId, CancellationToken token = default)
        {
            using var activity = Tracing.StoreActivitySource.StartActivity();
            activity?.SetTag(Tracing.Properties.Community, communityId);

            // Same Enabled rules as GetAnchors, so disabling an anchor or a community also stops
            // already-registered clients from authenticating at the token endpoint.
            var encodedCerts = await _dbContext.Anchors
                .Where(c => c.CommunityId == communityId
                            && c.Enabled
                            && c.Community != null
                            && c.Community.Enabled)
                .Include(c => c.Intermediates)
                .ToListAsync(token);

            var certificates = encodedCerts.Select(anchor =>
                X509Certificate2.CreateFromPem(anchor.X509Certificate))
                .ToList();

            foreach (var intCert in encodedCerts.SelectMany(anchor => anchor.Intermediates))
            {
                certificates.Add(X509Certificate2.CreateFromPem(intCert.X509Certificate));
            }

            return certificates;
        }

        public async Task<X509Certificate2Collection?> GetIntermediateCertificates(CancellationToken token = default)
        {
            using var activity = Tracing.StoreActivitySource.StartActivity();

            var intermediates = await _dbContext.IntermediateCertificates.ToListAsync(token).ConfigureAwait(false);

            _logger.LogInformation("Found {IntermediateCount} intermediate certificates", intermediates.Count);

            return new X509Certificate2Collection(intermediates
                    .Select(a => X509Certificate2.CreateFromPem(a.X509Certificate)).ToArray());
        }


        public async Task<X509Certificate2Collection?> GetAnchorsCertificates(string? community, CancellationToken token = default)
        {
            using var activity = Tracing.StoreActivitySource.StartActivity();
            activity?.SetTag(Tracing.Properties.Community, community);

            var anchors = (await GetAnchors(community, token).ConfigureAwait(false)).ToList();

            _logger.LogInformation("Found {AnchorCount} anchors for community {Community}", anchors.Count, community);
            _logger.LogDebug("Anchor summary: {Summary}", ShowSummary(anchors));

            if (anchors.Count == 0)
            {
                return new X509Certificate2Collection();
            }

            return new X509Certificate2Collection(anchors.Select(a => X509Certificate2.CreateFromPem(a.Certificate)).ToArray());
        }

        public async Task<int?> GetCommunityId(string community, CancellationToken token = default)
        {
            using var activity = Tracing.StoreActivitySource.StartActivity();
            activity?.SetTag(Tracing.Properties.Community, community);

            if (string.IsNullOrEmpty(community))
            {
                return await _dbContext.Communities.Where(c => c.Default)
                    .Select(c => c.Id)
                    .FirstAsync(token);
            }

            return await _dbContext.Communities.Where(c => c.Name == community)
                .Select(c => c.Id)
                .SingleOrDefaultAsync(token);
        }

        public async Task<string?> GetCommunityName(string communityId, CancellationToken token = default)
        {
            using var activity = Tracing.StoreActivitySource.StartActivity();

            if (!int.TryParse(communityId, out var id))
            {
                return null;
            }

            return await _dbContext.Communities
                .Where(c => c.Id == id)
                .Select(c => c.Name)
                .SingleOrDefaultAsync(token);
        }

        public async Task<ICollection<Secret>?> RolloverClientSecrets(ParsedSecret secret, CancellationToken token = default)
        {
            var rolled = false;
            using var activity = Tracing.StoreActivitySource.StartActivity();
            activity?.SetTag(Tracing.Properties.ClientId, secret.Id);

            using var recordLock = await StripedAsyncLock.AcquireAsync($"clientcert|{secret.Id}", token);

            var entity = await _dbContext.Clients
                .Include(c => c.ClientSecrets)
                .Include(c => c.Properties)
                .SingleOrDefaultAsync(c => c.ClientId == secret.Id, cancellationToken: token);

            if (entity != null)
            {
                var endCertificate = secret.GetUdapEndCert();
                var registeredIssuer = entity.ToModel().GetUdapIssuer();

                // Only a renewal of the client's own certificate rolls forward: it must carry the registered issuer as a URI SAN.
                if(endCertificate != null && endCertificate.NotBefore < DateTime.Now.ToUniversalTime()
                                          && endCertificate.NotAfter > DateTime.Now.ToUniversalTime()
                                          && registeredIssuer != null
                                          && endCertificate.HasUriSubjectAltName(registeredIssuer))
                {
                    rolled = await UdapClientRegistrationLayout.ApplyAsync(_dbContext, entity, endCertificate, null, DateTime.UtcNow, token);
                }

                await _dbContext.SaveChangesAsync(token);
            }

            activity?.SetTag("Rolled", rolled);
            return entity?.ToModel().ClientSecrets;
        }

        private static string ShowSummary(IEnumerable<Anchor> anchors)
        {
            var sb = new StringBuilder();
            sb.Append("Resolved Anchors: | ");

            foreach (var anchor in anchors)
            {
                sb.Append($"{anchor.Name} |");
            }

            return sb.ToString();
        }
    }
}
