#region (c) 2023-2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Duende.IdentityServer.Models;
using Udap.Common;
using Udap.Common.Models;
using Udap.Server.Storage;
using Udap.Server.Storage.Extensions;
using Udap.Server.Storage.Stores;
using Udap.Util.Extensions;
using ClientCertificate = Udap.Server.Storage.Entities.ClientCertificate;
using ParsedSecret = Udap.Common.Models.ParsedSecret;

namespace Udap.Server.Stores.InMemory;

public class InMemoryUdapClientRegistrationStore : IUdapClientRegistrationStore
{
    private readonly List<Duende.IdentityServer.Models.Client> _clients;
    private readonly ICollection<TieredClient> _tieredClients;
    private readonly object _upsertLock = new();
    private readonly IEnumerable<Community> _communities;
    private readonly IEnumerable<Intermediate> _intermediateCertificates;

    // The store is registered scoped while the client list is a singleton, so the certificate history is
    // kept per client list: every store instance over the same list sees the same history.
    private static readonly ConditionalWeakTable<List<Duende.IdentityServer.Models.Client>, List<ClientCertificate>> Histories = new();
    private readonly List<ClientCertificate> _clientCertificates;

    /// <summary>
    /// Initializes a new instance of the <see cref="InMemoryUdapClientRegistrationStore"/> class.
    /// </summary>
    /// <param name="clients"></param>
    /// <param name="tieredClients"></param>
    /// <param name="communities"></param>
    public InMemoryUdapClientRegistrationStore(
        List<Duende.IdentityServer.Models.Client> clients,
        ICollection<TieredClient> tieredClients,
        IEnumerable<Community> communities)
    {
        _clients = clients;
        _clientCertificates = Histories.GetValue(clients, _ => []);
        _communities = communities;
        _tieredClients = tieredClients;
        _intermediateCertificates = _communities
            .Where(c => c.Enabled && c.Anchors != null)
            .SelectMany(c =>
            {
                if (c.Anchors != null)
                {
                    return c.Anchors
                        .SelectMany(a =>
                        {
                            if (a.Intermediates != null)
                            {
                                return a.Intermediates;
                            }
                            return new List<Intermediate>();
                        });
                }
                return new List<Intermediate>();
            })
            .ToList();
    }


    public Task<Duende.IdentityServer.Models.Client?> GetClient(Duende.IdentityServer.Models.Client client, CancellationToken token = default)
    {
        return Task.FromResult(_clients.FirstOrDefault(c => c.ClientId == client.ClientId));
    }

    /// <inheritdoc />
    public Task<UdapClientRegistration?> GetUdapRegistration(string clientId, CancellationToken token = default)
    {
        lock (_clientCertificates)
        {
            return Task.FromResult(_clients.FirstOrDefault(c => c.ClientId == clientId)?.ToUdapRegistration());
        }
    }

    /// <inheritdoc />
    public Task<bool> RecordClientCertificate(string clientId, X509Certificate2 certificate, int? communityId, CancellationToken token = default)
    {
        using var activity = Tracing.StoreActivitySource.StartActivity();
        activity?.SetTag(Tracing.Properties.ClientId, clientId);

        lock (_clientCertificates)
        {
            var client = _clients.FirstOrDefault(c => c.ClientId == clientId);

            return Task.FromResult(client != null && ApplyLayout(client, certificate, communityId, DateTime.UtcNow));
        }
    }

    /// <inheritdoc />
    public Task<IReadOnlyCollection<ClientCertificate>> GetClientCertificates(string clientId, CancellationToken token = default)
    {
        lock (_clientCertificates)
        {
            return Task.FromResult<IReadOnlyCollection<ClientCertificate>>(_clientCertificates
                .Where(c => c.ClientId == clientId)
                .OrderByDescending(c => c.IsCurrent)
                .ThenByDescending(c => c.Id)
                .ToList());
        }
    }


    public Task<bool> UpsertClient(Duende.IdentityServer.Models.Client client, CancellationToken token = default)
    {
        // Find-then-add on a plain list: two concurrent identical registrations would otherwise both add.
        lock (_upsertLock)
        {
            return UpsertClientUnlocked(client);
        }
    }

    private Task<bool> UpsertClientUnlocked(Duende.IdentityServer.Models.Client client)
    {
        using var activity = Tracing.StoreActivitySource.StartActivity();
        activity?.SetTag(Tracing.Properties.ClientId, client.ClientId);

        var iss = client.GetUdapIssuer();
        var community = client.GetUdapCommunityId();

        client.Properties.TryGetValue(UdapServerConstants.ClientPropertyConstants.Organization, out var org);
        client.Properties.TryGetValue(UdapServerConstants.ClientPropertyConstants.DataHolder, out var dataHolder);

        // FirstOrDefault, like the EF store: an existing duplicate must not make every later registration throw.
        var existingClient = _clients.FirstOrDefault(c => MatchesRegistration(c, iss, community, org, dataHolder));

        if (existingClient != null)
        {
            client.ClientId = existingClient.ClientId;
            existingClient.AllowedScopes = client.AllowedScopes;
            existingClient.RedirectUris = client.RedirectUris;
            existingClient.PostLogoutRedirectUris = client.PostLogoutRedirectUris;
            existingClient.AllowedGrantTypes = client.AllowedGrantTypes;
            existingClient.AllowOfflineAccess = client.AllowOfflineAccess;
            existingClient.RequirePkce = client.RequirePkce;
            existingClient.RequireDPoP = client.RequireDPoP;

            // A client found by its legacy secrets gets the properties new registrations are keyed by. Its
            // secrets are left to RecordClientCertificate (see UdapClientRegistrationStore.UpsertClient).
            EnsureProperty(existingClient, UdapServerConstants.ClientPropertyConstants.Issuer, iss);
            EnsureProperty(existingClient, UdapServerConstants.ClientPropertyConstants.CommunityId, community);

            //TODO update Certifications
            //TODO update others?
            return Task.FromResult(true);
        }
        else
        {
            _clients.Add(client);
            return Task.FromResult(false);
        }
    }

    public Task<bool> UpsertTieredClient(TieredClient client, CancellationToken token = default)
    {
        lock (_upsertLock)
        {
            return UpsertTieredClientUnlocked(client);
        }
    }

    private Task<bool> UpsertTieredClientUnlocked(TieredClient client)
    {
        using var activity = Tracing.StoreActivitySource.StartActivity();
        activity?.SetTag(Tracing.Properties.ClientId, client.ClientId);
        activity?.SetTag(Tracing.Properties.ClientId, client.IdPBaseUrl);


        var existingClient = _tieredClients
            .FirstOrDefault(t =>
                    t.IdPBaseUrl == client.IdPBaseUrl &&
                    t.CommunityId == client.CommunityId);

        if (existingClient != null)
        {
            // A re-registration (or a disable after invalid_client) replaces what the IdP issued and the
            // enabled flag; only values the caller left empty are kept.
            if (!ReferenceEquals(existingClient, client))
            {
                existingClient.ClientId = string.IsNullOrEmpty(client.ClientId) ? existingClient.ClientId : client.ClientId;
                existingClient.ClientName = client.ClientName ?? existingClient.ClientName;
                existingClient.RedirectUri = client.RedirectUri ?? existingClient.RedirectUri;
                existingClient.ClientUriSan = client.ClientUriSan ?? existingClient.ClientUriSan;
                existingClient.TokenEndpoint = string.IsNullOrEmpty(client.TokenEndpoint) ? existingClient.TokenEndpoint : client.TokenEndpoint;
                existingClient.Enabled = client.Enabled;
            }

            client.ClientId = existingClient.ClientId;
            return Task.FromResult(true);
        }

        _tieredClients.Add(client);
        return Task.FromResult(false);
    }

    public Task<TieredClient?> FindTieredClientById(string clientId, CancellationToken token = default)
    {
        return Task.FromResult(_tieredClients
            .Where(t => t.ClientId == clientId)
            .OrderByDescending(t => t.Enabled)
            .FirstOrDefault());
    }

    public Task<TieredClient?> FindTieredClientByIdPBaseUrl(string idpBaseUrl, CancellationToken token = default)
    {
        return Task.FromResult(_tieredClients
            .Where(t => t.IdPBaseUrl == idpBaseUrl)
            .OrderByDescending(t => t.Enabled)
            .FirstOrDefault());
    }

    public Task<TieredClient?> FindTieredClient(string idpBaseUrl, int communityId, CancellationToken token = default)
    {
        return Task.FromResult(_tieredClients
            .Where(t => t.IdPBaseUrl == idpBaseUrl && t.CommunityId == communityId)
            .OrderByDescending(t => t.Enabled)
            .FirstOrDefault());
    }

    public Task<TieredClient?> FindTieredClientById(string clientId, string idpBaseUrl, CancellationToken token = default)
    {
        return Task.FromResult(_tieredClients
            .Where(t => t.ClientId == clientId && t.IdPBaseUrl == idpBaseUrl)
            .OrderByDescending(t => t.Enabled)
            .FirstOrDefault());
    }

    public async Task<int> CancelRegistration(Duende.IdentityServer.Models.Client client, CancellationToken token = default)
    {
        return (await CancelRegistrationWithClientIds(client, token)).Count;
    }

    public Task<CancelledRegistrations> CancelRegistrationWithClientIds(Duende.IdentityServer.Models.Client client, CancellationToken token = default)
    {
        var iss = client.GetUdapIssuer();
        var community = client.GetUdapCommunityId();

        client.Properties.TryGetValue(UdapServerConstants.ClientPropertyConstants.Organization, out var org);
        client.Properties.TryGetValue(UdapServerConstants.ClientPropertyConstants.DataHolder, out var dataHolder);

        var clientsFound = _clients
            .Where(c => MatchesRegistration(c, iss, community, org, dataHolder))
            .ToList();

        if (clientsFound.Count != 0)
        {
            foreach (var clientFound in clientsFound)
            {
                _clients.Remove(clientFound);
            }

            // The certificate history is kept; nothing is current for a client that is gone.
            lock (_clientCertificates)
            {
                var utcNow = DateTime.UtcNow;

                foreach (var row in _clientCertificates.Where(c => c.IsCurrent && clientsFound.Any(f => f.ClientId == c.ClientId)))
                {
                    row.IsCurrent = false;
                    row.RetiredUtc = utcNow;
                }
            }

            return Task.FromResult(new CancelledRegistrations(
                clientsFound.Count,
                clientsFound.Select(c => c.ClientId).ToList()));
        }

        return Task.FromResult(new CancelledRegistrations(0, []));
    }

    public Task<IEnumerable<Anchor>> GetAnchors(string? community, CancellationToken token = default)
    {
        using var activity = Tracing.StoreActivitySource.StartActivity();
        activity?.SetTag(Tracing.Properties.Community, community);

        List<Anchor> anchors;

        if (community == null)
        {
            anchors = _communities
                .Where(c => c.Enabled && c.Anchors != null)
                .SelectMany(c => c.Anchors!)
                .Where(a => a.Enabled)
                .ToList();
        }
        else
        {
            anchors = _communities
                .Where(c => c.Name == community && c.Enabled && c.Anchors != null)
                .SelectMany(c => c.Anchors!)
                .Where(a => a.Enabled)
                .ToList();
        }

        return Task.FromResult(anchors.AsEnumerable());
    }

    public Task<IEnumerable<X509Certificate2>?> GetCommunityCertificates(long communityId, CancellationToken token = default)
    {
        using var activity = Tracing.StoreActivitySource.StartActivity();
        activity?.SetTag(Tracing.Properties.CommunityId, communityId);

        var anchors = _communities
            .Where(c => c.Id == communityId && c.Enabled && c.Anchors != null)
            .SelectMany(c => c.Anchors!)
            .Where(a => a.Enabled)
            .ToList();

        if (anchors.Count == 0)
        {
            return Task.FromResult<IEnumerable<X509Certificate2>?>(null);
        }
        
        var encodedCerts = new List<X509Certificate2>();
        
        foreach (var anchor in anchors)
        {
            encodedCerts.Add(X509Certificate2.CreateFromPem(anchor.Certificate));
            if (anchor.Intermediates != null)
            {
                encodedCerts.AddRange(anchor.Intermediates.Select(i => 
                    X509Certificate2.CreateFromPem(i.Certificate)));
            }
        }

        return Task.FromResult(encodedCerts.AsEnumerable())!;
    }

    public Task<X509Certificate2Collection?> GetIntermediateCertificates(CancellationToken token = default)
    {
        using var activity = Tracing.StoreActivitySource.StartActivity();

        var intermediates = _intermediateCertificates.ToList();
        var certificates = new X509Certificate2Collection(intermediates
                    .Select(a => X509Certificate2.CreateFromPem(a.Certificate)).ToArray());

        return Task.FromResult<X509Certificate2Collection?>(certificates);
    }

    public Task<X509Certificate2Collection?> GetAnchorsCertificates(string? community, CancellationToken token = default)
    {
        using var activity = Tracing.StoreActivitySource.StartActivity();
        activity?.SetTag(Tracing.Properties.Community, community);

        var anchors = GetAnchors(community, token).Result.ToList();

        if (anchors.Count == 0)
        {
            return Task.FromResult<X509Certificate2Collection?>(null);
        }

        var certificates = new X509Certificate2Collection(
            anchors.Select(a =>
                X509Certificate2.CreateFromPem(a.Certificate))
                .ToArray());

        return Task.FromResult<X509Certificate2Collection?>(certificates);
    }

    public Task<int?> GetCommunityId(string community, CancellationToken token = default)
    {
        int? id;
        if (string.IsNullOrEmpty(community))
        {
            id = _communities.Where(c => c.Default)
                .Select(c => c.Id)
            .First();

            return Task.FromResult(id);
        }

        id = _communities.Where(c => c.Name == community)
            .Select(c => c.Id)
            .SingleOrDefault();

        return Task.FromResult(id);
    }

    public Task<string?> GetCommunityName(string communityId, CancellationToken token = default)
    {
        if (!int.TryParse(communityId, out var id))
        {
            return Task.FromResult<string?>(null);
        }

        // Use FirstOrDefault because in-memory communities may share default IDs (0)
        // when tests don't assign explicit IDs. The EF store uses SingleOrDefaultAsync
        // since the database enforces unique primary keys.
        var name = _communities.Where(c => c.Id == id)
            .Select(c => c.Name)
            .FirstOrDefault();

        return Task.FromResult(name);
    }

    public Task<ICollection<Secret>?> RolloverClientSecrets(ParsedSecret secret, CancellationToken token = default)
    {
        var rolled = false;
        using var activity = Tracing.StoreActivitySource.StartActivity();
        activity?.SetTag(Tracing.Properties.ClientId, secret.Id);

        var client = _clients.SingleOrDefault(c => c.ClientId == secret.Id);

        if (client != null)
        {
            var endCertificate = secret.GetUdapEndCert();
            var registeredIssuer = client.GetUdapIssuer();

            // Only a renewal of the client's own certificate rolls forward: it must carry the registered issuer as a URI SAN.
            if (endCertificate != null && endCertificate.NotBefore < DateTime.Now.ToUniversalTime()
                                       && endCertificate.NotAfter > DateTime.Now.ToUniversalTime()
                                       && registeredIssuer != null
                                       && endCertificate.HasUriSubjectAltName(registeredIssuer))
            {
                lock (_clientCertificates)
                {
                    rolled = ApplyLayout(client, endCertificate, null, DateTime.UtcNow);
                }
            }
        }

        activity?.SetTag("Rolled", rolled);
        return Task.FromResult(client?.ClientSecrets);
    }

    private static bool MatchesRegistration(
        Duende.IdentityServer.Models.Client client,
        string? issuer,
        string? communityId,
        string? org,
        string? dataHolder)
    {
        // GetUdapIssuer and GetUdapCommunityId read the properties, then the legacy secrets.
        return issuer != null && client.GetUdapIssuer() == issuer &&
               communityId != null && client.GetUdapCommunityId() == communityId &&
               client.Properties.Any(p => p.Key == UdapServerConstants.ClientPropertyConstants.Organization && p.Value == org) &&
               client.Properties.Any(p => p.Key == UdapServerConstants.ClientPropertyConstants.DataHolder && p.Value == dataHolder);
    }

    private static bool EnsureProperty(Duende.IdentityServer.Models.Client client, string key, string? value)
    {
        if (string.IsNullOrEmpty(value) || client.Properties.ContainsKey(key))
        {
            return false;
        }

        client.Properties[key] = value;
        return true;
    }

    /// <summary>
    /// Brings <paramref name="client"/> to the current layout with <paramref name="certificate"/> as its current
    /// certificate, like the EF store does. Call it holding the lock on <see cref="_clientCertificates"/>.
    /// </summary>
    private bool ApplyLayout(Duende.IdentityServer.Models.Client client, X509Certificate2 certificate, int? communityId, DateTime utcNow)
    {
        var legacySecrets = client.ClientSecrets
            .Where(s => s.Type is UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME
                or UdapServerConstants.SecretTypes.UDAP_COMMUNITY
                or UdapServerConstants.SecretTypes.UDAP_X509_CERTIFICATE)
            .ToList();

        // Legacy layout: issuer and community id move from secrets to properties.
        var changed = EnsureProperty(client, UdapServerConstants.ClientPropertyConstants.Issuer,
            legacySecrets.FirstOrDefault(s => s.Type == UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME)?.Value);

        changed |= EnsureProperty(client, UdapServerConstants.ClientPropertyConstants.CommunityId,
            legacySecrets.FirstOrDefault(s => s.Type == UdapServerConstants.SecretTypes.UDAP_COMMUNITY)?.Value
            ?? communityId?.ToString());

        int? rowCommunityId = int.TryParse(client.GetUdapCommunityId(), out var parsed) ? parsed : communityId;
        var thumbprint = certificate.GetUdapThumbprint();
        var rows = _clientCertificates.Where(c => c.ClientId == client.ClientId).ToList();

        // Legacy layout: the certificate secret becomes a history row.
        var legacyCertificate = ReadCertificate(
            legacySecrets.FirstOrDefault(s => s.Type == UdapServerConstants.SecretTypes.UDAP_X509_CERTIFICATE)?.Value);

        if (legacyCertificate != null)
        {
            var legacyThumbprint = legacyCertificate.GetUdapThumbprint();

            if (legacyThumbprint != thumbprint && rows.All(r => r.Thumbprint != legacyThumbprint))
            {
                var legacyRow = NewRow(legacyCertificate, client.ClientId, rowCommunityId, utcNow);
                legacyRow.IsCurrent = false;
                legacyRow.RetiredUtc = utcNow;
                changed = true;
            }
        }

        foreach (var replaced in rows.Where(r => r.IsCurrent && r.Thumbprint != thumbprint))
        {
            replaced.IsCurrent = false;
            replaced.RetiredUtc = utcNow;
            changed = true;
        }

        var currentRow = rows.FirstOrDefault(r => r.Thumbprint == thumbprint);

        if (currentRow == null)
        {
            NewRow(certificate, client.ClientId, rowCommunityId, utcNow);
            changed = true;
        }
        else if (!currentRow.IsCurrent || currentRow.RetiredUtc != null)
        {
            // The client went back to a certificate it used before.
            currentRow.IsCurrent = true;
            currentRow.RetiredUtc = null;
            changed = true;
        }

        var expiration = certificate.NotAfter.ToUniversalTime();
        var thumbprintSecrets = client.ClientSecrets
            .Where(s => s.Type == UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT)
            .ToList();

        if (thumbprintSecrets.Count == 0)
        {
            client.ClientSecrets.Add(new Secret
            {
                Type = UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT,
                Value = thumbprint,
                Expiration = expiration
            });
            changed = true;
        }
        else if (thumbprintSecrets[0].Value != thumbprint || thumbprintSecrets[0].Expiration != expiration)
        {
            thumbprintSecrets[0].Value = thumbprint;
            thumbprintSecrets[0].Expiration = expiration;
            changed = true;
        }

        foreach (var obsolete in thumbprintSecrets.Skip(1).Concat(legacySecrets))
        {
            client.ClientSecrets.Remove(obsolete);
            changed = true;
        }

        return changed;
    }

    private ClientCertificate NewRow(X509Certificate2 certificate, string clientId, int? communityId, DateTime utcNow)
    {
        var row = certificate.ToClientCertificate(clientId, communityId, utcNow);
        row.Id = _clientCertificates.Count == 0 ? 1 : _clientCertificates.Max(c => c.Id) + 1;
        _clientCertificates.Add(row);

        return row;
    }

    private static X509Certificate2? ReadCertificate(string? base64Der)
    {
        if (string.IsNullOrEmpty(base64Der))
        {
            return null;
        }

        try
        {
            return X509CertificateLoader.LoadCertificate(Convert.FromBase64String(base64Der));
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return null;
        }
    }
}
