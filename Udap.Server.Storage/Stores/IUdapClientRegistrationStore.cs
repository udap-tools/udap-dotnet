#region (c) 2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Udap.Common.Models;
using Udap.Server.Storage.Extensions;

namespace Udap.Server.Storage.Stores;

/// <summary>
/// UDAP store used for storage during registration
/// </summary>
public interface IUdapClientRegistrationStore
{
    Task<Duende.IdentityServer.Models.Client?> GetClient(Duende.IdentityServer.Models.Client client, CancellationToken token = default);

    /// <summary>
    /// The UDAP store keys clients by the issuer they registered with (the URI subject alternative name of the
    /// certificate) and the community they registered in: the
    /// <see cref="UdapServerConstants.ClientPropertyConstants.Issuer"/> and
    /// <see cref="UdapServerConstants.ClientPropertyConstants.CommunityId"/> client properties, or for a client
    /// still on the legacy layout the <see cref="UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME"/> and
    /// <see cref="UdapServerConstants.SecretTypes.UDAP_COMMUNITY"/> secrets.
    /// Call <see cref="RecordClientCertificate"/> afterwards with the client's certificate.
    /// </summary>
    /// <param name="client"></param>
    /// <param name="token"></param>
    /// <returns>Returns true if client is updated, false if created</returns>
    Task<bool> UpsertClient(Duende.IdentityServer.Models.Client client, CancellationToken token = default);

    Task<bool> UpsertTieredClient(TieredClient client, CancellationToken token = default);

    Task<TieredClient?> FindTieredClientById(string clientId, CancellationToken token = default);

    /// <summary>
    /// Finds a registered Tiered (federated) client by the IdP's base URL — the key
    /// <see cref="UpsertTieredClient"/> stores records under. Use this from the Tiered OAuth
    /// challenge, where the lookup value is the IdP base URL, not the issued client_id.
    /// Returns null when no matching record exists.
    /// </summary>
    Task<TieredClient?> FindTieredClientByIdPBaseUrl(string idpBaseUrl, CancellationToken token = default);

    /// <summary>
    /// Finds the Tiered client registered at <paramref name="idpBaseUrl"/> for <paramref name="communityId"/>, the key
    /// <see cref="UpsertTieredClient"/> stores records under. Returns null when there is none.
    /// The default implementation filters <see cref="FindTieredClientByIdPBaseUrl"/>; stores should override it with
    /// a query on both values.
    /// </summary>
    async Task<TieredClient?> FindTieredClient(string idpBaseUrl, int communityId, CancellationToken token = default)
    {
        var client = await FindTieredClientByIdPBaseUrl(idpBaseUrl, token);
        return client != null && client.CommunityId == communityId ? client : null;
    }

    /// <summary>
    /// Finds the Tiered client with <paramref name="clientId"/> registered at <paramref name="idpBaseUrl"/>. Two IdPs
    /// can issue the same client_id, so a callback looks its registration up by both. Returns null when there is none.
    /// The default implementation filters <see cref="FindTieredClientById"/>; stores should override it with a query
    /// on both values.
    /// </summary>
    async Task<TieredClient?> FindTieredClientById(string clientId, string idpBaseUrl, CancellationToken token = default)
    {
        var client = await FindTieredClientById(clientId, token);
        return client != null && string.Equals(client.IdPBaseUrl, idpBaseUrl, StringComparison.Ordinal) ? client : null;
    }
    /// <summary>
    /// Cancel registration by passing an empty grant_types claim.  The cancel registration will cancel the
    /// community specific registration based on the signed_software statement. 
    /// </summary>
    /// <param name="client"></param>
    /// <param name="token"></param>
    /// <returns>The number of clients deleted</returns>
    Task<int> CancelRegistration(Duende.IdentityServer.Models.Client client, CancellationToken token = default);

    /// <summary>
    /// <see cref="CancelRegistration"/>, also returning the <c>client_id</c> of every client it removed, so the
    /// caller can remove what else is stored under those ids (persisted grants).
    /// The default implementation calls <see cref="CancelRegistration"/> and reports no ids; stores should
    /// override it.
    /// </summary>
    /// <param name="client"></param>
    /// <param name="token"></param>
    /// <returns>The number of clients deleted and their client_ids</returns>
    async Task<CancelledRegistrations> CancelRegistrationWithClientIds(Duende.IdentityServer.Models.Client client, CancellationToken token = default)
    {
        return new CancelledRegistrations(await CancelRegistration(client, token), []);
    }

    Task<IEnumerable<Anchor>> GetAnchors(string? community, CancellationToken token = default);

    Task<IEnumerable<X509Certificate2>?> GetCommunityCertificates(long communityId, CancellationToken token = default);

    Task<X509Certificate2Collection?> GetIntermediateCertificates(CancellationToken token = default);

    Task<X509Certificate2Collection?> GetAnchorsCertificates(string? community, CancellationToken token = default);
    Task<int?> GetCommunityId(string community, CancellationToken token = default);

    /// <summary>
    /// Reverse lookup: resolves a community name (URI) from a community ID.
    /// </summary>
    Task<string?> GetCommunityName(string communityId, CancellationToken token = default);

    /// <summary>
    /// Makes the certificate in the client assertion of <paramref name="secret"/> the client's current
    /// certificate, when it is within its validity period and carries the registered issuer as a URI subject
    /// alternative name. The caller validates the certificate chain.
    /// Prefer <see cref="RecordClientCertificate"/>, which takes the certificate itself.
    /// </summary>
    /// <returns>The client's secrets, or null when there is no such client.</returns>
    Task<ICollection<Duende.IdentityServer.Models.Secret>?> RolloverClientSecrets(ParsedSecret secret, CancellationToken token = default);

    /// <summary>
    /// Reads the UDAP registration data of a client from the store: issuer, community and current certificate
    /// thumbprint, from the client properties and the
    /// <see cref="UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT"/> secret, or from the legacy secrets.
    /// Unlike the secrets Duende hands a secret validator, this sees expired secrets too.
    /// The default implementation reads the client through <see cref="GetClient"/>; stores should override it.
    /// </summary>
    /// <returns>The registration, or null when there is no such client.</returns>
    async Task<UdapClientRegistration?> GetUdapRegistration(string clientId, CancellationToken token = default)
    {
        Duende.IdentityServer.Models.Client? client;

        try
        {
            client = await GetClient(new Duende.IdentityServer.Models.Client { ClientId = clientId }, token);
        }
        catch (Exception ex) when (ex is NotImplementedException or NotSupportedException)
        {
            return null;
        }

        return client?.ToUdapRegistration();
    }

    /// <summary>
    /// Makes <paramref name="certificate"/> the current certificate of a client: adds it to the client's
    /// certificate history (retiring the certificate it replaces), and sets the
    /// <see cref="UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT"/> secret to its thumbprint and
    /// expiration. A client still on the legacy layout is converted. Recording the current certificate again
    /// changes nothing. Call it only with a certificate that passed chain validation.
    /// The default implementation records nothing; stores should override it.
    /// </summary>
    /// <param name="clientId">The <c>client_id</c> of a registered client.</param>
    /// <param name="certificate">The client's validated certificate.</param>
    /// <param name="communityId">The community the client is registered in, when the caller knows it.</param>
    /// <param name="token"></param>
    /// <returns><c>true</c> when the store changed.</returns>
    Task<bool> RecordClientCertificate(string clientId, X509Certificate2 certificate, int? communityId, CancellationToken token = default)
    {
        return Task.FromResult(false);
    }

    /// <summary>
    /// Notes that a client has just authenticated, so an operator can see which registered clients are in use.
    /// A store need not write on every call: the time it keeps may trail the client's last use by up to an hour.
    /// The default implementation records nothing; stores should override it.
    /// </summary>
    /// <param name="clientId">The <c>client_id</c> of a registered client.</param>
    /// <param name="token"></param>
    Task RecordClientUse(string clientId, CancellationToken token = default)
    {
        return Task.CompletedTask;
    }

    /// <summary>
    /// The certificates a client has used, newest first. The one with
    /// <see cref="Entities.ClientCertificate.IsCurrent"/> set is in use.
    /// The default implementation reports none; stores should override it.
    /// </summary>
    Task<IReadOnlyCollection<Entities.ClientCertificate>> GetClientCertificates(string clientId, CancellationToken token = default)
    {
        return Task.FromResult<IReadOnlyCollection<Entities.ClientCertificate>>([]);
    }
}

/// <summary>
/// The UDAP registration data of a client, see <see cref="IUdapClientRegistrationStore.GetUdapRegistration"/>.
/// </summary>
/// <param name="ClientId">The <c>client_id</c>.</param>
/// <param name="Issuer">The issuer the client registered with. Null when the client is not a UDAP client.</param>
/// <param name="CommunityId">The id of the community the client registered in.</param>
/// <param name="CertificateThumbprint">
/// The SHA-256 thumbprint (uppercase hex) of the client's current certificate. Null for a client on the legacy layout.
/// </param>
/// <param name="CertificateExpiration">When the current certificate expires.</param>
/// <param name="IsLegacyLayout">
/// <c>true</c> when the client still has legacy UDAP secrets; <see cref="IUdapClientRegistrationStore.RecordClientCertificate"/>
/// converts it.
/// </param>
public sealed record UdapClientRegistration(
    string ClientId,
    string? Issuer,
    int? CommunityId,
    string? CertificateThumbprint,
    DateTime? CertificateExpiration,
    bool IsLegacyLayout);

/// <summary>
/// The result of <see cref="IUdapClientRegistrationStore.CancelRegistrationWithClientIds"/>.
/// </summary>
/// <param name="Count">The number of clients deleted.</param>
/// <param name="ClientIds">
/// The client_id of each deleted client. Empty when the store does not report them, even if
/// <paramref name="Count"/> is not zero.
/// </param>
public sealed record CancelledRegistrations(int Count, IReadOnlyCollection<string> ClientIds);