#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Linq.Expressions;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Duende.IdentityServer.EntityFramework.Entities;
using Microsoft.EntityFrameworkCore;
using Udap.Server.Storage.DbContexts;
using Udap.Server.Storage.Extensions;
using ClientCertificate = Udap.Server.Storage.Entities.ClientCertificate;

namespace Udap.Server.Storage.Stores;

/// <summary>
/// Writes the storage layout of a UDAP client registration: issuer and community id as client properties, the
/// current certificate's thumbprint as a secret, and the certificates as <see cref="ClientCertificate"/> rows.
/// Shared by <see cref="UdapClientRegistrationStore"/> and <see cref="UdapClientRegistrationLayoutMigrator"/>.
/// </summary>
internal static class UdapClientRegistrationLayout
{
    /// <summary>
    /// Matches the client registered by this issuer in this community for this organization and data holder.
    /// </summary>
    public static Expression<Func<Client, bool>> MatchesRegistration(string? issuer, string? communityId, string? org, string? dataHolder)
    {
        return c =>
            // Issuer: the property, or the legacy secret (remove with the legacy secret types).
            (c.Properties.Any(p => p.Key == UdapServerConstants.ClientPropertyConstants.Issuer && p.Value == issuer) ||
             c.ClientSecrets.Any(cs => cs.Type == UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME && cs.Value == issuer)) &&
            // Community: the property, or the legacy secret (remove with the legacy secret types).
            (c.Properties.Any(p => p.Key == UdapServerConstants.ClientPropertyConstants.CommunityId && p.Value == communityId) ||
             c.ClientSecrets.Any(cs => cs.Type == UdapServerConstants.SecretTypes.UDAP_COMMUNITY && cs.Value == communityId)) &&
            // Must have BOTH key/value properties
            c.Properties.Any(p => p.Key == UdapServerConstants.ClientPropertyConstants.Organization && p.Value == org) &&
            c.Properties.Any(p => p.Key == UdapServerConstants.ClientPropertyConstants.DataHolder && p.Value == dataHolder);
    }

    /// <summary>
    /// Adds the property unless the client already has it. Returns <c>true</c> when it was added.
    /// </summary>
    public static bool EnsureProperty(Client client, string key, string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        client.Properties ??= [];

        if (client.Properties.Any(p => p.Key == key))
        {
            return false;
        }

        client.Properties.Add(new ClientProperty { ClientId = client.Id, Key = key, Value = value });
        return true;
    }

    /// <summary>
    /// Brings <paramref name="client"/> to the current layout with <paramref name="certificate"/> as its
    /// current certificate. The caller saves. <paramref name="client"/> must be tracked, with its secrets and
    /// properties loaded.
    /// </summary>
    /// <param name="dbContext"></param>
    /// <param name="client"></param>
    /// <param name="certificate">
    /// The client's current certificate. Null to take it from the legacy certificate secret; a client that has
    /// neither keeps its legacy secrets until it presents a certificate.
    /// </param>
    /// <param name="communityId">The client's community, used when the client does not record one.</param>
    /// <param name="utcNow"></param>
    /// <param name="token"></param>
    /// <returns><c>true</c> when something changed.</returns>
    public static async Task<bool> ApplyAsync(
        IUdapDbAdminContext dbContext,
        Client client,
        X509Certificate2? certificate,
        int? communityId,
        DateTime utcNow,
        CancellationToken token)
    {
        client.ClientSecrets ??= [];
        var legacySecrets = client.ClientSecrets.Where(s => ClientExtensions.IsLegacyUdapSecretType(s.Type)).ToList();

        // Legacy layout: issuer and community id move from secrets to properties.
        var changed = EnsureProperty(client, UdapServerConstants.ClientPropertyConstants.Issuer,
            legacySecrets.FirstOrDefault(s => s.Type == UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME)?.Value);

        changed |= EnsureProperty(client, UdapServerConstants.ClientPropertyConstants.CommunityId,
            legacySecrets.FirstOrDefault(s => s.Type == UdapServerConstants.SecretTypes.UDAP_COMMUNITY)?.Value
            ?? communityId?.ToString());

        var recordedCommunity = client.Properties?
            .FirstOrDefault(p => p.Key == UdapServerConstants.ClientPropertyConstants.CommunityId)?.Value;
        int? rowCommunityId = int.TryParse(recordedCommunity, out var parsed) ? parsed : communityId;

        // Legacy layout: the certificate secret becomes a history row.
        var legacyCertificate = ReadCertificate(
            legacySecrets.FirstOrDefault(s => s.Type == UdapServerConstants.SecretTypes.UDAP_X509_CERTIFICATE)?.Value);

        var current = certificate ?? legacyCertificate;

        if (current == null)
        {
            // Without a certificate there is no thumbprint secret to write, and Duende refuses a confidential
            // client that has no secret at all. The legacy secrets stay until the client presents a certificate.
            return changed;
        }

        var currentThumbprint = current.GetUdapThumbprint();
        var rows = await dbContext.ClientCertificates
            .Where(c => c.ClientId == client.ClientId)
            .ToListAsync(token);

        if (legacyCertificate != null)
        {
            var legacyThumbprint = legacyCertificate.GetUdapThumbprint();

            if (legacyThumbprint != currentThumbprint && rows.All(r => r.Thumbprint != legacyThumbprint))
            {
                var legacyRow = legacyCertificate.ToClientCertificate(client.ClientId, rowCommunityId, utcNow);
                legacyRow.IsCurrent = false;
                legacyRow.RetiredUtc = utcNow;
                dbContext.ClientCertificates.Add(legacyRow);
                changed = true;
            }
        }

        foreach (var replaced in rows.Where(r => r.IsCurrent && r.Thumbprint != currentThumbprint))
        {
            replaced.IsCurrent = false;
            replaced.RetiredUtc = utcNow;
            changed = true;
        }

        var currentRow = rows.FirstOrDefault(r => r.Thumbprint == currentThumbprint);

        if (currentRow == null)
        {
            dbContext.ClientCertificates.Add(current.ToClientCertificate(client.ClientId, rowCommunityId, utcNow));
            changed = true;
        }
        else if (!currentRow.IsCurrent || currentRow.RetiredUtc != null)
        {
            // The client went back to a certificate it used before.
            currentRow.IsCurrent = true;
            currentRow.RetiredUtc = null;
            changed = true;
        }

        changed |= SetThumbprintSecret(client, currentThumbprint, current.NotAfter.ToUniversalTime(), utcNow);

        foreach (var legacySecret in legacySecrets)
        {
            client.ClientSecrets.Remove(legacySecret);
            changed = true;
        }

        return changed;
    }

    /// <summary>
    /// Marks every current certificate of the clients as retired. The caller saves.
    /// </summary>
    public static async Task RetireAllAsync(
        IUdapDbAdminContext dbContext,
        IReadOnlyCollection<string> clientIds,
        DateTime utcNow,
        CancellationToken token)
    {
        var rows = await dbContext.ClientCertificates
            .Where(c => clientIds.Contains(c.ClientId) && c.IsCurrent)
            .ToListAsync(token);

        foreach (var row in rows)
        {
            row.IsCurrent = false;
            row.RetiredUtc = utcNow;
        }
    }

    private static bool SetThumbprintSecret(Client client, string thumbprint, DateTime expiration, DateTime utcNow)
    {
        var secrets = client.ClientSecrets
            .Where(s => s.Type == UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT)
            .ToList();

        if (secrets.Count == 0)
        {
            client.ClientSecrets.Add(new ClientSecret
            {
                ClientId = client.Id,
                Type = UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT,
                Value = thumbprint,
                Expiration = expiration,
                Created = utcNow
            });

            return true;
        }

        var changed = false;
        var secret = secrets[0];

        if (secret.Value != thumbprint || secret.Expiration != expiration)
        {
            secret.Value = thumbprint;
            secret.Expiration = expiration;
            changed = true;
        }

        foreach (var duplicate in secrets.Skip(1))
        {
            client.ClientSecrets.Remove(duplicate);
            changed = true;
        }

        return changed;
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
