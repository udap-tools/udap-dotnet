#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Udap.Server.Storage.DbContexts;
using Udap.Server.Storage.Extensions;

namespace Udap.Server.Storage.Stores;

/// <summary>
/// Converts every client registered in the legacy layout to the current one, in one pass. The legacy layout
/// kept the issuer, the community id and the certificate in three client secrets
/// (<see cref="UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME"/>,
/// <see cref="UdapServerConstants.SecretTypes.UDAP_COMMUNITY"/>,
/// <see cref="UdapServerConstants.SecretTypes.UDAP_X509_CERTIFICATE"/>). The current layout keeps issuer and
/// community id as client properties, the certificate as a <c>ClientCertificates</c> row and its thumbprint as
/// a <see cref="UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT"/> secret.
/// Running it is optional: the server reads both layouts and converts a client when it registers again or
/// presents a certificate. It is safe to run more than once, and on an empty database.
/// </summary>
public class UdapClientRegistrationLayoutMigrator
{
    private readonly IUdapDbAdminContext _dbContext;
    private readonly ILogger _logger;

    public UdapClientRegistrationLayoutMigrator(
        IUdapDbAdminContext dbContext,
        ILogger<UdapClientRegistrationLayoutMigrator>? logger = null)
    {
        _dbContext = dbContext;
        _logger = logger ?? NullLogger<UdapClientRegistrationLayoutMigrator>.Instance;
    }

    /// <summary>
    /// Converts the clients that still have legacy secrets.
    /// A legacy client without a certificate secret gets its properties but keeps its legacy secrets: it is
    /// converted when it next presents a certificate.
    /// </summary>
    /// <returns>The number of clients that no longer have legacy secrets because of this run.</returns>
    public async Task<int> MigrateAsync(CancellationToken token = default)
    {
        var ids = await _dbContext.Clients
            .Where(c => c.ClientSecrets.Any(s =>
                s.Type == UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME ||
                s.Type == UdapServerConstants.SecretTypes.UDAP_COMMUNITY ||
                s.Type == UdapServerConstants.SecretTypes.UDAP_X509_CERTIFICATE))
            .OrderBy(c => c.Id)
            .Select(c => c.Id)
            .ToListAsync(token);

        var converted = 0;

        foreach (var id in ids)
        {
            var client = await _dbContext.Clients
                .Include(c => c.ClientSecrets)
                .Include(c => c.Properties)
                .SingleAsync(c => c.Id == id, token);

            // One save per client: each client is converted completely or not at all.
            if (await UdapClientRegistrationLayout.ApplyAsync(_dbContext, client, null, null, DateTime.UtcNow, token))
            {
                await _dbContext.SaveChangesAsync(token);
            }

            if (client.ClientSecrets.Any(s => ClientExtensions.IsLegacyUdapSecretType(s.Type)))
            {
                _logger.LogInformation(
                    "Client {ClientId} has no certificate secret; it keeps the legacy layout until it presents a certificate",
                    client.ClientId);
            }
            else
            {
                converted++;
            }
        }

        if (converted > 0)
        {
            _logger.LogInformation("Converted {Count} UDAP client registrations to the current storage layout", converted);
        }

        return converted;
    }
}
