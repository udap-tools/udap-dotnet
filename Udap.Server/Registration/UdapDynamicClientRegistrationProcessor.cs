#region (c) 2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Duende.IdentityModel;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Stores;
using Microsoft.Extensions.Logging;
using Udap.Server.Configuration;
using Udap.Server.Storage;
using Udap.Server.Storage.Extensions;
using Udap.Server.Storage.Stores;

namespace Udap.Server.Registration;

/// <summary>
/// Creates and persists a <see cref="Client"/> from a validated UDAP registration context.
/// </summary>
public class UdapDynamicClientRegistrationProcessor : IUdapDynamicClientRegistrationProcessor
{
    private readonly IUdapClientRegistrationStore _store;
    private readonly ServerSettings _serverSettings;
    private readonly ILogger<UdapDynamicClientRegistrationProcessor> _logger;
    private readonly IPersistedGrantStore? _persistedGrantStore;

    public UdapDynamicClientRegistrationProcessor(
        IUdapClientRegistrationStore store,
        ServerSettings serverSettings,
        ILogger<UdapDynamicClientRegistrationProcessor> logger)
    {
        _store = store;
        _serverSettings = serverSettings;
        _logger = logger;
    }

    /// <summary>
    /// With an <see cref="IPersistedGrantStore"/>, cancelling a registration also removes the cancelled client's
    /// persisted grants (refresh tokens, reference tokens, authorization codes and consent).
    /// </summary>
    public UdapDynamicClientRegistrationProcessor(
        IUdapClientRegistrationStore store,
        ServerSettings serverSettings,
        ILogger<UdapDynamicClientRegistrationProcessor> logger,
        IPersistedGrantStore persistedGrantStore)
        : this(store, serverSettings, logger)
    {
        _persistedGrantStore = persistedGrantStore;
    }

    /// <inheritdoc />
    public async Task<UdapDynamicClientRegistrationProcessorResult> ProcessAsync(
        UdapDynamicClientRegistrationContext context,
        CancellationToken cancellationToken = default)
    {
        var document = context.Document!;

        // Build the client
        var client = new Duende.IdentityServer.Models.Client
        {
            ClientId = CryptoRandom.CreateUniqueId(),
            AlwaysIncludeUserClaimsInIdToken = _serverSettings.AlwaysIncludeUserClaimsInIdToken,
            RequireConsent = _serverSettings.RequireConsent,
            AllowRememberConsent = _serverSettings.AllowRememberConsent,
            RequirePkce = _serverSettings.EffectiveRequirePkce,
            RequireDPoP = _serverSettings.ForceDPoP || (document.DPoPEnabled == true)
        };

        // Organization / DataHolder properties
        if (!string.IsNullOrWhiteSpace(context.Organization) && !string.IsNullOrWhiteSpace(context.DataHolder))
        {
            client.Properties[UdapServerConstants.ClientPropertyConstants.Organization] = context.Organization;
            client.Properties[UdapServerConstants.ClientPropertyConstants.DataHolder] = context.DataHolder;
        }
        else
        {
            client.Properties[UdapServerConstants.ClientPropertyConstants.Organization] = UdapServerConstants.ClientPropertyConstants.DefaultOrgMap;
            client.Properties[UdapServerConstants.ClientPropertyConstants.DataHolder] = UdapServerConstants.ClientPropertyConstants.DefaultOrgMap;
        }

        // Community name property (feature-flagged). The udap_community access-token claim is
        // resolved from the community id at token time; this property surfaces the name for display.
        if (_serverSettings.IncludeCommunityClaim && !string.IsNullOrWhiteSpace(context.CommunityName))
        {
            client.Properties[UdapServerConstants.ClientPropertyConstants.Community] = context.CommunityName;
        }

        // The registration key: the issuer (the certificate's URI SAN) and the community. They are
        // properties, not secrets: Duende hides expired secrets, and these do not expire.
        if (context.Issuer != null)
        {
            client.Properties[UdapServerConstants.ClientPropertyConstants.Issuer] = context.Issuer;
        }

        if (context.CommunityId.HasValue)
        {
            client.Properties[UdapServerConstants.ClientPropertyConstants.CommunityId] = context.CommunityId.Value.ToString();
        }

        // The only secret is the certificate's thumbprint. The certificate itself is recorded below, in the
        // store's certificate history: a post-quantum certificate does not fit in a Duende secret value.
        var clientSecrets = client.ClientSecrets = new List<Secret>();

        if (context.ClientCertificate != null)
        {
            clientSecrets.Add(new Secret
            {
                Type = UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT,
                Value = context.ClientCertificate.GetUdapThumbprint(),
                Expiration = context.ClientCertificate.NotAfter.ToUniversalTime()
            });
        }

        // Grant types
        if (document.GrantTypes != null)
        {
            if (document.GrantTypes.Contains(OidcConstants.GrantTypes.ClientCredentials))
            {
                client.AllowedGrantTypes.Add(OidcConstants.GrantTypes.ClientCredentials);
            }

            if (document.GrantTypes.Contains(OidcConstants.GrantTypes.AuthorizationCode))
            {
                client.AllowedGrantTypes.Add(OidcConstants.GrantTypes.AuthorizationCode);
            }

            if (document.GrantTypes.Contains(OidcConstants.GrantTypes.RefreshToken))
            {
                client.AllowOfflineAccess = true;
            }
        }

        // Cancel registration (empty grant types)
        if (client.AllowedGrantTypes.Count == 0)
        {
            var cancelled = await _store.CancelRegistrationWithClientIds(client, cancellationToken);
            client.ClientId = "removed";
            context.Client = client;

            if (cancelled.Count == 0)
            {
                return UdapDynamicClientRegistrationProcessorResult.CancellationFailed();
            }

            await RemovePersistedGrants(cancelled.ClientIds, cancellationToken);

            return UdapDynamicClientRegistrationProcessorResult.Cancelled();
        }

        // Authorization code specifics
        if (client.AllowedGrantTypes.Contains(OidcConstants.GrantTypes.AuthorizationCode))
        {
            client.LogoUri = document.LogoUri;

            if (document.RedirectUris != null)
            {
                foreach (var redirectUri in document.RedirectUris)
                {
                    var uri = new Uri(redirectUri);
                    if (uri.IsAbsoluteUri)
                    {
                        client.RedirectUris.Add(uri.OriginalString);
                    }
                }
            }

            // Already validated like redirect URIs. Stored as sent: IdentityServer compares them exactly.
            if (document.PostLogoutRedirectUris != null)
            {
                foreach (var postLogoutRedirectUri in document.PostLogoutRedirectUris)
                {
                    client.PostLogoutRedirectUris.Add(postLogoutRedirectUri);
                }
            }
        }

        // Scopes (already validated and expanded by the validator, stored in document.Scope)
        if (!string.IsNullOrWhiteSpace(document.Scope))
        {
            // The validator already expanded and aggregated the scopes back into document.Scope.
            // We need the individual expanded scope names for AllowedScopes.
            // Re-use the Items bag if the validator stored the resolved scope names there.
            if (context.Items.TryGetValue("ResolvedScopes", out var resolvedObj) && resolvedObj is IEnumerable<string> resolvedScopes)
            {
                foreach (var scope in resolvedScopes)
                {
                    client.AllowedScopes.Add(scope);
                }
            }
        }

        // Client name
        if (!string.IsNullOrWhiteSpace(document.ClientName))
        {
            client.ClientName = document.ClientName;
        }

        context.Client = client;

        _logger.LogDebug(
            "Processing registration: ClientId={ClientId}, RequirePkce={RequirePkce}, RequireDPoP={RequireDPoP}",
            client.ClientId, client.RequirePkce, client.RequireDPoP);

        // Persist
        var upsertFlag = await _store.UpsertClient(client, cancellationToken);

        // UpsertClient set client.ClientId to the existing client's when this is a re-registration. A renewed
        // certificate retires the one before it; a client still on the legacy layout is converted.
        if (context.ClientCertificate != null)
        {
            await _store.RecordClientCertificate(client.ClientId, context.ClientCertificate, (int?)context.CommunityId, cancellationToken);
        }

        _logger.LogInformation(
            upsertFlag ? "Updated client: {ClientId}" : "Created client: {ClientId}",
            client.ClientId);

        return UdapDynamicClientRegistrationProcessorResult.Success(upsertFlag);
    }

    /// <summary>
    /// Removes the grants stored for cancelled clients (RFC 7592 section 2.3: the server SHOULD invalidate a deleted
    /// client's grants and tokens). The clients are already gone, so their tokens are refused either way; a
    /// failure here leaves rows that expire on their own and does not undo the cancellation.
    /// </summary>
    private async Task RemovePersistedGrants(IReadOnlyCollection<string> clientIds, CancellationToken cancellationToken)
    {
        if (_persistedGrantStore == null || clientIds.Count == 0)
        {
            return;
        }

        foreach (var clientId in clientIds)
        {
            try
            {
                await _persistedGrantStore.RemoveAllAsync(new PersistedGrantFilter { ClientId = clientId }, cancellationToken);
                _logger.LogInformation("Removed persisted grants of cancelled client: {ClientId}", clientId);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning(ex, "Could not remove persisted grants of cancelled client: {ClientId}", clientId);
            }
        }
    }
}
