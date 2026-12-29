#region (c) 2022-2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Duende.IdentityServer.Models;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Udap.Server.Storage.Stores;

namespace Udap.Server.Storage.Extensions;

public static class ClientExtensions
{
    /// <summary>
    /// The issuer the client registered with: the <see cref="UdapServerConstants.ClientPropertyConstants.Issuer"/>
    /// property, or the legacy <see cref="UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME"/> secret.
    /// Null when the client is not a UDAP client.
    /// </summary>
    public static string? GetUdapIssuer(this Client client)
    {
        if (client.Properties.TryGetValue(UdapServerConstants.ClientPropertyConstants.Issuer, out var issuer)
            && !string.IsNullOrEmpty(issuer))
        {
            return issuer;
        }

        // Legacy layout fallback: remove with the legacy secret types.
        return client.ClientSecrets
            .FirstOrDefault(s => s.Type == UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME)
            ?.Value;
    }

    /// <summary>
    /// The id of the community the client registered in: the
    /// <see cref="UdapServerConstants.ClientPropertyConstants.CommunityId"/> property, or the legacy
    /// <see cref="UdapServerConstants.SecretTypes.UDAP_COMMUNITY"/> secret. Null when unknown.
    /// </summary>
    public static string? GetUdapCommunityId(this Client client)
    {
        if (client.Properties.TryGetValue(UdapServerConstants.ClientPropertyConstants.CommunityId, out var communityId)
            && !string.IsNullOrEmpty(communityId))
        {
            return communityId;
        }

        // Legacy layout fallback: remove with the legacy secret types.
        return client.ClientSecrets
            .FirstOrDefault(s => s.Type == UdapServerConstants.SecretTypes.UDAP_COMMUNITY)
            ?.Value;
    }

    /// <summary>
    /// <c>true</c> when the client was registered through UDAP dynamic client registration: it has a
    /// registered issuer (see <see cref="GetUdapIssuer(Client)"/>).
    /// </summary>
    public static bool IsUdapClient(this Client client)
    {
        return client.GetUdapIssuer() != null;
    }

    /// <summary>
    /// <c>true</c> when the client still has a secret of the legacy layout
    /// (<see cref="UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME"/>,
    /// <see cref="UdapServerConstants.SecretTypes.UDAP_COMMUNITY"/> or
    /// <see cref="UdapServerConstants.SecretTypes.UDAP_X509_CERTIFICATE"/>).
    /// </summary>
    public static bool HasLegacyUdapSecrets(this Client client)
    {
        return client.ClientSecrets.Any(s => IsLegacyUdapSecretType(s.Type));
    }

    /// <summary>
    /// Reads the UDAP registration data of <paramref name="client"/>. Pass a client read from the store, not
    /// the secrets Duende hands a secret validator: those leave out expired secrets.
    /// </summary>
    public static UdapClientRegistration ToUdapRegistration(this Client client)
    {
        var thumbprintSecret = client.ClientSecrets
            .FirstOrDefault(s => s.Type == UdapServerConstants.SecretTypes.UDAP_X509_THUMBPRINT);

        return new UdapClientRegistration(
            client.ClientId,
            client.GetUdapIssuer(),
            int.TryParse(client.GetUdapCommunityId(), out var communityId) ? communityId : null,
            thumbprintSecret?.Value,
            thumbprintSecret?.Expiration,
            client.HasLegacyUdapSecrets());
    }

    internal static bool IsLegacyUdapSecretType(string? type)
    {
        return type is UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME
            or UdapServerConstants.SecretTypes.UDAP_COMMUNITY
            or UdapServerConstants.SecretTypes.UDAP_X509_CERTIFICATE;
    }

    /// <summary>
    /// Constructs a certificate chain from a Secret collection.
    /// Legacy layout only: it reads the community from the
    /// <see cref="UdapServerConstants.SecretTypes.UDAP_COMMUNITY"/> secret. Prefer
    /// <see cref="IUdapClientRegistrationStore.GetUdapRegistration"/> and
    /// <see cref="IUdapClientRegistrationStore.GetCommunityCertificates"/>.
    /// </summary>
    /// <param name="secrets">The secrets</param>
    /// <param name="store"></param>
    /// <returns>List{X509Certificate2Collection}</returns>
    public static async Task<IList<X509Certificate2>?> GetUdapChainsAsync(
        this IEnumerable<Secret> secrets, 
        IUdapClientRegistrationStore store)
    {
        var secretList = secrets.ToList().AsReadOnly();
        var certificates = await GetCertificates(secretList, store);

        if (certificates != null)
        {
            return certificates.ToList();
        }

        return null;
    }

    private static async Task<IEnumerable<X509Certificate2>?> GetCertificates(IEnumerable<Secret> secrets, IUdapClientRegistrationStore store)
    {
        var enumerable = secrets as Secret[] ?? secrets.ToArray();

        if (enumerable
            .Any(s => s.Type == UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME))
        {
            var communityId = enumerable.SingleOrDefault(s =>
                    s.Type == UdapServerConstants.SecretTypes.UDAP_COMMUNITY)
                ?.Value;

            if (communityId != null)
            {
                var id = long.Parse(communityId);

                return await store.GetCommunityCertificates(id);
            }
        }

        return null;
    }
    
    public static X509Certificate2? GetUdapEndCert(this Udap.Common.Models.ParsedSecret secret)
    {
        var jsonWebToken = new JsonWebToken(secret.Credential as string);
        
        if(!jsonWebToken.TryGetHeaderValue<List<string>>("x5c", out var x5cArray))
        {
            return null;
        }

#if NET9_0_OR_GREATER
        return X509CertificateLoader.LoadCertificate(Convert.FromBase64String(x5cArray.First()));
#else
        return new X509Certificate2(Convert.FromBase64String(x5cArray.First()));
#endif
    }
}