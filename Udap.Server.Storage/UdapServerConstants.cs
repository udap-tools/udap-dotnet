#region (c) 2022 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.Server.Storage;

public static class UdapServerConstants
{
    public static class SecretTypes
    {
        /// <summary>
        /// The SHA-256 thumbprint (uppercase hex) of the client's current certificate. It expires with the
        /// certificate. The certificate itself is a row in the <c>ClientCertificates</c> table.
        /// </summary>
        // Deliberately NOT IdentityServerConstants.SecretTypes.X509CertificateThumbprint: sharing a Duende
        // type string lets a stock Duende secret validator accept a UDAP client without the trust-chain
        // and revocation checks of the UDAP validator (see UDAP_X509_CERTIFICATE below).
        public const string UDAP_X509_THUMBPRINT = "UDAP_X509_THUMBPRINT";

        /// <summary>
        /// Legacy layout: the registered issuer, stored as a secret. New registrations store it in the
        /// <see cref="ClientPropertyConstants.Issuer"/> client property. Still read as a fallback.
        /// </summary>
        public const string UDAP_SAN_URI_ISS_NAME = "UDAP_SAN_URI_ISS_NAME";

        /// <summary>
        /// Legacy layout: the community id, stored as a secret. New registrations store it in the
        /// <see cref="ClientPropertyConstants.CommunityId"/> client property. Still read as a fallback.
        /// </summary>
        public const string UDAP_COMMUNITY = "UDAP_COMMUNITY";

        /// <summary>
        /// Legacy layout: the client certificate (base64 DER), stored as a secret. New registrations store
        /// the certificate in the <c>ClientCertificates</c> table and its thumbprint in
        /// <see cref="UDAP_X509_THUMBPRINT"/>.
        /// </summary>
        // Deliberately NOT IdentityServerConstants.SecretTypes.X509CertificateBase64: sharing Duende's
        // type string lets Duende's stock PrivateKeyJwtSecretValidator validate a UDAP client's
        // assertion by signature alone, bypassing trust-chain and revocation checks at the token
        // endpoint when a host also registers AddJwtBearerClientAuthentication().
        public const string UDAP_X509_CERTIFICATE = "UDAP_X509_CERTIFICATE";
    }

    public static class ClientPropertyConstants
    {
        public const string Organization = "org";
        public const string DataHolder = "data_holder";
        public const string DefaultOrgMap = "empty";
        public const string Community = "community";

        /// <summary>
        /// The issuer the client registered with: the URI subject alternative name of its certificate.
        /// </summary>
        public const string Issuer = "udap_iss";

        /// <summary>
        /// The id of the community the client registered in.
        /// </summary>
        public const string CommunityId = "udap_community_id";
    }

    public static class HttpContextItems
    {
        public const string UdapErrorDescription = "udap:error_description";
        public const string UdapErrorExtensions = "udap:error_extensions";
    }
}
