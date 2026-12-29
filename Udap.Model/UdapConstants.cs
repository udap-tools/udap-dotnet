#region (c) 2022 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.Model;

/// <summary>
/// <a href="http://hl7.org/fhir/us/udap-security/discovery.html#required-udap-metadata">2.2 Required UDAP Metadata</a>
/// </summary>
public static class UdapConstants
{
    /// <summary>
    /// The UDAP protocol version. Per the udap.org specification this is a fixed value of "1"
    /// and is used in both the <c>udap_versions_supported</c> discovery metadata field and
    /// the <c>udap</c> field of every registration request body, regardless of which SSRAA
    /// IG version (<see cref="SsraaVersion"/>) the server enforces.
    /// </summary>
    public const string UdapVersionsSupportedValue = "1";

    public const string Community = "community";


    public static class AuthorizeRequestExtra
    {
        /// <summary>
        /// Used to add the extension query parameter "idp" (hint) with a value equal to the base URL of the preferred OIDC IdP.
        /// </summary>
        public const string Idp = "idp";
    }

    public static class UdapProfilesSupportedValues
    {
        /// <summary>
        /// UDAP Dynamic Client Registration
        /// </summary>
        public const string UdapDcr = "udap_dcr";
        /// <summary>
        /// UDAP JWT-Based Client Authentication
        /// </summary>
        public const string UdapAuthn = "udap_authn";
        /// <summary>
        /// UDAP Client Authorization
        /// </summary>
        public const string UdapAuthz = "udap_authz";
        /// <summary>
        /// UDAP Tiered OAuth
        /// </summary>
        public const string UdapTo = "udap_to";
    }

    public static class RegistrationRequestBody
    {
        public const string SoftwareStatement = "software_statement";

        public const string Certifications = "certifications";

        public const string Udap = "udap";
    }

    public static class RegistrationDocumentValues
    {
        public const string TokenEndpointAuthMethodValue = "private_key_jwt";

        // Fields
        public const string ClientId = "client_id"; // IdentityModel.JwtClaimTypes.ClientId;
        public const string SoftwareStatement = "software_statement";
        public const string Issuer = "iss"; //IdentityModel.JwtClaimTypes.Issuer;
        public const string Subject = "sub"; // IdentityModel.JwtClaimTypes.Subject;
        public const string Audience = "aud"; // IdentityModel.JwtClaimTypes.Audience;
        public const string Expiration = "exp"; // IdentityModel.JwtClaimTypes.Expiration;
        public const string IssuedAt = "iat"; //IdentityModel.JwtClaimTypes.IssuedAt;
        public const string JwtId = "jti"; // IdentityModel.JwtClaimTypes.JwtId;
        public const string ClientName = "client_name";
        public const string ClientUri = "client_uri";
        public const string RedirectUris = "redirect_uris";
        /// <summary>OpenID Connect RP-Initiated Logout 1.0, section 3.1.</summary>
        public const string PostLogoutRedirectUris = "post_logout_redirect_uris";
        public const string LogoUri = "logo_uri";
        public const string Contacts = "contacts";
        public const string GrantTypes = "grant_types";
        public const string ResponseTypes = "response_types";
        public const string TokenEndpointAuthMethod = "token_endpoint_auth_method";
        public const string Scope = "scope"; // IdentityModel.JwtClaimTypes.Scope;
        public const string Extensions = "extensions";
        public const string DPoPEnabled = "dpop_enabled";
    }

    /// <summary>
    /// See the <a href="https://www.udap.org/udap-certifications-and-endorsements-stu1.html">
    /// "UDAP CERTIFICATIONS AND ENDORSEMENTS FOR CLIENT APPLICATIONS"</a> profile.
    /// The certification is signed and assembled using JWS compact serialization as per RFC 7515.
    /// </summary>
    public static class CertificationAndEndorsementDocumentValues
    {
        public const string Issuer = "iss"; //IdentityModel.JwtClaimTypes.Issuer;
        public const string Subject = "sub"; // IdentityModel.JwtClaimTypes.Subject;
        public const string Audience = "aud"; // IdentityModel.JwtClaimTypes.Audience;
        public const string Expiration = "exp"; // IdentityModel.JwtClaimTypes.Expiration;
        public const string IssuedAt = "iat"; //IdentityModel.JwtClaimTypes.IssuedAt;
        public const string JwtId = "jti"; // IdentityModel.JwtClaimTypes.JwtId;
        public const string CertificateIssuer = "certification_issuer";
        public const string CertificationName = "certification_name";
        public const string CertificationLogo = "certification_logo";
        public const string CertificationDescription = "certification_description";
        public const string CertificationUris = "certification_uris";
        public const string CertificationStatusEndpoint = "certification_status_endpoint";
        public const string IsEndorsement = "is_endorsement";
        public const string DeveloperName = "developer_name";
        public const string DeveloperAddress = "developer_address";
        public const string ClientName = "client_name";
        public const string SoftwareId = "software_id";
        public const string SoftwareVersion = "software_version";
        public const string ClientUri = "client_uri";
        public const string LogoUri = "logo_uri";
        public const string TosUri = "tos_uri";
        public const string PolicyUri = "policy_uri";
        public const string Contacts = "contacts";
        public const string LaunchUri = "launch_uri";
        public const string RedirectUris = "redirect_uris";
        public const string IpAllowed = "ip_allowed";
        public const string GrantTypes = "grant_types";
        public const string ResponseTypes = "response_types";
        public const string Scope = "scope";
        public const string TokenEndpointAuthMethod = "token_endpoint_auth_method";
        public const string Jwks = "jwks";
    }

;
    public static class SupportedAlgorithm
    {
        public const string RS256 = "RS256";
        public const string RS384 = "RS384";
        public const string ES256 = "ES256";
        public const string ES384 = "ES384";
        public const string ES512 = "ES512";

        /// <summary>
        /// ML-DSA (FIPS 204), the post-quantum signature algorithm, at its three parameter sets. The JOSE names
        /// are those of RFC 9964. UDAP does not define them: a community opts in by issuing ML-DSA certificates.
        /// </summary>
        public const string MLDSA44 = "ML-DSA-44";
        public const string MLDSA65 = "ML-DSA-65";
        public const string MLDSA87 = "ML-DSA-87";
    }

    public static class Discovery
    {
        public const string DiscoveryEndpoint = ".well-known/udap";
        public const string Issuer = "issuer";
        public const string UdapVersionsSupported = "udap_versions_supported";
        public const string UdapProfilesSupported = "udap_profiles_supported";
        public const string UdapAuthorizationExtensionsSupported = "udap_authorization_extensions_supported";
        public const string UdapAuthorizationExtensionsRequired = "udap_authorization_extensions_required";
        public const string UdapCertificationsSupported = "udap_certifications_supported";
        public const string UdapCertificationsRequired = "udap_certifications_required";
        public const string GrantTypesSupported = "grant_types_supported";
        public const string ScopesSupported = "scopes_supported";
        public const string TokenEndpointAuthMethodsSupported = "token_endpoint_auth_methods_supported";
        public const string TokenEndpointAuthSigningAlgValuesSupported = "token_endpoint_auth_signing_alg_values_supported";
        public const string RegistrationEndpointJwtSigningAlgValuesSupported = "registration_endpoint_jwt_signing_alg_values_supported";
        public const string SignedMetadata = "signed_metadata";


        // endpoints
        public const string AuthorizationEndpoint = "authorization_endpoint";
        public const string TokenEndpoint = "token_endpoint";
        public const string RegistrationEndpoint = "registration_endpoint";
        /// <summary>
        /// The Pushed Authorization Request endpoint (RFC 9126), as named by RFC 9126 section 5.
        /// </summary>
        public const string PushedAuthorizationRequestEndpoint = "pushed_authorization_request_endpoint";
        public const string JwksUri = "jwks_uri";
    }


    public static class UdapAuthorizationExtensions
    {
        /// <summary>
        /// B2B Authorization Extension Object
        /// Key Name: "hl7-b2b"
        /// See <a href="http://hl7.org/fhir/us/udap-security/b2b.html#b2b-authorization-extension-object">B2B Authorization Extension Object</a>
        /// </summary>
        public const string Hl7B2B = "hl7-b2b";
        public const string Hl7B2BUSER = "hl7-b2b-user";

        /// <summary>
        /// User ID Token Authorization Extension Object, from the "UDAP JWT-Based Pushed Authorization
        /// Requests" working paper (2026-12-07). The paper is a draft and the key name may change.
        /// </summary>
        public const string UdapUserIdToken = "udap-user-id-token";
    }

    /// <summary>
    /// User ID Token Authorization Extension Object.
    /// Key Name: "udap-user-id-token"
    /// </summary>
    public static class UdapUserIdTokenAuthorizationExtension
    {
        public const string Version = "version";
        public const string IdToken = "id_token";
        public const string UseCase = "use_case";
        public const string PurposeOfUse = "purpose_of_use";
        public const string Consent = "consent";
    }

    /// <summary>
    /// B2B Authorization Extension Object
    /// Key Name: "hl7-b2b"
    /// See <a href="http://hl7.org/fhir/us/udap-security/b2b.html#b2b-authorization-extension-object">B2B Authorization Extension Object</a>
    /// </summary>
    public static class HL7B2BAuthorizationExtension
    {
        public const string Version = "version";
        public const string SubjectName = "subject_name";
        public const string SubjectId = "subject_id";
        public const string SubjectRole = "subject_role";
        public const string OrganizationName = "organization_name";
        public const string OrganizationId = "organization_id";
        public const string PurposeOfUse = "purpose_of_use";
        public const string ConsentPolicy = "consent_policy";
        public const string ConsentReference = "consent_reference";
    }

    /// <summary>
    /// B2B with User Authorization Extension Object
    /// Key Name: "hl7-b2b"
    /// See <a href="https://build.fhir.org/ig/HL7/fhir-identity-matching-ig/patient-matching.html#consumer-match">B2B with User Authorization Extension Object</a>
    /// </summary>
    public static class HL7B2BUserAuthorizationExtension
    {
        public const string Version = "version";
        public const string UserPerson = "user_person";
        public const string PurposeOfUse = "purpose_of_use";
        public const string ConsentPolicy = "consent_policy";
        public const string ConsentReference = "consent_reference";
    }
    
    public static class JwtClaimTypes
    {
        public const string Extensions = "extensions";
        public const string Hl7Identifier = "hl7_identifier";

        /// <summary>
        /// Claim added to access tokens identifying the UDAP community (URI) the client
        /// belongs to. Emitted when <c>ServerSettings.IncludeCommunityClaim</c> is enabled.
        /// </summary>
        public const string UdapCommunity = "udap_community";

        /// <summary>
        /// Access-token claim carrying the purpose-of-use codes the client declared in its
        /// authorization extension(s) (for example <c>hl7-b2b.purpose_of_use</c>). Repeated once
        /// per code, value verbatim as declared (e.g. <c>urn:oid:2.16.840.1.113883.5.8#TREAT</c>),
        /// so resource servers can enforce purpose of use per request and propagate it downstream.
        /// Emitted when <c>ServerSettings.IncludePurposeOfUseClaims</c> is enabled (the default).
        /// </summary>
        public const string PurposeOfUse = "purpose_of_use";

        /// <summary>
        /// Access-token claim carrying <c>hl7-b2b.organization_id</c>, the organizational
        /// requestor's identifier. Emitted with <see cref="PurposeOfUse"/>.
        /// </summary>
        public const string OrganizationId = "organization_id";

        /// <summary>
        /// Access-token claim carrying <c>hl7-b2b.organization_name</c> when the client supplied one.
        /// Emitted with <see cref="PurposeOfUse"/>.
        /// </summary>
        public const string OrganizationName = "organization_name";
    }

    public static class TokenRequest
    {
        public const string Udap = "udap";
    }

    public static class TokenRequestTypes
    {
        /// <summary>
        /// RFC 6750 1.1 and 2.1.  Bearer name in the header is case sensitive
        /// </summary>
        public const string Bearer = "Bearer";
    }

    public static class StandardScopes
    {
        /// <summary>Permission to retrieve information about the current logged-in user.</summary>
        public const string FhirUser = "fhirUser";

        /// <summary>
        /// The Client App includes the scope “udap” in the authorize request to signal to the Resource Holder
        /// that UDAP Tiered OAuth for User Authentication is being requested.
        /// <see cref="http://hl7.org/fhir/us/udap-security/user.html#client-authorization-request-to-data-holder"/>
        /// </summary>
        public const string Udap = "udap";
    }
}

