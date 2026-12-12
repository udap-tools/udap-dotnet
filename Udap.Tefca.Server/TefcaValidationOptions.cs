#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.Tefca.Server;

/// <summary>
/// Configuration options for TEFCA community validators.
/// Maps community names to the TEFCA validation pipeline,
/// allowing the same validators to apply to multiple communities
/// regardless of their naming convention.
/// </summary>
public class TefcaValidationOptions
{
    /// <summary>
    /// Community names that should use TEFCA validation rules.
    /// Defaults to <see cref="Udap.Tefca.Model.TefcaConstants.CommunityUri"/>.
    /// </summary>
    public HashSet<string> Communities { get; set; } = new(StringComparer.Ordinal)
    {
        Udap.Tefca.Model.TefcaConstants.CommunityUri
    };

    /// <summary>
    /// When true, token requests for the Treatment exchange purposes (T-TREAT, T-TRTMNT)
    /// must include the provider's NPI and/or TIN appended to <c>organization_name</c> and an
    /// <c>organization_id</c> referencing the RCE Directory Organization entry, per the
    /// Treatment XP Implementation SOP v2.0 Section 6.2. Off by default because the SOP does
    /// not prescribe an exact format for the appended identifiers.
    ///
    /// <a href="https://rce.sequoiaproject.org/wp-content/uploads/2026/07/Treatment-XP-SOP-v2.0_7.1.2026_508.pdf#page=8">Treatment XP SOP v2.0 — Section 6.2</a>
    /// </summary>
    public bool EnforceTreatmentOrganizationIdentifiers { get; set; }

    /// <summary>
    /// Issuers whose <c>tefca_ias</c> <c>id_token</c> the default <see cref="DefaultTefcaIasIdTokenValidator"/> accepts.
    /// Each entry is compared exactly with the token's <c>iss</c>. The issuer's signing keys are read from its
    /// OpenID Connect discovery document. With no issuers listed, every <c>tefca_ias</c> token request is rejected
    /// unless <see cref="RequireVerifiedIasIdToken"/> is false.
    /// </summary>
    public HashSet<string> TrustedIasIssuers { get; set; } = new(StringComparer.Ordinal);

    /// <summary>
    /// When true (the default), <see cref="DefaultTefcaIasIdTokenValidator"/> verifies the <c>tefca_ias</c>
    /// <c>id_token</c>: trusted issuer, RS256 signature, lifetime, and an audience equal to the requesting IAS Provider's
    /// HCID. Set to false to only require that an
    /// <c>id_token</c> is present, as before.
    /// </summary>
    public bool RequireVerifiedIasIdToken { get; set; } = true;

    /// <summary>
    /// Where the exchange purpose code is read from in the client certificate's SAN URI, for both
    /// registration and token validation. Defaults to <see cref="Server.ExchangePurposeLocation.Fragment"/>
    /// (e.g. <c>urn:oid:2.999#T-TRTMNT</c>). SOP v2.0 Section 6.11 (Registration #5a) places the
    /// exchange purpose in the SAN URI path; select <see cref="Server.ExchangePurposeLocation.PathSegment"/>
    /// or <see cref="Server.ExchangePurposeLocation.QueryParameter"/> once the community's SAN format is settled.
    ///
    /// <a href="https://rce.sequoiaproject.org/wp-content/uploads/2026/02/SOP-Facilitated-FHIR-Implementation-2.0-Draft-508.pdf#page=14">SOP v2.0 — Section 6.11 Registration #5a</a>
    /// </summary>
    public ExchangePurposeLocation ExchangePurposeLocation { get; set; } = ExchangePurposeLocation.Fragment;

    /// <summary>
    /// The query parameter that carries the exchange purpose code when
    /// <see cref="ExchangePurposeLocation"/> is <see cref="Server.ExchangePurposeLocation.QueryParameter"/>.
    /// There is no default: the TEFCA client SAN format is not settled, so the deployment must
    /// configure the name, and startup fails options validation when it is missing.
    /// The name is matched exactly (ordinal, case-sensitive) against the raw SAN text, and the value
    /// is taken verbatim (no percent-decoding), per HL7 SSRAA 3.0.0 "Normalization of URI values in JWTs".
    /// </summary>
    public string? ExchangePurposeQueryParameter { get; set; }

    /// <summary>
    /// When true (the default), registration requests and token requests that carry a
    /// <c>user/</c> scope are rejected with <c>invalid_scope</c> instead of being silently
    /// corrected. TEFCA's B2B (<c>client_credentials</c>) and IAS (<c>patient/</c>) flows do
    /// not use <c>user/</c> scopes, and the Facilitated FHIR SOP v2.0 Section 6.11
    /// (Registration #10) requires <c>invalid_scope</c> when a client asks for user scopes
    /// without a user.
    ///
    /// <a href="https://rce.sequoiaproject.org/wp-content/uploads/2026/02/SOP-Facilitated-FHIR-Implementation-2.0-Draft-508.pdf">SOP: Facilitated FHIR Implementation v2.0 — Section 6.11</a>
    /// </summary>
    public bool RejectUserScopes { get; set; } = true;

    /// <summary>
    /// Optional certificate policy binding, keyed by community name. When a community has an entry,
    /// the client certificate (<c>x5c[0]</c> of the software statement at registration, and of the
    /// client assertion at the token endpoint) must carry at least one subject
    /// <c>organizationalUnitName</c> equal to one of the listed values. Communities without an entry,
    /// or with an empty set, are not checked. Empty by default.
    ///
    /// Production TEFCA communities typically list <see cref="Udap.Tefca.Model.TefcaConstants.OrganizationalUnits.Production"/>
    /// (<c>RCE-FHIR</c>); validation environments list
    /// <see cref="Udap.Tefca.Model.TefcaConstants.OrganizationalUnits.Validation"/> (<c>RCE-FHIR-TEST</c>).
    /// The same CAs issue other certificates that chain to the same anchors; the OU is what binds a
    /// certificate to TEFCA Facilitated FHIR (DirectTrust Certificate Profiles v2.1, Worksheet 4-4).
    /// </summary>
    /// <example>
    /// <code>
    /// options.RequiredCertificateOrganizationalUnits[TefcaConstants.CommunityUri] =
    ///     [TefcaConstants.OrganizationalUnits.Production];
    /// </code>
    /// </example>
    public Dictionary<string, HashSet<string>> RequiredCertificateOrganizationalUnits { get; set; } =
        new(StringComparer.Ordinal);

    /// <summary>
    /// The organizational units a certificate must carry (one is enough) for <paramref name="communityName"/>,
    /// or <c>null</c> when the community has no OU policy.
    /// </summary>
    internal IReadOnlyCollection<string>? GetRequiredOrganizationalUnits(string? communityName)
    {
        if (communityName == null
            || !RequiredCertificateOrganizationalUnits.TryGetValue(communityName, out var units)
            || units.Count == 0)
        {
            return null;
        }

        return units;
    }

    /// <summary>
    /// When true, registrations in the <see cref="Communities"/> must include a valid
    /// TEFCA Basic App Certification (<see cref="Udap.Tefca.Model.TefcaConstants.Certification.BasicAppCertificationUri"/>)
    /// in their <c>certifications</c> array. Off by default so existing deployments keep working.
    /// Listing the Basic App Certification URI for one of the <see cref="Communities"/> in
    /// <c>ServerSettings.CommunityCertificationsRequired</c> has the same effect. The TEFCA profile rules
    /// apply only in the <see cref="Communities"/>; another community that lists the URI gets the generic
    /// certification checks only.
    ///
    /// <a href="https://rce.sequoiaproject.org/wp-content/uploads/2026/02/SOP-Facilitated-FHIR-Implementation-2.0-Draft-508.pdf#page=14">SOP v2.0 — Section 6.11 Registration #6</a>
    /// </summary>
    public bool RequireBasicAppCertification { get; set; }

    /// <summary>
    /// When true (the default), the <c>x5c</c> header of a software statement or client assertion in a TEFCA
    /// community must carry the client certificate followed by the intermediate that issued it, per the
    /// Facilitated FHIR SOP v2.0 Section 6.1. The server builds the chain from the <c>x5c</c> intermediates and
    /// the community's configured intermediates and never downloads an intermediate from an AIA URL. A JWT whose
    /// <c>x5c</c> lacks the issuing intermediate is rejected: <c>invalid_software_statement</c> at registration,
    /// <c>invalid_client</c> at the token endpoint. CRL checking is unchanged.
    ///
    /// Set to false to accept TEFCA clients that send only their certificate (for example during a transition);
    /// the chain is then completed from configured intermediates and AIA, as for other communities.
    /// </summary>
    public bool RequireIssuingIntermediateInX5c { get; set; } = true;
}
