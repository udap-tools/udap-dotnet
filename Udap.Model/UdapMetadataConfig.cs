#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Generic;

namespace Udap.Model;

public class UdapMetadataConfig
{

    /// <summary>
    /// See <a href="http://hl7.org/fhir/us/udap-security/discovery.html#multiple-trust-communities">Multiple Trust Communities</a>
    /// </summary>
    public string Community { get; set; } = string.Empty;

    /// <summary>
    /// Per-community override for udap_certifications_supported.
    /// When set, replaces the root-level <see cref="UdapMetadataOptions.UdapCertificationsSupported"/>.
    /// </summary>
    public HashSet<string>? UdapCertificationsSupported { get; set; }

    /// <summary>
    /// Per-community override for udap_certifications_required.
    /// When set, replaces the root-level <see cref="UdapMetadataOptions.UdapCertificationsRequired"/>.
    /// </summary>
    public HashSet<string>? UdapCertificationsRequired { get; set; }

    /// <summary>
    /// Per-community override for udap_authorization_extensions_supported.
    /// When set, replaces the root-level <see cref="UdapMetadataOptions.UdapAuthorizationExtensionsSupported"/>.
    /// </summary>
    public HashSet<string>? UdapAuthorizationExtensionsSupported { get; set; }

    /// <summary>
    /// Per-community override for udap_authorization_extensions_required.
    /// When set, replaces the root-level <see cref="UdapMetadataOptions.UdapAuthorizationExtensionsRequired"/>.
    /// </summary>
    public HashSet<string>? UdapAuthorizationExtensionsRequired { get; set; }

    /// <summary>
    /// Per-community override for scopes_supported.
    /// When set, replaces the root-level <see cref="UdapMetadataOptions.ScopesSupported"/>.
    /// </summary>
    public HashSet<string>? ScopesSupported { get; set; }

    /// <summary>
    /// When true, the <c>x5c</c> header of this community's signed metadata carries the signing certificate followed by
    /// the intermediate that issued it, as TEFCA's SOP: Facilitated FHIR Implementation section 6.1 requires of every
    /// JWT in a UDAP flow. The default is false: the header carries the signing certificate alone. The intermediate
    /// comes from the certificate store, which reads it from the PKCS#12 file or the community's Intermediates.
    /// </summary>
    public bool IncludeIssuingIntermediateInX5c { get; set; }

    /// <summary>
    /// See <a href="http://hl7.org/fhir/us/udap-security/discovery.html#signed-metadata-elements">Signed metadata elements</a>
    /// Signed Metadata JWT claims
    /// </summary>
    public SignedMetadataConfig SignedMetadataConfig { get; set; } = new();
}