#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Duende.IdentityModel;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using Udap.Common.Certificates;
using Udap.Common.Models;
using Udap.Model;
using Udap.Model.Registration;
using Udap.Model.Statement;
using Udap.Util.Extensions;

namespace Udap.Common.Metadata;

/// <summary>
/// Builds and signs UDAP metadata documents for the <c>.well-known/udap</c> endpoint.
/// </summary>
/// <typeparam name="TUdapMetadataOptions">The metadata options type, must extend <see cref="UdapMetadataOptions"/>.</typeparam>
/// <typeparam name="TUdapMetadata">The metadata type, must extend <see cref="UdapMetadata"/>.</typeparam>
public class UdapMetaDataBuilder<TUdapMetadataOptions, TUdapMetadata>
    where TUdapMetadataOptions : UdapMetadataOptions
    where TUdapMetadata : UdapMetadata
{
    private readonly IUdapMetadataOptionsProvider _optionsProvider;
    private readonly IPrivateCertificateStore _certificateStore;
    private readonly ILogger<UdapMetaDataBuilder<TUdapMetadataOptions, TUdapMetadata>> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="UdapMetaDataBuilder{TUdapMetadataOptions, TUdapMetadata}"/>.
    /// </summary>
    /// <param name="optionsProvider">The provider for UDAP metadata options.</param>
    /// <param name="certificateStore">The certificate store containing signing certificates.</param>
    /// <param name="logger">The logger instance.</param>
    public UdapMetaDataBuilder(
        IUdapMetadataOptionsProvider optionsProvider,
        IPrivateCertificateStore certificateStore,
        ILogger<UdapMetaDataBuilder<TUdapMetadataOptions, TUdapMetadata>> logger)
    {
        _optionsProvider = optionsProvider;
        _certificateStore = certificateStore;
        _logger = logger;
    }

    /// <summary>
    /// List of community names
    /// </summary>
    /// <returns></returns>
    public ICollection<string> GetCommunities()
    {
        var options = _optionsProvider.Value;
        var udapMetaData = (TUdapMetadata)Activator.CreateInstance(typeof(TUdapMetadata), options)!;

        return udapMetaData.Communities();
    }

    /// <summary>
    /// List of community HTML Anchors.
    /// For communities with multiple certificates, generates per-SAN links
    /// filtered to only SANs matching the current host.
    /// </summary>
    /// <param name="path">Base URL.  The same as the UDAP subject alternative name. </param>
    /// <param name="token"></param>
    /// <returns></returns>
    public async Task<string> GetCommunitiesAsHtml(string path, CancellationToken token = default)
    {
        var options = _optionsProvider.Value;
        var udapMetaData = (TUdapMetadata)Activator.CreateInstance(typeof(TUdapMetadata), options)!;

        var store = await _certificateStore.Resolve(token);
        var pathUri = new Uri(path.TrimEnd('/'));
        var hostAuthority = $"{pathUri.Scheme}://{pathUri.Authority}";

        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html><head>");
        sb.AppendLine("<title>Supported UDAP Communities</title>");
        sb.AppendLine("<style>");
        sb.AppendLine("  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 960px; margin: 2rem auto; padding: 0 1rem; color: #1a1a1a; }");
        sb.AppendLine("  h1 { font-size: 1.4rem; border-bottom: 2px solid #0078d4; padding-bottom: 0.4rem; }");
        sb.AppendLine("  .community { margin-bottom: 1.2rem; }");
        sb.AppendLine("  .community-name { font-weight: 600; font-size: 1rem; margin-bottom: 0.3rem; }");
        sb.AppendLine("  .community a { display: inline-block; color: #0078d4; text-decoration: none; padding: 0.15rem 0; font-size: 0.9rem; }");
        sb.AppendLine("  .community a:hover { text-decoration: underline; }");
        sb.AppendLine("  .san-list { margin-left: 1.2rem; }");
        sb.AppendLine("</style>");
        sb.AppendLine("</head><body>");
        sb.AppendLine("<h1>Supported UDAP Communities</h1>");

        foreach (var community in udapMetaData.Communities())
        {
            var communityCerts = store.IssuedCertificates
                .Where(c => c.Community == community)
                .ToList();

            var matchingSans = communityCerts
                .SelectMany(c => c.SubjectAltNames)
                .Where(san => san.StartsWith(hostAuthority, StringComparison.OrdinalIgnoreCase))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(san => san)
                .ToList();

            sb.AppendLine("<div class=\"community\">");

            if (matchingSans.Count > 1)
            {
                sb.AppendLine($"  <div class=\"community-name\">{WebUtility.HtmlEncode(community)}</div>");
                sb.AppendLine("  <div class=\"san-list\">");
                foreach (var san in matchingSans)
                {
                    var sanPath = san.TrimEnd('/');
                    var href = $"{sanPath}/.well-known/udap?community={community}";
                    sb.AppendLine($"    <a href=\"{WebUtility.HtmlEncode(href)}\" target=\"_blank\">{WebUtility.HtmlEncode(sanPath)}</a><br/>");
                }
                sb.AppendLine("  </div>");
            }
            else
            {
                var href = $"{path.TrimEnd('/')}/.well-known/udap?community={community}";
                sb.AppendLine($"  <a href=\"{WebUtility.HtmlEncode(href)}\" target=\"_blank\">{WebUtility.HtmlEncode(community)}</a>");
            }

            sb.AppendLine("</div>");
        }

        sb.AppendLine("</body></html>");
        return sb.ToString();
    }

    /// <summary>
    /// Essentials: OAuth 2.0 Authorization Server Metadata:: https://datatracker.ietf.org/doc/html/rfc8414#section-2.1
    /// Further restrained by UDAP IG:: http://hl7.org/fhir/us/udap-security/discovery.html#signed-metadata-elements 
    /// </summary>
    /// <returns></returns>
    /// <exception cref="System.NotImplementedException"></exception>
    public async Task<UdapMetadata?> SignMetaData(string baseUrl, string? community = null, CancellationToken token = default)
    {
        var options = _optionsProvider.Value;
        var udapMetaData = (TUdapMetadata)Activator.CreateInstance(typeof(TUdapMetadata), options)!;

        var udapMetadataConfig = udapMetaData.GetUdapMetadataConfig(community);

        if (udapMetadataConfig == null)
        {
            var sanitizedCommunity = community?.Replace("\r", "").Replace("\n", "");
            _logger.LogWarning("Missing metadata for community: {Community}", System.Net.WebUtility.UrlEncode(sanitizedCommunity));
            return null;
        }

        udapMetaData.AuthorizationEndpoint = udapMetadataConfig.SignedMetadataConfig.AuthorizationEndpoint;
        udapMetaData.TokenEndpoint = udapMetadataConfig.SignedMetadataConfig.TokenEndpoint;
        udapMetaData.RegistrationEndpoint = udapMetadataConfig.SignedMetadataConfig.RegistrationEndpoint;

        var pushedAuthorizationRequestEndpoint = udapMetadataConfig.SignedMetadataConfig.PushedAuthorizationRequestEndpoint;
        if (!string.IsNullOrWhiteSpace(pushedAuthorizationRequestEndpoint))
        {
            udapMetaData.PushedAuthorizationRequestEndpoint = pushedAuthorizationRequestEndpoint;
        }

        if (udapMetadataConfig.SignedMetadataConfig.RegistrationSigningAlgorithms != null && udapMetadataConfig.SignedMetadataConfig.RegistrationSigningAlgorithms.Count != 0)
        {
            udapMetaData.RegistrationEndpointJwtSigningAlgValuesSupported = udapMetadataConfig.SignedMetadataConfig.RegistrationSigningAlgorithms;
        }

        if (udapMetadataConfig.SignedMetadataConfig.TokenSigningAlgorithms != null && udapMetadataConfig.SignedMetadataConfig.TokenSigningAlgorithms.Count != 0)
        {
            udapMetaData.TokenEndpointAuthSigningAlgValuesSupported = udapMetadataConfig.SignedMetadataConfig.TokenSigningAlgorithms;
        }

        if (udapMetadataConfig.UdapCertificationsSupported != null && udapMetadataConfig.UdapCertificationsSupported.Count != 0)
        {
            udapMetaData.UdapCertificationsSupported = udapMetadataConfig.UdapCertificationsSupported;
        }

        if (udapMetadataConfig.UdapCertificationsRequired != null && udapMetadataConfig.UdapCertificationsRequired.Count != 0)
        {
            udapMetaData.UdapCertificationsRequired = udapMetadataConfig.UdapCertificationsRequired;
        }

        if (udapMetadataConfig.UdapAuthorizationExtensionsSupported != null && udapMetadataConfig.UdapAuthorizationExtensionsSupported.Count != 0)
        {
            udapMetaData.UdapAuthorizationExtensionsSupported = udapMetadataConfig.UdapAuthorizationExtensionsSupported;
        }

        if (udapMetadataConfig.UdapAuthorizationExtensionsRequired != null && udapMetadataConfig.UdapAuthorizationExtensionsRequired.Count != 0)
        {
            udapMetaData.UdapAuthorizationExtensionsRequired = udapMetadataConfig.UdapAuthorizationExtensionsRequired;
        }

        if (udapMetadataConfig.ScopesSupported != null && udapMetadataConfig.ScopesSupported.Count != 0)
        {
            udapMetaData.ScopesSupported = udapMetadataConfig.ScopesSupported;
        }

        var issued = await Load(udapMetadataConfig, baseUrl, token);

        if (issued == null)
        {
            var sanitizedCommunity = System.Web.HttpUtility.UrlEncode(community)?.Replace(Environment.NewLine, "").Replace("\n", "").Replace("\r", "");
            _logger.LogWarning("Missing default community certificate: {Community}", sanitizedCommunity);
            return null;
        }

        var certificate = issued.Certificate;
        var now = DateTime.UtcNow;

        var (iss, sub) = ResolveIssuer(baseUrl, certificate);

        // SSRAA 3.0.0: a FHIR base URL has no trailing slash. The iss is the certificate SAN verbatim, so a SAN
        // ending in "/" cannot be advertised; fix the certificate rather than trimming the iss.
        if (options.SsraaVersion.ForbidsBaseUrlTrailingSlash() && iss.EndsWith('/'))
        {
            _logger.LogError(
                "Cannot sign UDAP metadata: the FHIR base URL (signing certificate URI SAN) {Issuer} ends in '/', which SSRAA {SsraaVersion} forbids. " +
                "Issue a certificate whose SAN has no trailing slash, or set SsraaVersion to V2_0 or V1_1 in the UDAP metadata options",
                iss, options.SsraaVersion);
            return null;
        }

        var signedClaims =
            new List<Claim>
            {
                new Claim(JwtClaimTypes.Issuer, iss),
                new Claim(JwtClaimTypes.Subject, sub),
                new Claim(JwtClaimTypes.IssuedAt, EpochTime.GetIntDate(now.ToUniversalTime()).ToString(), ClaimValueTypes.Integer),
                new Claim(JwtClaimTypes.Expiration, EpochTime.GetIntDate(now.AddMinutes(1).ToUniversalTime()).ToString(), ClaimValueTypes.Integer),
                new Claim(JwtClaimTypes.JwtId, CryptoRandom.CreateUniqueId()),
                new Claim(UdapConstants.Discovery.AuthorizationEndpoint, udapMetadataConfig.SignedMetadataConfig.AuthorizationEndpoint),
                new Claim(UdapConstants.Discovery.TokenEndpoint, udapMetadataConfig.SignedMetadataConfig.TokenEndpoint)
            };

        // A client only trusts endpoints it finds in signed_metadata, so the PAR endpoint is signed too.
        // It sits beside the other authorization endpoints, in the same place as in the unsigned metadata.
        if (udapMetaData.PushedAuthorizationRequestEndpoint != null)
        {
            signedClaims.Add(new Claim(UdapConstants.Discovery.PushedAuthorizationRequestEndpoint, udapMetaData.PushedAuthorizationRequestEndpoint));
        }

        signedClaims.Add(new Claim(UdapConstants.Discovery.RegistrationEndpoint, udapMetadataConfig.SignedMetadataConfig.RegistrationEndpoint));

        var jwtPayload = new JwtPayLoadExtension(signedClaims);

        var builder = SignedSoftwareStatementBuilder<ISoftwareStatementSerializer>.Create(X5cOf(udapMetadataConfig, issued), jwtPayload);

        //
        // RFC 7518 section 3.4 ties the JWS algorithm to the ECDSA curve: ES256 = P-256, ES384 = P-384,
        // ES512 = P-521.  The signing algorithm lists in the metadata configuration advertise what the
        // endpoints accept; they must not decide how signed_metadata is signed.  For an ECDSA certificate
        // the algorithm comes from the certificate's curve, otherwise a P-384 certificate listed as
        // ["ES256","ES384"] would be signed with SHA-256 but labelled ES256 in the header.
        //
        var ecdsaAlgorithm = EcdsaSigningAlgorithm.ForCertificate(certificate);

        if (ecdsaAlgorithm != null)
        {
            udapMetaData.SignedMetadata = builder.BuildECDSA(ecdsaAlgorithm);
        }
        else if (udapMetaData.RegistrationEndpointJwtSigningAlgValuesSupported != null)
        {
            var algorithm = udapMetaData.RegistrationEndpointJwtSigningAlgValuesSupported.First();

            udapMetaData.SignedMetadata = algorithm.IsECDSA()
                ? builder.BuildECDSA(algorithm)
                : builder.Build(algorithm);
        }

        return udapMetaData;
    }

    private static (string issuer, string subject) ResolveIssuer(string baseUrl, X509Certificate2 certificate)
    {
        var resolved = certificate.ResolveUriSubjAltName(baseUrl);

        return (resolved, resolved);
    }

    /// <summary>
    /// The certificates of the signed metadata's <c>x5c</c> header: the signing certificate alone, or followed by
    /// its issuing intermediates in a community that asks for them.
    /// </summary>
    private List<X509Certificate2> X5cOf(UdapMetadataConfig udapMetadataConfig, IssuedCertificate issued)
    {
        if (!udapMetadataConfig.IncludeIssuingIntermediateInX5c)
        {
            return [issued.Certificate];
        }

        if (issued.Intermediates.Count == 0)
        {
            _logger.LogWarning(
                "Community {Community} asks for the issuing intermediate in the signed metadata's x5c header, but none is known for certificate {Thumbprint}. " +
                "Add the intermediate to the PKCS#12 file or to the community's Intermediates.",
                udapMetadataConfig.Community, issued.Thumbprint);
        }

        return issued.GetX5cCertificates();
    }

    private async Task<IssuedCertificate?> Load(UdapMetadataConfig udapMetadataConfig, string baseUrl, CancellationToken token)
    {
        var store = await _certificateStore.Resolve(token);
        var normalizedBaseUrl = new Uri(baseUrl.TrimEnd('/')).AbsoluteUri;

        var communityCerts = store.IssuedCertificates
            .Where(c => c.Community == udapMetadataConfig.Community)
            .ToList();

        var entity = communityCerts
            .Where(c => c.SubjectAltNames.Any(san =>
                san == baseUrl ||
                san == normalizedBaseUrl ||
                new Uri(san.TrimEnd('/')).AbsoluteUri == normalizedBaseUrl))
            .MaxBy(c => c.Certificate.NotBefore);

        // Fallback only when community has a single cert (backward compatibility)
        if (entity == null && communityCerts.Count == 1)
        {
            entity = communityCerts[0];
        }

        if (entity == null)
        {
            _logger.LogInformation("Missing certificate for community: {Community}", udapMetadataConfig.Community);
            return null;
        }

        return entity;
    }
}