#region (c) 2023 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using System.Security.Cryptography.X509Certificates;
using Udap.Common.Certificates;
using Udap.Common.Extensions;
using Udap.Common.Models;
using Udap.Model;
using Udap.Util.Extensions;
using Udap.Model.Statement;

namespace Udap.Client;

/// <summary>
/// Validator orchestrates JWT validation followed by x509 chain validation
/// </summary>
public class UdapClientDiscoveryValidator : IUdapClientEvents
{
    private readonly TrustChainValidator _trustChainValidator;
    private readonly ITrustAnchorStore? _trustAnchorStore;
    private readonly ILogger<UdapClientDiscoveryValidator> _logger;
    private X509Certificate2? _publicCertificate;

    public UdapClientDiscoveryValidator(
        TrustChainValidator trustChainValidator,
        ILogger<UdapClientDiscoveryValidator> logger,
        ITrustAnchorStore? trustAnchorStore = null)
    {
        _trustChainValidator = trustChainValidator;
        _trustAnchorStore = trustAnchorStore;
        _logger = logger;
    }

    // These events belong to this validator, not to the TrustChainValidator, which may be shared
    // (the server registers it as a singleton). ValidateTrustChain relays its events only for the
    // certificate it is validating, so handlers never pile up on, or fire for, another caller's validation.

    /// <inheritdoc/>
    public event Action<X509Certificate2>? Untrusted;

    /// <inheritdoc/>
    public event Action<ChainElementInfo>? Problem;

    /// <inheritdoc/>
    public event Action<X509Certificate2, Exception>? Error;

    /// <inheritdoc/>
    public event Action<string>? TokenError;

    public UdapMetadata? UdapServerMetadata { get; set; }

    /// <summary>
    /// The SSRAA IG version whose URI rules <see cref="ValidateJwtToken"/> applies. Default is
    /// <see cref="Udap.Model.SsraaVersion.V3_0"/>.
    /// <list type="bullet">
    /// <item>V2_0 and V3_0: the signed metadata <c>iss</c> must equal the base URL and a certificate URI SAN as
    /// exact, case-sensitive strings (no trailing slash or case normalization).</item>
    /// <item>V3_0: the base URL must not end in "/".</item>
    /// <item>V1_1: the previous lenient comparison (case-insensitive, trailing slash ignored).</item>
    /// </list>
    /// <see cref="UdapClient"/> sets this from <see cref="DiscoveryPolicy.SsraaVersion"/> when that is set.
    /// </summary>
    public SsraaVersion SsraaVersion { get; set; } = SsraaVersion.V3_0;

    /// <summary>
    /// The result of the most recent trust chain validation, including the matching
    /// <see cref="Anchor"/> and community. Populated by <see cref="ValidateTrustChain(string?, ITrustAnchorStore?)"/>.
    /// </summary>
    public ChainValidationResult? LastChainValidationResult { get; private set; }

    /// <summary>
    /// Validates the signed JWT in the UDAP server metadata, verifying the signature, issuer, lifetime, and algorithm constraints.
    /// </summary>
    /// <param name="udapServerMetaData">The deserialized UDAP metadata containing the signed metadata JWT.</param>
    /// <param name="baseUrl">The FHIR server base URL that must match the JWT issuer claim.</param>
    /// <returns><c>true</c> if the JWT is valid; otherwise <c>false</c>.</returns>
    public virtual async Task<bool> ValidateJwtToken(UdapMetadata udapServerMetaData, string baseUrl)
    {
        var tokenHandler = new JsonWebTokenHandler();
        var ssraaVersion = SsraaVersion;
        var exactUriComparison = ssraaVersion.RequiresExactUriComparison();

        if (ssraaVersion.ForbidsBaseUrlTrailingSlash() && baseUrl.EndsWith('/'))
        {
            NotifyTokenError(
                $"The FHIR base URL must not end in '/' (SSRAA {ssraaVersion}). baseUrl: {baseUrl}");
            return false;
        }

        if (string.IsNullOrEmpty(udapServerMetaData.SignedMetadata))
        {
            NotifyTokenError($"SignedMetadata is missing at {baseUrl}");
            return false;
        }

        var jwt = tokenHandler.ReadJsonWebToken(udapServerMetaData.SignedMetadata);
        _publicCertificate = jwt?.GetPublicCertificate();

        if (_publicCertificate == null)
        {
            NotifyTokenError("Software statement is missing the x5c header.");
            return false;
        }

        var subjectAltNames = _publicCertificate
            .GetSubjectAltNames(n =>
                n.TagNo == (int)X509Extensions.GeneralNameType.URI) //URI only, by udap.org specification
            .Select(n => new Uri(n.Item2).OriginalString)
            .ToList();

        if (!exactUriComparison)
        {
            // SSRAA 1.1 only: accept a domain-only SAN with or without a trailing slash.
            // SSRAA 2.0 and later compare URI values in JWTs exactly, so the iss must equal a SAN verbatim.
            DenormalizeSubjectAltNames(subjectAltNames);
        }

        var validatedToken = await ValidateToken(udapServerMetaData, tokenHandler, subjectAltNames.ToArray(), jwt);

        if (!validatedToken.IsValid)
        {
            NotifyTokenError(validatedToken.Exception.Message);
            return false;
        }

        if (exactUriComparison)
        {
            if (!string.Equals(baseUrl, jwt?.Issuer, StringComparison.Ordinal))
            {
                NotifyTokenError($"JWT iss does not match baseUrl. SSRAA {ssraaVersion} compares URIs as exact, case-sensitive strings. iss: {jwt?.Issuer}  baseUrl: {baseUrl}");
                return false;
            }
        }
        else if (!baseUrl.TrimEnd('/').Equals(jwt?.Issuer.TrimEnd('/'), StringComparison.OrdinalIgnoreCase))
        {
            NotifyTokenError($"JWT iss does not match baseUrl. iss: {jwt?.Issuer.TrimEnd('/')}  baseUrl: {baseUrl.TrimEnd('/')}");
            return false;
        }

        var alg = jwt.GetHeaderValue<string>(JwtHeaderParameterNames.Alg);

        if (udapServerMetaData.RegistrationEndpointJwtSigningAlgValuesSupported != null
            && !udapServerMetaData.RegistrationEndpointJwtSigningAlgValuesSupported.Contains(alg))
        {
            NotifyTokenError(
                $"The signed_metadata alg {alg} is not one of the algorithms listed in {UdapConstants.Discovery.RegistrationEndpointJwtSigningAlgValuesSupported}: " +
                $"{string.Join(", ", udapServerMetaData.RegistrationEndpointJwtSigningAlgValuesSupported)}");

            return false;
        }

        return true;

    }

    //
    // Ensure both with and without trailing slash for domain-only URIs
    // Postel's Law" or the Robustness Principle is being applied here.
    // "Be conservative in what you send, be liberal in what you accept."
    // — Jon Postel, RFC 761 (Transmission Control Protocol, 1981)
    //
    private static void DenormalizeSubjectAltNames(List<string>? subjectAltNames)
    {
        if (subjectAltNames != null)
        {
            var additionalNames = new HashSet<string>();
            foreach (var name in subjectAltNames)
            {
                if (Uri.TryCreate(name, UriKind.Absolute, out var uri))
                {
                    if (string.IsNullOrEmpty(uri.AbsolutePath) || uri.AbsolutePath == "/")
                    {
                        var withSlash = uri.GetLeftPart(UriPartial.Authority) + "/";
                        var withoutSlash = uri.GetLeftPart(UriPartial.Authority);
                        if (!subjectAltNames.Contains(withSlash))
                            additionalNames.Add(withSlash);
                        if (!subjectAltNames.Contains(withoutSlash))
                            additionalNames.Add(withoutSlash);
                    }
                }
            }
            subjectAltNames.AddRange(additionalNames);
        }
    }

    // Signing algorithms UDAP allows for signed metadata, by key type.
    private static readonly string[] RsaAlgorithms = [UdapConstants.SupportedAlgorithm.RS256, UdapConstants.SupportedAlgorithm.RS384];
    private static readonly string[] EcdsaAlgorithms = [UdapConstants.SupportedAlgorithm.ES256, UdapConstants.SupportedAlgorithm.ES384];

    private async Task<TokenValidationResult> ValidateToken(
        UdapMetadata udapServerMetaData,
        JsonWebTokenHandler tokenHandler,
        string[]? subjectAltNames,
        JsonWebToken? jwt)
    {
        var mlDsaAlgorithm = _publicCertificate == null ? null : MlDsaSigningAlgorithm.ForCertificate(_publicCertificate);

        if (mlDsaAlgorithm != null)
        {
            var validatedToken = await tokenHandler.ValidateTokenAsync(
                udapServerMetaData.SignedMetadata,
                new TokenValidationParameters
                {
                    RequireSignedTokens = true,
                    ValidateIssuer = true,
                    ValidateIssuerSigningKey = true,
                    ValidIssuers = subjectAltNames,
                    ValidateAudience = false, // No aud for UDAP metadata
                    ValidateLifetime = true,
                    IssuerSigningKey = new X509SecurityKey(_publicCertificate),
                    // The one algorithm this ML-DSA key signs with, not whatever the token's own alg header names.
                    ValidAlgorithms = [mlDsaAlgorithm],
                });

            return validatedToken;
        }

        var publicKey = _publicCertificate?.PublicKey.GetRSAPublicKey();

        if (publicKey != null)
        {
            var validatedToken = await tokenHandler.ValidateTokenAsync(
                udapServerMetaData.SignedMetadata,
                new TokenValidationParameters
                {
                    RequireSignedTokens = true,
                    ValidateIssuer = true,
                    ValidateIssuerSigningKey = true,
                    ValidIssuers =
                        subjectAltNames, //With ValidateIssuer = true issuer is validated against this list.  Docs are not clear on this, thus this example.
                    ValidateAudience = false, // No aud for UDAP metadata
                    ValidateLifetime = true,
                    IssuerSigningKey = new RsaSecurityKey(publicKey),
                    // The UDAP RSA algorithms, not whatever the token's own alg header names.
                    ValidAlgorithms = RsaAlgorithms,
                });

            return validatedToken;
        }
        else
        {
            var ecdsaPublicKey = _publicCertificate?.PublicKey.GetECDsaPublicKey();

            var validatedToken = await tokenHandler.ValidateTokenAsync(
                udapServerMetaData.SignedMetadata,
                new TokenValidationParameters
                {
                    RequireSignedTokens = true,
                    ValidateIssuer = true,
                    ValidateIssuerSigningKey = true,
                    ValidIssuers =
                        subjectAltNames, //With ValidateIssuer = true issuer is validated against this list.  Docs are not clear on this, thus this example.
                    ValidateAudience = false, // No aud for UDAP metadata
                    ValidateLifetime = true,
                    IssuerSigningKey = new ECDsaSecurityKey(ecdsaPublicKey),
                    // The UDAP ECDSA algorithms, not whatever the token's own alg header names.
                    ValidAlgorithms = EcdsaAlgorithms,
                });

            return validatedToken;
        }
    }

    /// <summary>
    /// Checks that the server's metadata signing certificate (<c>x5c[0]</c>, read by
    /// <see cref="ValidateJwtToken"/>) carries at least one subject organizational unit from
    /// <paramref name="acceptedOrganizationalUnits"/>. Passes when the collection is null or empty.
    /// </summary>
    /// <param name="acceptedOrganizationalUnits">Accepted <c>organizationalUnitName</c> values; one match is enough.</param>
    /// <returns><c>true</c> if no OU is required or the certificate carries an accepted OU; otherwise <c>false</c>.</returns>
    public virtual bool ValidateSigningCertificateOrganizationalUnit(ICollection<string>? acceptedOrganizationalUnits)
    {
        if (acceptedOrganizationalUnits == null || acceptedOrganizationalUnits.Count == 0)
        {
            return true;
        }

        if (_publicCertificate != null && _publicCertificate.HasSubjectOrganizationalUnit(acceptedOrganizationalUnits))
        {
            return true;
        }

        NotifyTokenError(
            $"Metadata signing certificate subject must include an organizational unit (OU) of: {string.Join(", ", acceptedOrganizationalUnits)}");

        return false;
    }

    /// <summary>
    /// Validates the X.509 trust chain of the server's signing certificate using the trust anchor store registered in DI.
    /// </summary>
    /// <param name="community">An optional UDAP community identifier used to select the appropriate trust anchors.</param>
    /// <returns><c>true</c> if the certificate chains to a trusted anchor; otherwise <c>false</c>.</returns>
    public virtual Task<bool> ValidateTrustChain(string? community)
    {
        return ValidateTrustChain(community, null);
    }

    /// <summary>
    /// Validates the X.509 trust chain of the server's signing certificate, optionally using a client-supplied trust anchor store.
    /// </summary>
    /// <param name="community">An optional UDAP community identifier used to select the appropriate trust anchors.</param>
    /// <param name="clientSuppliedTrustAnchorStore">An explicit trust anchor store; when null, falls back to the store registered in DI.</param>
    /// <returns><c>true</c> if the certificate chains to a trusted anchor; otherwise <c>false</c>.</returns>
    public virtual async Task<bool> ValidateTrustChain(string? community, ITrustAnchorStore? clientSuppliedTrustAnchorStore)
    {
        if (_publicCertificate == null)
        {
            throw new UnauthorizedAccessException("Failed Trust Chain Validation: Missing public certificate");
        }

        var store = clientSuppliedTrustAnchorStore != null ? 
            await clientSuppliedTrustAnchorStore.Resolve()
            : (_trustAnchorStore == null ? null : await _trustAnchorStore.Resolve());

        var anchors = X509Certificate2Collection(community, store).ToList();

        if (anchors.Count == 0)
        {
            _logger.LogWarning($"{nameof(UdapClient)} does not contain any anchor certificates");
            return false;
        }

        var anchorCertificates = anchors.ToX509Collection();

        if (anchorCertificates == null || !anchorCertificates.Any())
        {
            _logger.LogWarning($"{nameof(UdapClient)} does not contain any anchor certificates");
            return false;
        }

        var certificate = _publicCertificate;
        var untrusted = new List<X509Certificate2>();
        var problems = new List<ChainElementInfo>();
        var errors = new List<(X509Certificate2 Certificate, Exception Exception)>();

        void OnUntrusted(X509Certificate2 c) { if (ReferenceEquals(c, certificate)) { lock (untrusted) untrusted.Add(c); } }
        void OnProblem(ChainElementInfo e) { lock (problems) problems.Add(e); }
        void OnError(X509Certificate2 c, Exception ex) { if (ReferenceEquals(c, certificate)) { lock (errors) errors.Add((c, ex)); } }

        _trustChainValidator.Untrusted += OnUntrusted;
        _trustChainValidator.Problem += OnProblem;
        _trustChainValidator.Error += OnError;

        ChainValidationResult result;
        try
        {
            result = await _trustChainValidator.IsTrustedCertificateAsync(
                nameof(UdapClient),
                certificate,
                anchors.SelectMany(a =>
                        a.Intermediates == null
                            ? Enumerable.Empty<X509Certificate2>()
                            : a.Intermediates.Select(i => X509Certificate2.CreateFromPem(i.Certificate)))
                    .ToArray().ToX509Collection(),
                anchorCertificates,
                anchors,
                community);
        }
        finally
        {
            _trustChainValidator.Untrusted -= OnUntrusted;
            _trustChainValidator.Problem -= OnProblem;
            _trustChainValidator.Error -= OnError;
        }

        LastChainValidationResult = result;

        // Relay only what this validation reported: problems are the chain elements of this result.
        foreach (var problem in problems.Where(p => result.ChainElements.Any(e => ReferenceEquals(e, p))))
        {
            Problem?.Invoke(problem);
        }

        foreach (var error in errors)
        {
            Error?.Invoke(error.Certificate, error.Exception);
        }

        foreach (var cert in untrusted)
        {
            Untrusted?.Invoke(cert);
        }

        return result.IsValid;
    }

    private static IEnumerable<Anchor> X509Certificate2Collection(string? community, ITrustAnchorStore? store)
    {
        IEnumerable<Anchor> anchorCertificates;

        if (store == null)
        {
            return Enumerable.Empty<Anchor>();
        }

        if (community != null && store.AnchorCertificates.Any(a => a.Community != null))
        {
            anchorCertificates = store.AnchorCertificates
                .Where(a => a.Community == community)
                .Select(a => a);
        }
        else
        {
            anchorCertificates = store.AnchorCertificates;
        }

        return anchorCertificates;
    }

    private void NotifyTokenError(string message)
    {
        _logger.LogWarning("Token error: {Message}", message.Replace(Environment.NewLine, ""));

        if (TokenError != null)
        {
            try
            {
                TokenError(message);
            }
            catch
            {
                // ignored
            }
        }
    }
}
