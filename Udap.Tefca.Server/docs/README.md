# Udap.Tefca.Server

TEFCA community-specific validators for UDAP registration and token issuance, implementing the [TEFCA SOP: Facilitated FHIR Implementation v2.0](https://rce.sequoiaproject.org/wp-content/uploads/2026/02/SOP-Facilitated-FHIR-Implementation-2.0-Draft-508.pdf) requirements.

## Setup

Register both the TEFCA model extensions and the validators:

```csharp
// Register TEFCA authorization extension types (tefca_ias, etc.)
builder.Services.AddUdapTefcaExtensions();

// Register TEFCA community validators
builder.Services.AddUdapTefcaValidation(options =>
{
    options.Communities.Add("tefca://test-community");
});
```

`AddUdapTefcaExtensions()` comes from the [Udap.Tefca.Model](../../Udap.Tefca.Model/docs/README.md) package and registers TEFCA-specific authorization extension object types. Call it before `AddUdapTefcaValidation()`.

The default community URI (`tefca://tefca`) is included automatically. Use the options delegate to add additional communities.

## SSRAA requirements

SOP v2.0 §6.2 requires SSRAA for all TEFCA Facilitated FHIR registration, authentication and authorization. `AddUdapTefcaValidation` does not apply the SSRAA rules itself, because the SSRAA protocol rules are server-wide [`ServerSettings`](../../Udap.Server/docs/README.md#ssraa-in-tefca-communities) in Udap.Server and already apply to every community:

- PKCE required, S256 only (`SsraaVersion = V3_0`, the default, or `V2_0`, or `RequirePkce = true`)
- `state` required on `/connect/authorize` (`SsraaVersion = V3_0` or `V2_0`, or `ForceStateParamOnAuthorizationCode = true`)
- `https` redirect URIs (`AllowLoopbackHttpRedirectUris = false`, the default)
- registration `jti` required, 5-minute software statement and client assertion lifetimes (defaults)
- URI values in JWTs compared exactly, and no trailing slash on FHIR base URLs (`SsraaVersion = V3_0`)

Keep those defaults on a server that hosts a TEFCA community.

Do not add a TEFCA community to `AddUdapSsraaValidation`. That call maps a community to the HL7 v3 PurposeOfUse value set, while TEFCA uses XP codes. Only the first registered validator that applies to a community supplies the allowed `purpose_of_use` codes, so an SSRAA validator registered ahead of the TEFCA validator would reject every TEFCA token request that carries a `purpose_of_use`. See [How it works at runtime](../../Udap.Server/docs/README.md#how-it-works-at-runtime).

## What it enforces

### Token request validation

| Rule | `client_credentials` | `authorization_code` |
|------|---------------------|---------------------|
| Required extensions | `hl7-b2b` | none |
| Allowed `purpose_of_use` | 17 TEFCA XP codes | 17 TEFCA XP codes |
| Max `purpose_of_use` count | 1 | 1 |
| POU must match SAN URI | yes | yes |
| IAS + client_creds requires `tefca_ias` | yes | n/a |
| `tefca_ias` must carry `id_token` | yes | yes |
| Treatment org identifiers (opt-in) | yes | yes |
| `user/` scopes rejected (`invalid_scope`) | yes | yes |

The allowed `purpose_of_use` codes come from the [TEFCA SOP: Exchange Purposes v5.1](https://rce.sequoiaproject.org/wp-content/uploads/2026/07/Exchange-Purposes-SOP-v5.1_7.1.2026_508.pdf) Table 1 (OID: `2.16.840.1.113883.3.7204.1.5.2.1`), exposed as `TefcaConstants.ExchangePurposeCodes.All`:

`T-TREAT`, `T-TRTMNT`, `T-PYMNT`, `T-HCO`, `T-HCO-CC`, `T-HCO-HED`, `T-HCO-QAI`, `T-HCO-POP`, `T-HCO-PTSAFETY`, `T-HCO-PERF`, `T-PH`, `T-PH-ECR`, `T-PH-ELR`, `T-IAS`, `T-GOVDTRM`, `T-GOVDTRM-SSD`, `T-GOVDTRM-ACP`

### Registration validation

At dynamic client registration time, `TefcaRegistrationValidator` validates that the client certificate's SAN URI contains a valid TEFCA Exchange Purpose code in the fragment (e.g., `https://example.com/fhir#T-TREAT`).

### Exchange purpose location in the SAN URI

Registration and token validation read the exchange purpose with the same reader (`ExchangePurposeSanReader`), so they always agree on a client's exchange purpose. [SOP v2.0](https://rce.sequoiaproject.org/wp-content/uploads/2026/02/SOP-Facilitated-FHIR-Implementation-2.0-Draft-508.pdf#page=14) Section 6.11 (Registration #5a) places the exchange purpose in the SAN URI path, and the exact client SAN format is still being settled, so the location is configurable:

| `ExchangePurposeLocation` | Example SAN URI | Notes |
|---------------------------|-----------------|-------|
| `Fragment` (default) | `urn:oid:2.999#T-TRTMNT` | Text after the last `#` |
| `PathSegment` | `https://example.com/fhir/T-TRTMNT` | Any path segment that is a valid XP code; two different codes are rejected |
| `QueryParameter` | `https://example.com/fhir?<your-parameter-name>=T-TRTMNT` | Parameter name from `ExchangePurposeQueryParameter`; **no default**, the deployment must set it |

```csharp
builder.Services.AddUdapTefcaValidation(options =>
{
    options.ExchangePurposeLocation = ExchangePurposeLocation.QueryParameter;
    options.ExchangePurposeQueryParameter = "<your-parameter-name>"; // the name your community's client SAN uses
});
```

The SDK does not guess a query parameter name because the TEFCA client SAN format is not settled. If `QueryParameter` is selected without a name, `TefcaValidationOptionsValidator` fails options validation and the host does not start (`ValidateOnStart`).

Only the selected location is read. Codes not in `TefcaConstants.ExchangePurposeCodes.All` are rejected at both registration and token time.

The SAN is read exactly as written, following HL7 SSRAA 3.0.0 "Normalization of URI values in JWTs" (URI values are compared as case-sensitive strings, with no transformation or canonicalization):

- No `System.Uri` parsing: no host lowercasing, default-port removal, percent-decoding or path canonicalization.
- The query is the raw text after the first `?` up to `#`. Parameter names match exactly (ordinal, case-sensitive). Values are taken verbatim and must equal an exchange purpose code exactly, so `T%2DTRTMNT` is rejected.
- A parameter repeated with different values is ambiguous and rejected.
- Path segments are compared raw and ordinally.
- `…/Organization?<name>=T-TRTMNT` and `…/Organization/?<name>=T-TRTMNT` yield the same exchange purpose. The trailing slash only matters elsewhere: SAN/`iss` equality is still an exact string comparison.

### User scopes rejected

TEFCA Facilitated FHIR defines two flows: B2B client credentials and Individual Access Services, which use patient-level access (SOP v2.0 Section 6.11). Neither carries a user-level authorization, so `user/` scopes have no valid use in a TEFCA community. SOP v2.0 Section 6.11 (Registration #10) already requires `invalid_scope` rather than silently converting a user scope to a system scope; this rule applies that consistently. A registration whose software statement requests any `user/` scope is rejected with `invalid_scope`, and so is a token request carrying a `user/` scope. This is on by default; turn it off with:

```csharp
builder.Services.AddUdapTefcaValidation(options =>
{
    options.RejectUserScopes = false;
});
```

### TEFCA Basic App Certification (opt-in)

SOP v2.0 Section 6.11 Registration #6 has the registration request carry a TEFCA Basic App Certification (`https://rce.sequoiaproject.org/udap/profiles/basic-app-certification`) in its `certifications` array. Enforcement is opt-in:

```csharp
builder.Services.AddUdapTefcaValidation(options =>
{
    options.RequireBasicAppCertification = true;
});
```

Listing the certification URI for a TEFCA community in `ServerSettings.CommunityCertificationsRequired` (see [Udap.Server](../../Udap.Server/docs/README.md)) has the same effect. The TEFCA checks below run only in the communities configured in `TefcaValidationOptions.Communities`; a non-TEFCA community that requires the same URI gets only the generic certification checks.

When required, the registration is rejected unless the request includes a certification that passes the generic UDAP checks (signature with the `x5c` key, chain to an anchor of the client's community, `iss`/`sub`, `aud` when present, `exp`, `certification_uris`) and the TEFCA checks in `TefcaBasicAppCertificationValidator`:

- `certification_name` is `TEFCA Basic App Certification`
- `exchange_purposes` is an array of exactly one exchange purpose that matches the exchange purpose in the client's SAN URI; both `T-TREAT` and the code-system-qualified `urn:oid:2.16.840.1.113883.3.7204.1.5.2.1#T-TREAT` are accepted
- `home_community_id` is present in `urn:oid:<OID>` form

A missing or untrusted certification fails with `unapproved_software_statement`; an invalid one with `invalid_software_statement`.

### x5c: client certificate and issuing intermediate (on by default)

The [Facilitated FHIR SOP v2.0](https://rce.sequoiaproject.org/wp-content/uploads/2026/02/SOP-Facilitated-FHIR-Implementation-2.0-Draft-508.pdf) Section 6.1 requires the `x5c` header to carry the client certificate followed by the intermediate that issued it. For TEFCA communities the server builds the chain from the `x5c` intermediates and the community's configured intermediates, never downloads an intermediate from an AIA URL, and rejects a software statement (`invalid_software_statement`) or client assertion (`invalid_client`) whose `x5c` lacks the issuing intermediate. CRL checking is unchanged. Other communities on the same server keep the base UDAP behaviour (leaf-only `x5c`, chain completed through AIA).

To accept TEFCA clients that send only their certificate, for example during a transition:

```csharp
builder.Services.AddUdapTefcaValidation(options =>
{
    options.RequireIssuingIntermediateInX5c = false;
});
```

At registration the server learns the client is in a TEFCA community by completing the chain offline. Configure the TEFCA intermediates for the community so a leaf-only client gets the specific `x5c` error; without them the client is reported as untrusted.

At the token endpoint the community comes from the client's registration. When TEFCA validation is registered, a client assertion from a client whose community cannot be resolved is rejected with `invalid_client`, whatever its community.

### IAS conditional logic

When a client is registered with exchange purpose `T-IAS` and requests a `client_credentials` token, the `tefca_ias` authorization extension object must be present in the request (SOP v2.0 Section 6.11). Whenever a `tefca_ias` extension is present, it must carry an `id_token` (SOP v2.0 Table 4).

### Verifying the IAS `id_token`

`AddUdapTefcaValidation` registers `DefaultTefcaIasIdTokenValidator`, which follows the IAS Exchange Purpose Implementation SOP v3.0 Section 4.9. It accepts a `tefca_ias` `id_token` only when:

- its `iss` is listed in `TrustedIasIssuers`, compared exactly;
- it is signed with RS256 by a key from that issuer's `{iss}/.well-known/openid-configuration`;
- it is within its lifetime, allowing 5 minutes of clock skew;
- its `aud` is the requesting IAS Provider's HCID, `urn:oid:<oid>`.

The SOP has the CSP set `aud` to the HCID of the IAS Provider's RCE Directory entry. The validator takes that HCID from the `hl7-b2b` `organization_id` in the same request (`Organization/<oid>`), so a token the CSP issued to a different IAS Provider is rejected. A request without an `organization_id` in that form is rejected, with one exception: the Facilitated FHIR SOP requires `hl7-b2b` only for client credentials, so an authorization code request that omits `hl7-b2b` has its `id_token` checked for issuer, signature and lifetime but not audience. In that flow the patient also signs in at this server.

With no trusted issuers configured, every `tefca_ias` token request is rejected. To keep the earlier presence-only check, set `RequireVerifiedIasIdToken = false`. To apply your own rules, register your own `ITefcaIasIdTokenValidator`.

```csharp
builder.Services.AddUdapTefcaValidation(options =>
{
    options.TrustedIasIssuers.Add("https://ias.example.org");
});
```

Issuer keys are fetched through the outbound connection guard (see Udap.Server, "Outbound Connections"). An issuer on a private network must be listed in `UdapOutboundConnections:AllowedPrivateHosts`.

### Treatment organization identifiers (opt-in)

The [Treatment XP Implementation SOP v2.0](https://rce.sequoiaproject.org/wp-content/uploads/2026/07/Treatment-XP-SOP-v2.0_7.1.2026_508.pdf) Section 6.2 requires Treatment FHIR Queries to carry the provider's NPI and/or TIN appended to `organization_name` and the RCE Directory Organization ResourceID as `organization_id` in the `hl7-b2b` extension. Because the SOP does not prescribe an exact format for the appended identifiers, enforcement is opt-in:

```csharp
builder.Services.AddUdapTefcaValidation(options =>
{
    options.EnforceTreatmentOrganizationIdentifiers = true;
});
```

When enabled, token requests for clients registered with `T-TREAT` or `T-TRTMNT` fail with `invalid_grant` if `organization_id` is missing or `organization_name` contains no 9-10 digit identifier.

### Certificate OU policy binding (opt-in)

[DirectTrust Certificate Profiles v2.1](https://directtrust.org/standards/certificate-profiles), Worksheet 4-4 (TEFCA RCE (UDAP)) and its validation profile require the subject `organizationalUnitName` `RCE-FHIR` on production TEFCA FHIR certificates and `RCE-FHIR-TEST` on validation certificates. The same CAs issue other certificates that chain to the same anchors; the OU is what binds a certificate to TEFCA Facilitated FHIR. Enforcement is opt-in, per community:

```csharp
builder.Services.AddUdapTefcaValidation(options =>
{
    options.RequiredCertificateOrganizationalUnits[TefcaConstants.CommunityUri] =
        [TefcaConstants.OrganizationalUnits.Production];      // "RCE-FHIR"

    // A validation environment instead:
    // options.RequiredCertificateOrganizationalUnits["urn:oid:..."] =
    //     [TefcaConstants.OrganizationalUnits.Validation];   // "RCE-FHIR-TEST"
});
```

For a community with an entry, the client certificate must carry at least one subject OU equal to one of the listed values (compared case-insensitively; a certificate may carry several OUs):

- **Registration**: the software statement's `x5c[0]`; otherwise `unapproved_software_statement`.
- **Token endpoint**: the client assertion's `x5c[0]`; otherwise `invalid_client`.

Communities without an entry are not checked. The keys must also be in `Communities`: the TEFCA validators only run for those communities, so an OU entry for a community that is not in `Communities` is ignored.

On the client side, `Udap.Client` applies the same check to the server's metadata signing certificate. `DiscoveryPolicy.RequiredSigningCertificateOrganizationalUnits` is keyed by community the same way, and is checked only when the `community` passed to `ValidateResource` has an entry, so one client can discover TEFCA and non-TEFCA servers with the same policy:

```csharp
var policy = DiscoveryPolicy.DefaultMetadataServerPolicy();
policy.RequiredSigningCertificateOrganizationalUnits[TefcaConstants.CommunityUri] =
    new List<string> { TefcaConstants.OrganizationalUnits.Production };

await udapClient.ValidateResource(baseUrl, TefcaConstants.CommunityUri, policy); // OU enforced
await udapClient.ValidateResource(otherUrl, "udap://other-community", policy);  // not checked
```

## SSRAA vs TEFCA comparison

| Rule | SSRAA | TEFCA |
|------|-------|-------|
| `hl7-b2b` required | `client_credentials` only | `client_credentials` only |
| Allowed POU codes | 62 (HL7 v3 full set) | 17 (TEFCA XP codes, SOP v5.1) |
| Max POU count | unlimited | 1 |
| POU must match SAN URI | no | yes |
| Registration validation | none | SAN URI XP code validation, no `user/` scopes |
| IAS support | n/a | `tefca_ias` AEO required |

## How it works

`TefcaTokenValidator` and `TefcaRegistrationValidator` implement `ICommunityTokenValidator` and `ICommunityRegistrationValidator` respectively. At runtime:

1. **Registration**: `TefcaRegistrationValidator` checks if the client's SAN URI contains a valid XP code fragment
2. **Token request**: `TefcaTokenValidator` returns rules for the grant type, then validates that the `purpose_of_use` in the `hl7-b2b` extension matches the registered SAN URI's XP code

See [Udap.Server](../../Udap.Server/docs/README.md) for the full auth server setup and the [Udap.Auth.Server example](../../examples/Udap.Auth.Server/) for a working reference.
