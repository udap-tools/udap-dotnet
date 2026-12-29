# Udap.Server

![UDAP logo](https://avatars.githubusercontent.com/u/77421324?s=48&v=4)

## 📦 NuGet Package: [Udap.Server](https://www.nuget.org/packages/Udap.Server)

This package adds UDAP Dynamic Client Registration (DCR) and metadata capabilities to authorization servers built on Duende IdentityServer. It provides the `.well-known/udap` metadata endpoint and the `/connect/register` DCR endpoint as extensions to the IdentityServer pipeline.

> **Note:** Duende IdentityServer requires a [license](https://duendesoftware.com/products/identityserver) for production use above $1M annual revenue.

## Features

- UDAP metadata endpoint (`.well-known/udap`)
- Dynamic Client Registration (create, update, cancel)
- Multi-community trust anchor support
- Authorization Extension Object (AEO) enforcement via `IUdapAuthorizationExtensionValidator`
- Optional `udap_community` access-token claim (see [Community Claim](#community-claim))
- Tiered OAuth support

### Profile-Specific Validation

For SSRAA or TEFCA community-specific validation rules, add the corresponding packages:

- [`Udap.Ssraa.Server`](https://www.nuget.org/packages/Udap.Ssraa.Server) — HL7 v3 PurposeOfUse enforcement
- [`Udap.Tefca.Server`](https://www.nuget.org/packages/Udap.Tefca.Server) — TEFCA Exchange Purpose (XP) code validation, SAN matching
- [`Udap.Tefca.Model`](https://www.nuget.org/packages/Udap.Tefca.Model) — TEFCA extension models (`tefca_ias`, XP constants)

## Full Example

The example below shows a typical setup. See also the [Udap.Auth.Server](../../examples/Udap.Auth.Server/) example project.

```csharp
var builder = WebApplication.CreateBuilder(args);

builder.Services.AddIdentityServer()
    .AddConfigurationStore(options =>
    {
        options.ConfigureDbContext = b => b.UseSqlite(connectionString,
            dbOpts => dbOpts.MigrationsAssembly(migrationsAssembly));
    })
    .AddOperationalStore(options =>
    {
        options.ConfigureDbContext = b => b.UseSqlite(connectionString,
            dbOpts => dbOpts.MigrationsAssembly(migrationsAssembly));
    })
    .AddResourceStore<ResourceStore>()
    .AddClientStore<ClientStore>()
    .AddTestUsers(TestUsers.Users)
    .AddUdapServer(
        options =>
        {
            var udapServerOptions = builder.Configuration.GetOption<ServerSettings>("ServerSettings");
            options.DefaultSystemScopes = udapServerOptions.DefaultSystemScopes;
            options.DefaultUserScopes = udapServerOptions.DefaultUserScopes;
            options.ForceStateParamOnAuthorizationCode = udapServerOptions
                .ForceStateParamOnAuthorizationCode;
        },
        options =>
            options.UdapDbContext = b =>
                b.UseSqlite(connectionString,
                    dbOpts =>
                        dbOpts.MigrationsAssembly(typeof(Program).Assembly.FullName)),
        baseUrl: "https://localhost:5002/connect/register"
    );

var app = builder.Build();

app.UseStaticFiles();
app.UseRouting();

app.UseUdapServer();
app.UseIdentityServer();

app.UseAuthorization();
app.MapRazorPages().RequireAuthorization();

app.Run();
```

## Authorization Requests by GET or POST

`UdapAuthorizationResponseMiddleware` reads the `/connect/authorize` parameters from the
query string on GET and from the `application/x-www-form-urlencoded` body on POST, so the
`state` requirement, the tiered OAuth `udap`/`openid` scope check and the RFC 6749 error
redirects behave the same for both transports (SSRAA requires authorization servers to
accept both; see [FHIR-52960](https://jira.hl7.org/browse/FHIR-52960)). Error redirect
parameters are URL-encoded and appended correctly when the `redirect_uri` already carries
a query string.

## Pushed Authorization Requests (PAR)

IdentityServer's PAR endpoint (`/connect/par`, [RFC 9126](https://www.rfc-editor.org/rfc/rfc9126))
works for UDAP clients. This follows the "PAR without JAR" form of the draft working paper
*UDAP JWT-Based Pushed Authorization Requests* (2026-12-07): it is a draft, so expect changes.

1. The client POSTs the authorization parameters (`response_type`, `redirect_uri`, `scope`, `state`,
   PKCE, ...) to `/connect/par`, and authenticates exactly as at the token endpoint:
   `client_assertion_type`, `client_assertion` (the UDAP Authentication Token) and `udap=1`.
   Authorization Extension Objects (`hl7-b2b`, `hl7-b2b-user`, ...) go in that token's `extensions` claim.
2. The server returns a `request_uri`. It is single use and bound to the client.
3. The client sends only `client_id` and `request_uri` to `/connect/authorize`.
4. The client exchanges the code at the token endpoint with a **new** Authentication Token that
   carries **no** extension objects.

What `AddUdapServer` adds on top of IdentityServer:

| Rule | Where |
|---|---|
| The Authentication Token's `aud` may be the server's base URL (issuer), its token endpoint or its PAR endpoint | `UdapJwtSecretValidator` |
| Extension objects are validated at PAR with the same `IUdapAuthorizationExtensionValidator` and community validators the token endpoint uses, as an `authorization_code` request. A failure is returned from PAR (`invalid_request`), before the user is involved | `UdapCustomAuthorizeRequestValidator` |
| `state` is required at PAR whenever it is required at the authorization endpoint | `UdapCustomAuthorizeRequestValidator` |
| The validated extension objects travel with the authorization code and apply to the token request (required extensions, `purpose_of_use` claims) | `UdapAuthorizeResponseGenerator`, `UdapCustomTokenRequestValidator` |
| A token request that repeats extension objects after a PAR is rejected (`invalid_request`) | `UdapCustomTokenRequestValidator` |
| The Authentication Token used at PAR cannot be reused at the token endpoint (same replay cache) | `UdapJwtSecretValidator` |

The two PAR services are registered with `TryAdd`, like the token request validator, so call
`AddUdapServer` before `AddIdentityServer`.

Set the lifetime of a `request_uri`, and whether PAR is required, with IdentityServer's own options:

```csharp
builder.Services.AddIdentityServer(options =>
{
    options.PushedAuthorization.Lifetime = 60;      // seconds
    options.PushedAuthorization.Required = false;   // or per client: Client.RequirePushedAuthorization
});
```

A resource server advertises the endpoint by setting `PushedAuthorizationRequestEndpoint` next to the
other endpoints in `SignedMetadataConfig`. It is then published as `pushed_authorization_request_endpoint`
in the UDAP metadata and in `signed_metadata`. `Udap.Client` only uses a PAR endpoint that is signed.

Clients build the request with `PushedAuthorizationRequestBuilder` (Udap.Model) and send it with
`HttpClient.PushAuthorizationAsync` (Duende.IdentityModel).

#### The user's ID token (`udap-user-id-token`)

The case PAR is aimed at: the user has already proved their identity to an identity service through the
client app, and the app presents that service's `id_token` to the data holder in the paper's
`udap-user-id-token` extension object. The server verifies it at the PAR endpoint when told which identity
services to trust:

```json
"UserIdToken": {
  "Enabled": true,
  "MaxTokenAge": "00:10:00",
  "TrustedIssuers": [
    {
      "Issuer": "https://idp.example.com",
      "Name": "Example identity service",
      "JwksUri": null,
      "Audiences": [ "the-apps-client-id-at-that-identity-service" ],
      "AuthenticationContextClasses": [ "an-acr-value-the-token-must-carry" ]
    }
  ]
}
```

or in code with `services.AddUdapUserIdTokenValidation(options => ...)`.

With the database stores (`AddUdapConfigurationStore`), trusted issuers can also be kept in the
`UdapUserIdTokenIssuers` table (`IUserIdTokenIssuerStore`): issuer, name, JWKS URI, audiences separated by
spaces, accepted `acr` values separated by spaces, and an enabled flag. An issuer is trusted when it is in `TrustedIssuers` or enabled in the table; configuration is
looked at first. A change to the table takes effect on the next request. The table is added by the
`UdapDb_UserIdTokenIssuers` migration and its `acr` column by `UdapDb_UserIdTokenIssuerAcr`; the example admin tool
edits it under "Trusted identity services".

The token's issuer must be listed. Its signature is checked against the keys at the entry's `JwksUri`, or, when
that is not set, the keys named by the issuer's OpenID Connect discovery document, with an RSA, RSA-PSS or ECDSA algorithm. It must be within its lifetime, name a `sub`, and
carry an `aud` the issuer's entry lists, when the entry lists any. It must be an ID token: a JWT whose `typ` header is
anything but absent or `JWT` (an access token's `at+jwt`, a logout token's `logout+jwt`), or that carries a logout
token's `events` claim, is refused ("id_token is not an ID token"), since the issuer signs those with the same keys.
It must carry `iat`, and neither `iat` nor `auth_time` may be in the future. A token that fails any of these fails the PAR request with
`invalid_request`. The `id_token` must be the compact, signed JWT as issued; the paper's "formatted as a JSON
Object" cannot be verified and is refused.

Trust is in the identity service, not in each app. The token's `aud` is the app's client id at the identity
service, which a data holder does not know before the app registers and which UDAP registration does not carry.
So `Audiences` is normally empty: the presenting client is authenticated by its UDAP certificate, and it signs
the assertion that carries the token. A client in a trusted community that obtained a token issued to another
app could therefore present it while the token is still fresh; `MaxTokenAge` bounds that. Listing `Audiences`
closes it for the apps whose client ids are known. The paper does not yet say how a data holder ties the token
to the presenting app.

`AuthenticationContextClasses` is a required assurance level for one identity service. It is normally empty, and
then a token is accepted whatever its `acr`, or with none. When it lists values, a token from that issuer is
accepted only if its `acr` is one of them; a token with another `acr`, or with none, fails the PAR request with
`invalid_request` ("id_token acr is not accepted"). The values are compared character for character and mean
whatever the identity service defines, for example the levels at which it has proofed the user's identity. The
accepted token's `acr` is kept in the verified identity either way.

The verified identity (`iss`, `sub`, the presenting `client_id`, expiry, `iat`, `auth_time`, when it was received) is stored with the pushed parameters as
`udap_pushed_user_identity`. A client cannot supply that entry itself. `UserIdTokenOptions.Enabled` is off by
default: the object is then carried like any other extension and its token is not looked at, though the object
must still be well formed. Register your own `IUserIdTokenValidator` to replace the checks.

##### Signing the user in from it

With `"SignInUser": true` as well, the user is not asked to sign in again at this server. When the browser
arrives with the `request_uri` and has no session, the authorization endpoint sends it to
`UserIdTokenOptions.SignInPath` (default `/UdapAccount/UserIdToken`, a Udap.UI page) instead of the login page.
That page reads the verified identity from the server's pushed request store, finds the local user linked to
that issuer and subject through `IUdapUserStore.FindByExternalProviderAsync(issuer, subject)`, signs them in and
returns to the authorization request. Consent is shown as usual.

- A user seen for the first time is created with `IUdapUserStore.AutoProvisionAsync`, as for Tiered OAuth. Set
  `"AutoProvisionUsers": false` to send unknown users to the login page instead. A data holder that must match
  the person to its own records does that in its `IUdapUserStore`.
- The login page is still used when the client sends `prompt=login` or `prompt=select_account`, when the ID
  token expired before the browser arrived, and when the session made from the token does not satisfy the
  request (`max_age`, an identity provider restriction).
- The session says the user authenticated when the ID token says (`auth_time`, or `iat` without it), not when
  this server read the token. `max_age` is checked against that time, and it is the `auth_time` in the ID token
  this server issues.
- A session the browser already had before the request was pushed is used only if it was made from the same
  identity (same `iss` and `sub`). Any other is replaced by a session for the pushed identity: the app was told
  who the user is, so it must not receive tokens for whoever happened to be signed in here. With `prompt=none`
  the request fails with `login_required` instead. A session the user starts at the login page after the push
  is used as it is.
- A host with its own sign-in page adds the claim `UserIdTokenOptions.SessionSubjectClaimType` (the token's
  `sub`) to the session, sets its identity provider to the token's `iss`, and its authentication time as above.
- Only an identity stored by the PAR endpoint counts. The same parameter on a request sent straight to the
  authorization endpoint is ignored, and the sign-in path does nothing for a request that was not pushed.
- A host with its own pages points `SignInPath` at a page that calls `IUdapUserIdTokenLoginService.SignInAsync`.

Whoever holds a `request_uri` can send a browser to it, and that browser is then signed in here as the user the
ID token names. This is the same property a login link has; keep `request_uri` lifetimes short.

Not covered yet:

- Signed Request Objects (JAR, RFC 9101) inside a PAR.

PAR and Tiered OAuth can be used together. PAR covers only the leg between the client and this server:
the client pushes its request, `idp` included, and the server reads `idp`, `scope` and `redirect_uri`
from the pushed request when the browser arrives with `client_id` and `request_uri` alone. The server's
own request to the IdP stays an ordinary authorization request.

## Community Validation Rules

UDAP supports multiple trust communities, each with its own validation rules for token requests and client registration. The validation pipeline is pluggable via `ICommunityTokenValidator` and `ICommunityRegistrationValidator`.

### Built-in profiles

Two profile packages are available:

| Package | Communities | POU codes | Max POU | Registration checks |
|---------|-----------|-----------|---------|-------------------|
| [`Udap.Ssraa.Server`](https://www.nuget.org/packages/Udap.Ssraa.Server) | SSRAA / standard UDAP | 62 HL7 v3 codes | unlimited | none |
| [`Udap.Tefca.Server`](https://www.nuget.org/packages/Udap.Tefca.Server) | TEFCA | 12 XP codes | 1 | SAN URI XP code validation |

### Registering community validators

Install the profile packages and map communities to their validation pipelines:

```csharp
// SSRAA rules for standard UDAP communities
builder.Services.AddUdapSsraaValidation(options =>
{
    options.Communities.Add("udap://fhirlabs.net");
});

// TEFCA rules (register model extensions first). The SSRAA protocol rules
// (PKCE, state, https redirect URIs) come from ServerSettings and already apply
// to TEFCA communities; do not add TEFCA communities to AddUdapSsraaValidation.
builder.Services.AddUdapTefcaExtensions();
builder.Services.AddUdapTefcaValidation(options =>
{
    options.Communities.Add("tefca://test-community");
});
```

### How it works at runtime

1. A client requests a token with authorization extensions (e.g., `hl7-b2b` with `purpose_of_use`)
2. `DefaultUdapAuthorizationExtensionValidator` resolves the client's community from the registration store
3. The validator iterates through registered `ICommunityTokenValidator` implementations, in registration order, until one matches via `AppliesToCommunity()` and returns non-null rules
4. That validator's `CommunityValidationRules` specify required extensions, allowed POU codes, and max POU count
5. The framework enforces those rules, then calls `ValidateAsync()` on **every** validator whose `AppliesToCommunity()` is true, stopping at the first failure

At registration, the DCR endpoint likewise calls `ValidateAsync()` on every `ICommunityRegistrationValidator` whose `AppliesToCommunity()` is true.

So more than one validator can apply to a community, but only one supplies the `CommunityValidationRules`: the first one registered. Two validators that both return rules for the same community do not merge them.

### SSRAA in TEFCA communities

The [TEFCA SOP: Facilitated FHIR Implementation v2.0](https://rce.sequoiaproject.org/wp-content/uploads/2026/02/SOP-Facilitated-FHIR-Implementation-2.0-Draft-508.pdf) §6.2 requires SSRAA (UDAP Security IG 2.0; 3.0.0 has no breaking changes from it) for TEFCA Facilitated FHIR registration, authentication and authorization. The SSRAA protocol rules are server-wide `ServerSettings`, not a community validator, so they already apply to every community, TEFCA included:

| SSRAA rule | Setting | Default |
|---|---|---|
| PKCE required (S256; Duende rejects `plain`) | `RequirePkce`, else `SsraaVersion` | required (`V3_0`) |
| `state` required on `/connect/authorize` | `ForceStateParamOnAuthorizationCode`, else `SsraaVersion` | required (`V3_0`) |
| Redirect URIs use `https` | `AllowLoopbackHttpRedirectUris` | `false` (https only) |
| Registration `jti` required, replay checked | `RegistrationJtiRequired` | `true` |
| Software statement and client assertion lifetime at most 5 minutes | `SoftwareStatementMaxLifetimeSeconds`, `ClientAssertionMaxLifetimeSeconds` | `300` |
| URI values in JWTs (`iss`, `sub`, `aud`) compared exactly, no normalization | `SsraaVersion` | exact (`V3_0`; also `V2_0`) |
| FHIR base URL has no trailing slash | `SsraaVersion` | enforced (`V3_0`) |

Keep `SsraaVersion` at `V3_0` (the default) or `V2_0` on a server that hosts a TEFCA community, and leave the overrides unset.

`AddUdapSsraaValidation` does something else: it maps a community to the HL7 v3 PurposeOfUse value set and the SSRAA required extensions. **Do not add a TEFCA community to it.** TEFCA uses Exchange Purpose (XP) codes instead, and because the first matching validator supplies the rules, an SSRAA validator registered ahead of the TEFCA validator would reject every TEFCA `purpose_of_use`. `AddUdapTefcaValidation` sets the TEFCA rules (`hl7-b2b` required for `client_credentials`, one XP code that matches the SAN URI) and does not repeat the server-wide SSRAA rules.

### Custom community validators

Implement `ICommunityTokenValidator` for custom rules:

```csharp
public class MyValidator : ICommunityTokenValidator
{
    public bool AppliesToCommunity(string communityName)
        => communityName == "udap://my-community";

    public CommunityValidationRules? GetValidationRules(string? grantType)
        => new CommunityValidationRules
        {
            RequiredExtensions = grantType == "client_credentials"
                ? new HashSet<string> { "hl7-b2b" } : null,
            AllowedPurposeOfUse = new HashSet<string> { /* your codes */ },
            MaxPurposeOfUseCount = 1
        };

    public Task<AuthorizationExtensionValidationResult> ValidateAsync(
        UdapAuthorizationExtensionValidationContext context)
        => Task.FromResult(AuthorizationExtensionValidationResult.Success());
}

// Register it
builder.Services.AddSingleton<ICommunityTokenValidator, MyValidator>();
```

See the [`Udap.Ssraa.Server`](../../Udap.Ssraa.Server/docs/README.md) and [`Udap.Tefca.Server`](../../Udap.Tefca.Server/docs/README.md) READMEs for detailed documentation on each profile.

## Required Certifications

A resource server can advertise `udap_certifications_required` for a community. To have registration enforce it, list the same certification URIs for the community in `ServerSettings.CommunityCertificationsRequired`. The list is empty by default, so no certification is required unless you configure one.

```json
"ServerSettings": {
  "CommunityCertificationsRequired": [
    {
      "Community": "udap://fhirlabs.net",
      "CertificationUris": [ "https://www.example.com/udap/profiles/example-certification" ]
    }
  ]
}
```

For a listed community, `UdapCertificationsRequiredValidator` rejects a registration unless, for each required URI, the request's `certifications` array holds a certification ([UDAP Certifications and Endorsements](https://www.udap.org/udap-certifications-and-endorsements-stu1.html) section 6) that:

- verifies with the key of `cert1` in its `x5c` header, and whose `iss` matches a uriName SAN of that certificate
- has `sub` equal to the client's identifying URI, and an `aud`, when present, naming this registration endpoint
- is unexpired (`exp` is required)
- lists the URI in `certification_uris`
- chains to a trust anchor of the client's community

A missing or untrusted certification fails with `unapproved_software_statement`; an invalid one with `invalid_software_statement`. Accepted certifications are placed in `UdapDynamicClientRegistrationContext.Items[UdapCertificationsRequiredValidator.ValidatedCertificationsItemKey]`.

Profile-specific rules for a certification program are added by registering an `IUdapCertificationProfileValidator` for its URI; it runs after the generic checks, only in communities where its `AppliesToCommunity` returns true, and can also declare its certification required for a community (`IsRequiredForCommunity`). `Udap.Tefca.Server` registers one for the TEFCA Basic App Certification.

## Client Storage During Registration

When a client registers via UDAP Dynamic Client Registration, the server creates a Duende IdentityServer `Client` entity with UDAP-specific properties and one secret, and records the client's certificate in a table of its own. Knowing what is stored (and when it is updated) helps with admin tooling and certificate lifecycle management.

### What is stored

| Storage Type | Duende Type | Key / Type Field | Value | Expiration |
|-------------|-------------|-----------------|-------|-----------|
| Client Property | `ClientProperty` | `udap_iss` | The issuer the client registered with: the URI Subject Alternative Name (SAN) of its X.509 certificate | — |
| Client Property | `ClientProperty` | `udap_community_id` | The community ID (integer as string) the client registered under | — |
| Client Secret | `ClientSecret` | `UDAP_X509_THUMBPRINT` | SHA-256 thumbprint (uppercase hex, 64 characters) of the client's current certificate | Certificate `NotAfter` |
| Client Property | `ClientProperty` | `org` | Organization identifier — the query parameter **name** on the registration endpoint (see [Organization / Data Holder scoping](#organization--data-holder-scoping)) | — |
| Client Property | `ClientProperty` | `data_holder` | Data holder identifier — the query parameter **value** on the registration endpoint (see [Organization / Data Holder scoping](#organization--data-holder-scoping)) | — |
| Client Property | `ClientProperty` | `community` | The community name (URI) the client registered under — written only when `ServerSettings.IncludeCommunityClaim` is enabled (see [Community Claim](#community-claim)) | — |

Other standard Duende `Client` fields are also populated: `ClientId` (generated), `ClientName`, `AllowedGrantTypes`, `AllowedScopes`, `RedirectUris`, `LogoUri`, `RequirePkce`, `RequireDPoP`, and `Created`.

The issuer and the community are properties, not secrets, because IdentityServer hides expired secrets from secret validators: as secrets they disappeared the day the certificate expired. Read them with the `Client` extension methods `GetUdapIssuer()`, `GetUdapCommunityId()` and `IsUdapClient()` (`Udap.Server.Storage.Extensions`), not from the collections directly.

The thumbprint secret is deliberately not IdentityServer's `X509Thumbprint` type, so no stock IdentityServer secret validator accepts a UDAP client without the UDAP trust-chain and revocation checks. Nothing authenticates against it: at the token endpoint the certificate in the client assertion's `x5c` header is validated against the client's community every time. The secret says which certificate is current, and gives the client the secret IdentityServer requires a confidential client to have.

### Client certificates

The certificate itself is stored in the `UdapClientCertificates` table (`udap.udap_client_certificates` on PostgreSQL), entity `ClientCertificate`, one row for each certificate a client has used. It is not a client secret because IdentityServer limits a secret value to 4000 characters, and a post-quantum (ML-DSA) certificate is about 10,000.

| Column | Value |
|--------|-------|
| `ClientId` | The client's `client_id`. Not a foreign key, so the history outlives the client |
| `Thumbprint` | SHA-256 thumbprint, uppercase hex. Unique per client |
| `Certificate` | The certificate, PEM encoded |
| `Subject`, `Issuer`, `SerialNumber` | Read from the certificate |
| `KeyAlgorithm` | The public key algorithm in readable form, for example `RSA 2048`, `ECDSA P-384`, `ML-DSA-87` |
| `NotBefore`, `NotAfter` | The certificate's validity period (UTC) |
| `CommunityId` | The community the client was registered in when it used this certificate |
| `IsCurrent` | `true` for the certificate in use. A client has at most one |
| `CreatedUtc`, `RetiredUtc` | When the row was added, and when a newer certificate replaced it or the registration was cancelled |

`IUdapClientRegistrationStore.GetClientCertificates(clientId)` returns a client's rows, current first. The table is created by the `UdapDb_ClientCertificates` migration in `migrations/UdapDb.Postgres` and `migrations/UdapDb.SqlServer`.

### Clients registered by an earlier release

Earlier releases kept all of this in three client secrets:

| Legacy secret type | Value | Now |
|--------------------|-------|-----|
| `UDAP_SAN_URI_ISS_NAME` | The issuer | `udap_iss` property |
| `UDAP_COMMUNITY` | The community ID | `udap_community_id` property |
| `UDAP_X509_CERTIFICATE` | The certificate, base64 DER | `ClientCertificate` row and `UDAP_X509_THUMBPRINT` secret |

No data migration is required. For this release the server reads a legacy client's issuer and community from those secrets when the properties are missing, and finds it by them when it registers again or cancels. A legacy client is converted the next time it registers or gets a token: its properties and thumbprint secret are written, its stored certificate becomes a `ClientCertificate` row, and the three legacy secrets are removed.

To convert every client at once, run `UdapClientRegistrationLayoutMigrator` (`Udap.Server.Storage.Stores`):

```csharp
var converted = await new UdapClientRegistrationLayoutMigrator(udapDbContext).MigrateAsync();
```

It can be run again at any time and does nothing on a database without legacy clients. The seeding programs in `migrations/UdapDb.Postgres` and `migrations/UdapDb.SqlServer` run it after applying migrations.

**Deployment order.** A converted client has no legacy secrets, so a server on an earlier release cannot authenticate it. Apply the `UdapDb_ClientCertificates` migration first, then deploy this release to every instance, and only then run the converter. The same applies to the conversion at registration and token time: while instances of both releases serve the same database, a client converted by a new instance is refused by an old one.

The fallback reads of the legacy secrets will be removed in a later release; the constants stay.


### Client identity matching

A client is uniquely identified by the combination of four values: SAN URI (`udap_iss`), community (`udap_community_id`), organization (`org`), and data holder (`data_holder`). When a registration request matches an existing client on all four, the server performs an **upsert** — updating scopes, grant types, redirect URIs, and the current certificate rather than creating a new client. When any of the four differ, a **new** client (new `client_id`) is created. A client stored in the legacy layout is matched on its `UDAP_SAN_URI_ISS_NAME` and `UDAP_COMMUNITY` secrets instead of the first two properties.

### Organization / Data Holder scoping

The `org` and `data_holder` properties are how a deployer controls whether multiple
registrations collapse into one `client_id` or stay separate. They come from a single
query parameter on the registration endpoint, using an unusual encoding:

> The query parameter **name** becomes `org`; its **value** becomes `data_holder`.

```
https://as.example.com/connect/register?SurescriptsDirectory=BobsClinic
                                         └──── org ────┘ └ data_holder ┘
   → org = "SurescriptsDirectory", data_holder = "BobsClinic"
```

**Where the value comes from.** The server reads this query string first from the
registration software statement's `aud` claim, then falls back to the actual POST URL
(`UdapDynamicClientRegistrationValidator.ResolveOrgAndDataHolder`). Because a conformant
client sets `aud` equal to the `registration_endpoint` it discovered in your metadata,
**whatever query string you publish in `registration_endpoint` is what gets stored** as
`org`/`data_holder`.

**Default.** If no query parameter is present, both `org` and `data_holder` default to
`empty` (`DefaultOrgMap`), so all such clients share the same org/data-holder pair.

**Scope.** This query parameter is read **only** at `/connect/register`. It is ignored at
`/connect/token` and `/connect/authorize`, where the client is identified by its issued
`client_id` and authenticated by the signed `private_key_jwt` client assertion.

#### Choosing one `client_id` vs. many

Because `org` + `data_holder` are part of the [identity 4-tuple](#client-identity-matching),
they are the lever for sharing or splitting registrations across endpoints (e.g. a client
that discovers two FHIR base URLs served by the **same** authorization server and community):

- **One `client_id`, one set of scopes (per org name).** If a client should resolve to a
  single registration across endpoints that belong to the same organization, publish the
  **identical** `org` (=`data_holder`) query string in the `registration_endpoint` of every
  one of those endpoints' `.well-known/udap` documents (or omit it everywhere, so all
  default to `empty`). The four values then match, the server upserts, and the original
  `client_id` is returned — so the client ends up with **one** registration and **one**
  `AllowedScopes` set keyed to that org name, no matter how many endpoints it discovered.

- **Different scopes → register again under a different key.** If an endpoint needs a
  distinct scope set (or any distinct registration), publish a **different** `org=data_holder`
  query string for it. The differing key produces a separate `client_id` with its own
  `AllowedScopes`, independent of the first.

In short: **same `org=data_holder` key ⇒ one shared `client_id` and one scope set; a
different key ⇒ a separate `client_id` you can scope independently.** If clients are
registering more times than you expect, diff the `registration_endpoint` query strings
across your metadata documents — a mismatch (including "present at one endpoint, absent at
another") is the usual cause.

### Certificate rollover

UDAP allows certificate rotation without re-registration. A client may authenticate at the token endpoint with a certificate other than the one it registered with, as long as that certificate carries the registered issuer (`udap_iss`) as a URI SAN and passes chain and revocation validation against the client's community. `UdapJwtSecretValidator` reads the issuer and community from the store (`IUdapClientRegistrationStore.GetUdapRegistration`), so an expired thumbprint secret does not stop the client.

After the certificate has passed every check, and only then, the validator calls `IUdapClientRegistrationStore.RecordClientCertificate` when the certificate is not the recorded current one (or the thumbprint secret has expired, or the client is still in the legacy layout). The store:

- marks the previous `ClientCertificate` row as retired (`IsCurrent = false`, `RetiredUtc` set) and adds a row for the new certificate
- sets the `UDAP_X509_THUMBPRINT` secret to the new thumbprint and the new certificate's `NotAfter`

Registering again with a renewed certificate does the same. Presenting the current certificate again adds nothing. A certificate that fails validation is never recorded.

A custom `IUdapClientRegistrationStore` should override `GetUdapRegistration`, `RecordClientCertificate` and `GetClientCertificates`. The default implementations read the registration through `GetClient` and record nothing.

### Cancelling a registration

A client cancels its registration by registering again with an empty `grant_types` array. The server then:

- removes the client, so its `client_id` is refused at the authorization and token endpoints. A refresh token gets `invalid_client`, and IdentityServer rejects an access token whose client is gone (for example at the userinfo endpoint).
- keeps the client's `ClientCertificate` rows and marks them retired.
- removes the client's persisted grants through IdentityServer's `IPersistedGrantStore`: refresh tokens, reference tokens, authorization codes and remembered consent. This follows RFC 7592 section 2.3; UDAP and SSRAA do not say what happens to a cancelled client's tokens.

A resource server that validates a JWT access token itself, without introspection, accepts it until it expires. Keep access token lifetimes short if that matters.

A custom `IUdapClientRegistrationStore` should override `CancelRegistrationWithClientIds` and return the `client_id` of each client it removed. The default implementation calls `CancelRegistration` and reports no ids, so no grants are removed.

### What is NOT stored

- The client's **private key** — only the public certificate is stored
- The full **certificate chain** — intermediates and anchors are managed separately in the UDAP trust store

## Community Claim

UDAP clients register under a specific trust community, but by default nothing surfaces that
community to a resource server. Enabling the `IncludeCommunityClaim` setting on `ServerSettings`
turns this on, with two effects:

1. **At registration** — the community **name** (URI) is written to the client's `community`
   property (see the [storage table](#what-is-stored) above) for admin visibility.
2. **At token time** — a `udap_community` claim is added to issued access tokens for UDAP
   clients, on both the `client_credentials` and `authorization_code` flows.

The claim value is resolved from the client's stored community **id** at token time rather than
from the registration-time property, so if a community is later renamed the claim automatically
reflects the new name without re-registering the client.

```csharp
builder.Services.AddUdapServer(
    options =>
    {
        var udapServerOptions = builder.Configuration.GetOption<ServerSettings>("ServerSettings");
        options.DefaultSystemScopes = udapServerOptions.DefaultSystemScopes;
        options.DefaultUserScopes = udapServerOptions.DefaultUserScopes;
        options.IncludeCommunityClaim = udapServerOptions.IncludeCommunityClaim; // default false
    },
    /* ... */);
```

Or via configuration:

```json
{
  "ServerSettings": {
    "IncludeCommunityClaim": true
  }
}
```

The setting defaults to `false`, so existing tokens are unchanged unless it is explicitly enabled.
The emitted claim is unprefixed (`udap_community`, not `client_udap_community`).

## Replay Protection Across Instances

A `jti` is accepted once. Client assertions at the token endpoint and software statements at the
registration endpoint are both checked against Duende's `IReplayCache`. Each `jti` is remembered until the
token's `exp` plus the clock skew, and a second use is rejected.

Duende's default `IReplayCache` (`DefaultReplayCache`) stores entries in whatever `IDistributedCache` is
registered. Unless the host registers one, that is an in-memory cache, so **each instance remembers only the
`jti`s it has seen itself**. Behind a load balancer, the same assertion could be used once on every instance.

When more than one instance serves the token or registration endpoint, register a shared distributed cache.
For example, Redis:

```csharp
builder.Services.AddStackExchangeRedisCache(options =>
{
    options.Configuration = builder.Configuration.GetConnectionString("redis");
    options.InstanceName = "udap-auth:";
});
```

The replay check then holds across instances with no other change.

`IReplayCache` offers only `ExistsAsync` and `AddAsync`, so checking and recording a `jti` are two calls.
Udap.Server serializes them within one process. Across instances, two requests carrying the same `jti` that
arrive within milliseconds of each other could both pass. To close that window, register your own
`IReplayCache` whose `AddAsync` is set-if-absent. With Redis that is `SET key value NX PX <ttl>`. Have
`AddAsync` throw when the key already exists. The throw fails the request, so no token is issued and no
client is registered. The same applies when the cache is unreachable: throwing from either method fails
closed. Register your implementation after `AddUdapServer()` / `AddUdapJwtBearerClientAuthentication()` so it
replaces the default:

```csharp
builder.Services.AddSingleton<IReplayCache, MyAtomicRedisReplayCache>();
```

### Concurrent registrations across instances

A registration that matches an existing client on all four [identity values](#client-identity-matching) updates
that client instead of creating a new one. Udap.Server serializes this find-then-update within one process, but
the database has no unique constraint on the four values: they live in Duende client secrets and properties, and
Duende's schema only guarantees a unique `client_id`. So if two instances receive the same registration within
milliseconds of each other, both can create a client, and the caller ends up with two `client_id`s for one
identity. Both belong to the same certificate holder, so no trust boundary is crossed. The caller keeps whichever
`client_id` it processed last, and an administrator can delete the other.

Duende's own dynamic client registration never merges registrations, and its replay check makes the same two
calls described above, so this matches Duende's behaviour. With a set-if-absent `IReplayCache` the second request
fails at the replay check before any client is written, which closes the window for the same software statement.

## Outbound Connections

Some URLs the server fetches are chosen by someone else. The Tiered OAuth idp comes from an anonymous request, and
its discovery document names the registration, token and JWKS endpoints. A registering client supplies its
`logo_uri`. AIA and CRL URLs come from certificates the server has not trusted yet.

These fetches refuse to connect to non-public addresses: loopback, private ranges, link-local (including the cloud
metadata address 169.254.169.254), carrier-grade NAT (100.64.0.0/10), multicast, and similar. The check runs on the
resolved address when the connection opens, and the socket connects to that same address. So a redirect, or a DNS
answer that changes after the check, cannot reach an internal host. Loopback is allowed only when the host
environment is Development.

These clients always connect directly and ignore `HTTP_PROXY`, `HTTPS_PROXY` and the system proxy. Through a
proxy, the check would only ever see the proxy's address, never the destination. If your servers can reach the
internet only through a proxy, these fetches will fail; list the hosts you need in `AllowedPrivateHosts` only if
they are internal, and never list the proxy itself.

To reach a server inside your own network, list it in the `UdapOutboundConnections` section:

```json
{
  "UdapOutboundConnections": {
    "AllowedPrivateHosts": [ "crl.corp.internal", "idp.corp.internal:8443" ],
    "AllowLoopback": false,
    "BlockNonPublicAddresses": true
  }
}
```

| Setting | Meaning |
|---|---|
| `AllowedPrivateHosts` | Exact host names or IP literals that may resolve to non-public addresses. An entry without a port allows any port; with a port it allows only that port. There are no wildcards. |
| `AllowLoopback` | Allow loopback addresses. When unset, loopback is allowed only in Development. |
| `BlockNonPublicAddresses` | Set to `false` to turn the check off. |

The rule applies to the Tiered OAuth `IUdapClient`, the registration logo client
(`UdapDynamicClientRegistrationValidator.LogoHttpClientName`), the certificate download client and, with
Udap.Tefca.Server, the TEFCA IAS issuer key client. It does not apply
to `Udap.Client` used on its own: a client application such as a test tool may need to reach a local server.

## Certificate and CRL Download Cache

When `TrustChainValidator` checks a chain it may download an intermediate certificate (AIA "CA Issuers" URL) and a
CRL for each certificate (CRL distribution point). `AddUdapServer()` registers `CertificateDownloadCache`, which
keeps those downloads in the FusionCache named `UdapCertificates` (`CertificateDownloadCache.CacheName`). The
cache is there so a short outage of the server that publishes your certificates and CRLs does not fail every
registration and token request, and so a busy server does not download the same CRL on every request.

### Unconfirmed and confirmed entries

AIA and CRL URLs come from certificates a client presents before anything has trusted it, so a download starts
out **unconfirmed**:

- it is kept for at most 24 hours (`UnconfirmedLifetime`, never more than `CertificateDownloadCache.MaxCacheDuration`),
  or less if its NotAfter or NextUpdate comes sooner;
- it is never served as a fallback when a later download fails;
- it is the first entry evicted when the cache is full.

The validator **confirms** an entry once it has verified it:

- an intermediate, when the chain it was fetched for reaches a configured trust anchor;
- a CRL, when its signature verifies against its issuer in a chain that reaches a trust anchor and it is current.

A confirmed entry:

- is kept until the certificate's NotAfter or the CRL's NextUpdate, never longer;
- is refreshed on a schedule: every 15 minutes for a CRL and every 24 hours for an intermediate, by default;
- stays in use when a refresh fails, so validation carries on through an outage of the certificate server;
- is replaced by a refreshed copy only if the issuer key recorded when it was confirmed verifies that copy. A forged
  or substituted CRL or certificate counts as a failed refresh, and the confirmed copy stays.

A CRL is never replaced by one with an older `ThisUpdate`, so a lagging replica cannot roll revocation back.

A client registering with a chain that does not reach a trust anchor can only ever create short-lived, unconfirmed
entries, and the cache has a 64 MB memory limit (`CertificateDownloadCache.DefaultMemoryCacheSizeLimit`).

### Refresh, retry and timeouts

- **Refresh in the background.** Once a confirmed entry is 80% of the way through its refresh interval, the next
  request that reads it gets the cached copy at once and starts a download in the background. Refreshes are driven
  by requests: an entry nobody reads is not downloaded again.
- **Refresh when due.** If an entry is past its refresh interval, a request waits at most 1 second for the new
  copy and is then answered with the cached one while the download carries on.
- **Retries.** A download is tried up to 3 times, waiting about 1 second and then 2 seconds (with jitter). Only
  timeouts, connection failures, 408, 429 and 5xx responses are retried. A 404 or a response that is not a
  certificate or CRL fails at once.
- **Failed refresh.** The confirmed copy keeps being served, and the next refresh is tried after 1 minute.
- **Caller timeouts.** `TrustChainValidator` stops waiting for a download after its `downloadTimeout`
  (`TrustChainValidator.DefaultDownloadTimeout`, 15 seconds). The download itself keeps going, up to 30 seconds with
  its retries, and fills the cache for the next request.

How long an outage can be absorbed depends on the CA, not on this cache: once a CRL's NextUpdate passes it is
expired and the validator reports revocation as unknown. To ride out longer outages, publish CRLs with a longer
validity period.

### Defaults

| `CertificateDownloadCacheOptions` | Default | Meaning |
|---|---|---|
| `CrlRefreshInterval` | 15 minutes | How often a confirmed CRL is downloaded again. A CRL whose NextUpdate comes sooner is refreshed then. |
| `IntermediateRefreshInterval` | 24 hours | How often a confirmed intermediate certificate is downloaded again. |
| `UnconfirmedLifetime` | 24 hours | How long a download is kept before it is confirmed. Larger values are capped at 24 hours. |
| `DefaultCrlLifetime` | 12 hours | How long a CRL without a NextUpdate is kept. |
| `EagerRefreshThreshold` | 0.8 | Fraction of the refresh interval after which a read starts a background refresh. 0 or 1 turns this off. |
| `FailedRefreshRetryInterval` | 1 minute | After a failed refresh, how long the cached copy is served before trying again. |
| `StaleCopyWaitTimeout` | 1 second | How long a request waits for a due refresh before it is answered with the cached copy. |
| `DownloadAttempts` | 3 | Attempts per download, including the first. |
| `RetryDelay` | 1 second | Delay before the first retry; each later retry waits twice as long, with jitter. |
| `AttemptTimeout` | 10 seconds | Time limit for one attempt. |
| `DownloadTimeout` | 30 seconds | Time limit for a whole download, retries included. |

### Changing the settings

`AddUdapServer()` registers the options, so configure them like any other options:

```csharp
builder.Services.Configure<CertificateDownloadCacheOptions>(options =>
{
    options.CrlRefreshInterval = TimeSpan.FromMinutes(5);
    options.DownloadAttempts = 4;
});
```

or bind them from configuration:

```csharp
builder.Services.Configure<CertificateDownloadCacheOptions>(
    builder.Configuration.GetSection("UdapCertificateDownloadCache"));
```

```json
{
  "UdapCertificateDownloadCache": {
    "CrlRefreshInterval": "00:05:00",
    "IntermediateRefreshInterval": "12:00:00"
  }
}
```

### Sharing the cache between instances

Each instance has its own in-memory cache by default, so a newly started pod has no cached copy to fall back on
during an outage. To share entries, call `AddUdapCertificateCache()` **before** `AddUdapServer()` and add a
distributed cache to the FusionCache it returns. `AddUdapServer()` then leaves your registration alone, so keep a
memory size limit on it:

```csharp
builder.Services.AddUdapCertificateCache()
    .WithMemoryCache(_ => new MemoryCache(new MemoryCacheOptions
    {
        SizeLimit = CertificateDownloadCache.DefaultMemoryCacheSizeLimit
    }))
    .WithDefaultEntryOptions(options => options.Size = 1)
    .WithSerializer(new FusionCacheSystemTextJsonSerializer())
    .WithDistributedCache(new RedisCache(new RedisCacheOptions { Configuration = redisConnectionString }));

builder.Services.AddUdapServer(...);
```

This needs the `ZiggyCreatures.FusionCache.Serialization.SystemTextJson` and
`Microsoft.Extensions.Caching.StackExchangeRedis` packages. Entries are stored as `CachedDownload` (the downloaded
bytes and, once confirmed, the issuer key that verified them).

The refresh intervals, lifetimes and fail-safe behaviour are set by each download from the options above and the
certificate or CRL itself, so FusionCache's own default entry options do not change them.

### Using the cache without `AddUdapServer()`

Register the cache, the download client and the options yourself; see the remarks on
`UdapCertificateCacheExtensions.AddUdapCertificateCache` for the full registration. Pass a
`CertificateDownloadCacheOptions` to the `CertificateDownloadCache` constructor to change the defaults. Any other
`ICertificateDownloadCache` implementation can ignore `ConfirmIntermediateAsync` and `ConfirmCrlAsync`; their
default implementations do nothing.

## Database Configuration

EF Core migration projects are available for both database providers:

- [UdapDb.SqlServer](../../migrations/UdapDb.SqlServer/) — SQL Server migrations
- [UdapDb.Postgres](../../migrations/UdapDb.Postgres/) — PostgreSQL migrations

These projects create all UDAP and Duende IdentityServer tables and seed data required to run local tests. See `SeedData.cs` for details.

## Examples

- [Udap.Auth.Server](../../examples/Udap.Auth.Server/)
- [Udap.Auth.Server Deployed](https://securedcontrols.net/.well-known/udap)

---

- FHIR® is the registered trademark of HL7 and is used with the permission of HL7. Use of the FHIR trademark does not constitute endorsement of the contents of this repository by HL7.
- UDAP® and the UDAP gear logo, ecosystem gears, and green lock designs are trademarks of UDAP.org.
