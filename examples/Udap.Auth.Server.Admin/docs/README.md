# Udap.Auth.Server.Admin

A Blazor Server app for the UDAP tables of [Udap.Auth.Server](../../Udap.Auth.Server/)'s database. Its pages,
layout and look (Microsoft FluentUI Blazor) are the Razor class library
[Udap.Auth.Server.Admin.UI](../../Udap.Auth.Server.Admin.UI/), which has no server in it: the pages reach the data
only through `IAuthAdminData` and the signed-in name through `ICurrentAdmin`. This project is their web host: it
adds the access rule below and answers both interfaces from the database, so another host (a Blazor Hybrid app)
can show the same pages with its own answers.

| Page | What it does |
|:---|:---|
| Overview | Row counts and which database the app is connected to (host and database name, never the connection string) |
| Communities | Add, edit and delete communities, their trust anchors and intermediate certificates |
| Registered clients | Read-only: the clients registered with the auth server, their scopes, redirect URIs, properties and certificate history. Updated is when a client last registered again; Last used is when it last authenticated, to within an hour. Both are empty for a client that has done neither since the server began recording them (Udap.Server 0.9.42) |
| Tiered registrations | Read-only: the registrations the auth server holds at upstream identity providers (Tiered OAuth) |
| Trusted identity services | Add, edit, disable and delete the identity services whose ID tokens the auth server accepts (`udap-user-id-token`): issuer, optional JWKS URI, audiences, required assurance levels (`acr`). Each row shows the signing keys read from the service, or why they could not be read |

It reads and writes through `UdapDbContext` (Udap.Server.Storage) on PostgreSQL and does not run migrations: the
database is created and migrated by [UdapDb.Postgres](../../migrations/UdapDb.Postgres/). To add a page, add the
`.razor` file under `Pages/` of Udap.Auth.Server.Admin.UI and one line to the list in its `Layout/MainLayout.razor`.

Anyone who can use this app can change which certificate authorities the auth server trusts. Read
[How it is protected](#how-it-is-protected) before running it anywhere but your own machine.

## Run it locally

From the repository root:

```bash
dotnet run --project examples/Udap.AppHost
```

The Aspire AppHost starts Postgres, seeds the auth server's database and lists `udap-auth-admin` in its dashboard.
The admin does not start on its own: start it from the dashboard, then open
http://udap-auth-admin.dev.localhost:5253. The AppHost passes the database as `ConnectionStrings:DefaultConnection`.

Without the AppHost, `dotnet run --project examples/Udap.Auth.Server.Admin` uses the connection string in
`appsettings.Development.json` (Postgres on `localhost:5432`).

In the Development environment `AdminAccess:RequireIap` is off, so there is no sign-in and the app bar says so.

## How it is protected

The app has no sign-in page of its own. In production it sits behind Google
[Identity-Aware Proxy](https://cloud.google.com/iap/docs/concepts-overview) (IAP), and checks IAP's work itself:

1. **Cloud Run** has IAP enabled on the service itself (`--iap`), which covers its `run.app` URL, and accepts
   only callers with `roles/run.invoker` (`--no-allow-unauthenticated`): the IAP service agent. Every deploy sets
   both again.
2. **IAP** signs the user in with Google and lets through the users granted `roles/iap.httpsResourceAccessor`.
3. **The app** validates the JWT IAP signs into the `x-goog-iap-jwt-assertion` header on every request, following
   [Securing your app with signed headers](https://cloud.google.com/iap/docs/signed-headers-howto): ES256, a key
   from `https://www.gstatic.com/iap/verify/public_key-jwk` named by `kid`, issuer `https://cloud.google.com/iap`,
   the configured audience, `exp` in the future and `iat` in the past with 30 seconds of skew. It then requires
   the `email` claim to be in its own allow list. A request that got around IAP has no valid assertion and gets
   `401`; a Google user who is not on the list gets `403`. The unsigned `x-goog-authenticated-user-*` headers are
   never read.

The rule covers every page, the Blazor hub (`/_blazor`) and the static files. `GET /version` is the one anonymous
endpoint; it returns version numbers only. The signed-in email is shown in the app bar.

### Settings

| `AdminAccess` setting | Meaning |
|:---|:---|
| `RequireIap` | `true` (the default): every request needs a valid IAP assertion for an allowed email |
| `IapAudience` | The `aud` claim IAP signs for this app, see below |
| `AllowedEmails` | The email addresses allowed in, compared without regard to case |
| `AllowAnonymousLocal` | `true` lets the app run with `RequireIap` off outside Development. Only for a machine nobody else can reach |

The app fails closed. It refuses to start when `RequireIap` is on and `IapAudience` or `AllowedEmails` is empty, and
when `RequireIap` is off outside the Development environment without `AllowAnonymousLocal`.

### The IAP audience

The audience depends on where IAP is enabled
([Verify the JWT payload](https://cloud.google.com/iap/docs/signed-headers-howto#verify_the_jwt_payload)):

| IAP is enabled on | `IapAudience` |
|:---|:---|
| The Cloud Run service (`gcloud run services update udap-auth-admin --iap`) | `/projects/PROJECT_NUMBER/locations/REGION/services/SERVICE_NAME`, for example `/projects/123456789012/locations/us-west1/services/udap-auth-admin` |
| The load balancer's backend service | `/projects/PROJECT_NUMBER/global/backendServices/SERVICE_ID` (the backend service's numeric id: `gcloud compute backend-services describe NAME --global --format='value(id)'`) |

`PROJECT_NUMBER` is the project's number, not its id. IAP cannot be enabled in both places at once
([Configure IAP for Cloud Run](https://cloud.google.com/run/docs/securing/identity-aware-proxy-cloud-run)). If the
audience is wrong the app answers `401` and logs `SecurityTokenInvalidAudienceException`.

## Deploy

`cloudbuild.yaml` builds `Dockerfile.gcp` and deploys the Cloud Run service `udap-auth-admin`, on the same network,
subnet and egress as `udap-auth-server` because it uses the same database. The image needs this project and
Udap.Auth.Server.Admin.UI, so the build is given the `examples` folder, not this one
(`gcloud builds submit --config cloudbuild.yaml --substitutions TAG_NAME=<version> ..` from here);
`examples/.gcloudignore` and `examples/.dockerignore` keep every other example, with its certificates and keys,
out of the upload and out of the Docker build context. Built this way (`GCPDeploy=true`) the
project restores the Udap.* libraries from nuget.org, so release the packages a change needs first.

Pushing a tag deploys it through [deploy-examples.yml](../../../.github/workflows/deploy-examples.yml):

```bash
git tag auth-admin/v0.9.40.0 && git push origin auth-admin/v0.9.40.0
```

Configuration comes from the Secret Manager secret `udap_auth_admin_appsettings`, mounted as the file
`/secret/udap_auth_admin_appsettings` and read as one more appsettings file:

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Host=...;Database=...;Username=...;Password=..."
  },
  "AdminAccess": {
    "IapAudience": "/projects/PROJECT_NUMBER/locations/us-west1/services/udap-auth-admin",
    "AllowedEmails": [ "someone@example.com" ]
  }
}
```

One-time setup: create the secret and let the service's service account read it before the first tag. After the
first deploy has created the service, grant `roles/run.invoker` on it to the IAP service agent
(`service-PROJECT_NUMBER@gcp-sa-iap.iam.gserviceaccount.com`) and grant each admin
`roles/iap.httpsResourceAccessor` on it (`gcloud iap web add-iam-policy-binding --resource-type=cloud-run`). The
service is reached at its `run.app` URL. The app fetches Google's IAP keys over the internet, so the subnet needs
the same outbound route (Cloud NAT) the auth server uses.

The deploy workflow cannot sign in through IAP, so it does not call the app. It checks that Cloud Run serves the
new revision (the app refuses to start on a missing connection string or an open access configuration, which fails
the deploy) and, when the repository variable `AUTH_ADMIN_URL` is set, that an anonymous request to that URL is
turned away.
