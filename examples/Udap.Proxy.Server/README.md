# UDAP Proxy Server

Built on dotnet [YARP](https://microsoft.github.io/reverse-proxy/) (Yet Another Reverse Proxy) and ASP.NET Core.

The proxy server sits in front of an existing FHIR server and provides UDAP metadata and SMART on FHIR metadata endpoints. The [Udap.Metadata.Server](https://www.nuget.org/packages/Udap.Metadata.Server) and [Udap.Smart.Metadata](https://www.nuget.org/packages/Udap.Smart.Metadata) packages are used to generate the metadata. YARP routes and clusters are configured in appsettings.

For a TEFCA-specific variant with exchange purpose validation and GCP integration, see [Tefca.Proxy.Server](../Tefca.Proxy.Server/).

## Important Concepts

The proxy has anonymous routes and UDAP secured routes. To access FHIR resources, the client must follow UDAP Dynamic Client Registration and obtain an access token. All other routes are anonymous.

### Bearer Token

In this proxy scenario your FHIR server is secured by some mechanism, most likely a standard bearer access token. The code implements a GCP ADC technique based on a GCP service account. There is also a simple AccessToken technique — set `ReverseProxy:Routes:Metadata:AccessToken` to the name of an environment variable supplying your access token. Or write your own.

### What a Caller Can Send to the FHIR Server

The proxy calls the FHIR server with its own credential, so it forwards only the request headers a FHIR client needs: `Accept`, `Accept-Charset`, `Accept-Encoding`, `Accept-Language`, `Content-Encoding`, `Content-Length`, `Content-Type`, `If-Match`, `If-Modified-Since`, `If-None-Exist`, `If-None-Match`, `Prefer`, `traceparent`, `tracestate`, `User-Agent` and `X-Request-Id`. Every other header is dropped. To forward more, name them in configuration and restart:

```json
"BackendRequest": {
  "AlsoAllowedHeaders": [ "X-Provenance" ]
}
```

`Authorization`, `Cookie`, `DPoP`, `X-HTTP-Method-Override`, `X-Authorization-*` and `X-Consent-*` are never forwarded, even if they are listed there.

Google's system query parameters are removed as well: every name that starts with `$`, and `access_token`, `alt`, `callback`, `fields`, `key`, `oauth_token`, `prettyPrint`, `quotaUser`, `uploadType` and `upload_protocol`. FHIR search parameters pass through.

### Which Patient a Token Is For

The proxy tells the FHIR server which patient a token is for (`X-Authorization-Patient`), and takes it from one place only: the `patient` claim of the validated access token. The authorization server puts it there when the user signs in ([SMART App Launch context](https://hl7.org/fhir/smart-app-launch/scopes-and-launch-context.html)); the client app never chooses it.

A token with a `patient/` scope and no `patient` claim is answered with `403` and is not forwarded: without a patient, the FHIR server could not hold the scope to one person's data.

`Patient/$match` and `Patient/$idi-match` are answered by the proxy itself, with a patient search on the FHIR server. That search carries the same authorization headers, so the FHIR server applies the token's scopes to it too. The request and response bodies hold patient demographics and are never logged.

### Transforms

URLs in FHIR resources (e.g., paging links) must be transformed from backend URLs to proxy-facing URLs.

![Logical Diagram](./docs/udap-proxy-logical.svg)

You will need to configure for your FHIR server. This example does not include an accessible FHIR Server, although it is the FHIR server used by fhirlabs.net and includes all the bits to deploy to a GCP Cloud Run application.
