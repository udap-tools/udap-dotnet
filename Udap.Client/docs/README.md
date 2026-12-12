# Udap.Client

![UDAP logo](https://avatars.githubusercontent.com/u/77421324?s=48&v=4)

## 📦 Nuget Package: [Udap.Client](https://www.nuget.org/packages?q=udap.client)

## Udap.Config simple dependency injection example configuration

If you chose to load a trust anchor yourself or non at all then registration can be a simple as the following.

```csharp
builder.Services.AddScoped<TrustChainValidator>();
builder.Services.AddHttpClient<IUdapClient, UdapClient>();
```

The Udap.Client returns a ```UdapDiscoveryDocumentResponse``` .  For convenience it contains a IsError property.  If you need to understand why there is an error then you can investigate the ```Error```, ```Exception```, ```ErrorType```, and ```HttpErrorReason``` depending on the reason for the error.  There are also events you can subscribe to to get details about JWT and Certificate chaining errors.  The Problem events come from the ```TrustChainValidator``` and are very useful.  See example below.

```csharp
var udapClient = serviceProvider.GetRequiredService<IUdapClient>();
var loggerFactory = serviceProvider.GetRequiredService<ILoggerFactory>();
var logger = loggerFactory.CreateLogger(typeof(Program));

udapClient.Problem += element => logger.LogWarning(element.Problems
    .Summarize(TrustChainValidator.DefaultProblemFlags));

udapClient.Untrusted += certificate2 => logger.LogWarning("Untrusted: " + certificate2.Subject);
udapClient.TokenError += message => logger.LogWarning("TokenError: " + message);

var response = await udapClient.ValidateResource(options.BaseUrl, trustAnchorStore, community);

if (response.IsError)
{
    logger.LogError(response.HttpErrorReason);
}
else
{
    logger.LogInformation(JsonSerializer.Serialize(
        response, 
        new JsonSerializerOptions{WriteIndented = true})); 
}

```

Experiment with this example code in the [1_UdapClientMetadata CLI Project](../../examples/clients/1_UdapClientMetadata)

Example command line run: ```dotnet run  --baseUrl https://fhirlabs.net/fhir/r4 --trustAnchor "C:\SureFhirLabs_CA.cer" --community udap://ECDSA/```

### Discovering which trust anchor matched

After a successful ```ValidateResource``` call, ```IUdapClient.TrustChainValidationResult``` exposes the outcome of the trust chain validation, including the ```Anchor``` the server's signing certificate actually chained to. This is useful when you pass a store containing anchors from multiple communities and need to know which one was matched — for example, to resolve the community or anchor record in your own data store without re-running validation per anchor.

```csharp
var response = await udapClient.ValidateResource(options.BaseUrl, trustAnchorStore, community);

if (!response.IsError)
{
    var result = udapClient.TrustChainValidationResult; // ChainValidationResult
    var matchedAnchor = result?.MatchedAnchor;          // Udap.Common.Models.Anchor

    logger.LogInformation(
        "Chained to anchor {Thumbprint} in community {Community}",
        matchedAnchor?.Thumbprint, result?.CommunityName);
}
```

```MatchedAnchor``` is resolved by thumbprint against the ```Anchor``` models in the supplied ```ITrustAnchorStore```; it is populated whenever the chain terminates at one of those anchors and is ```null``` if validation failed or no anchor matched. ```CommunityId``` and ```CommunityName``` on the same result carry the matching anchor's community.

 ---

 **NOTE** The above example [trust anchor (download)](https://storage.googleapis.com/crl.fhircerts.net/certs/SureFhirLabs_CA.cer) is used by most communities in the https://fhirlabs.net/fhir/r4 test server.

---

## Udap.Client configuration with a ITrustAnchorStore implementation

Implement the ITrustAnchorStore to load trust anchors from a store.  Below is dependency injection example of a file system store implementation.  Note the CertStore folder in this project with anchors and intermediates folders.  Also take note of the ```appsettings.json``` configuration.  Notice each community has an Anchors and Intermediates collection of file references.  In accompanying example project all communities issue certificates through a sub-certificate authority, yet the configuration only configured one Intermediate.  Why is this?  If the published certificate at the resource ```./well-known/udap``` endpoint contains a AIA extension then the .NET ```X509Chain.Build``` method will follow the URL in the extension.  This is true on Windows and Linux.  Some Certificate Authorities may not follow this practice and you will have to configure for the intermediate certificate.  

---
Note: An anchor must be chosen for each community.  When you receive signed metadata the client will proceed to build a certificate chain from the first x5c header certificate and the anchor as the root certificate.  

---

There is another way for intermediate certificates to be discovered.  That is within the x5c header of the signed metadata.  While the first certificate in the x5c header must be the signing certificate, the rest of the certificates may be the rest of the chain.  But again you must have an anchor deliberately chosen and loaded into the client.  The client will no load and trust an anchor from the x5c header.

<details><summary><a>View Metadata</></summary>

```json
"UdapFileCertStoreManifest": {
  "Communities": [
    {
      "Name": "udap://stage.healthtogo.me/",
      "Anchors": [
        {
          "FilePath": "CertStore/anchors/EMRDirectTestCA.crt"
        }
      ]
    },
    {
      "Name": "udap://fhirlabs.net/",
      "Intermediates": [
        "CertStore/intermediates/SureFhirLabs_Intermediate.cer"
      ],
      "Anchors": [
        {
          "FilePath": "CertStore/anchors/SureFhirLabs_CA.cer"
        }
      ]
    },
    {
      "Name": "udap://expired.fhirlabs.net/",
      "Anchors": [
        {
          "FilePath": "CertStore/anchors/SureFhirLabs_CA.cer"
        }
      ]
    },
    {
      "Name": "udap://revoked.fhirlabs.net/",
      "Anchors": [
        {
          "FilePath": "CertStore/anchors/SureFhirLabs_CA.cer"
        }
      ]
    },
    {
      "Name": "udap://untrusted.fhirlabs.net/",
      "Anchors": [
        {
          "FilePath": "CertStore/anchors/SureFhirLabs_CA.cer"
        }
      ]
    },
    {
      "Name": "udap://Iss.Miss.Match.To.SubjAltName/",
      "Anchors": [
        {
          "FilePath": "CertStore/anchors/SureFhirLabs_CA.cer"
        }
      ]
    },
    {
      "Name": "udap://Iss.Miss.Match.To.BaseUrl//",
      "Anchors": [
        {
          "FilePath": "CertStore/anchors/SureFhirLabs_CA.cer"
        }
      ]
    },
    {
      "Name": "udap://ECDSA/",
      "Anchors": [
        {
          "FilePath": "CertStore/anchors/SureFhirLabs_CA.cer"
        }
      ]
    }
  ]
}
```

</details>
<br/>

```csharp
services.Configure<UdapFileCertStoreManifest>(context.Configuration.GetSection("UdapFileCertStoreManifest"));
services.AddSingleton<ITrustAnchorStore, TrustAnchorFileStore>();
services.AddScoped<TrustChainValidator>();
services.AddHttpClient<IUdapClient, UdapClient>();
```

Experiment with this example code in the [1_UdapClientMetadata CLI Project](../../examples/clients/2_UdapClientMetadata)

## Udap.Client advanced configuration

The TrustChainValidator a couple ways to control it's behavior when validating a chain.  One is the control the ```Problem Flags``` identified in the .NET ```X509ChainStatusFlags``` settings.  The defaults are recommended.  Perhaps you are running some unit tests that do not publish a certificate revocation list.  Then your code might look something like the following where we mask out ```OfflineRevocation``` and ```RevocationStatusUnknown``` flags.

```csharp
services.Configure<UdapFileCertStoreManifest>(context.Configuration.GetSection("UdapFileCertStoreManifest"));
                    
var problemFlags = X509ChainStatusFlags.NotTimeValid |
                    X509ChainStatusFlags.Revoked |
                    X509ChainStatusFlags.NotSignatureValid |
                    X509ChainStatusFlags.InvalidBasicConstraints |
                    X509ChainStatusFlags.CtlNotTimeValid |
                    X509ChainStatusFlags.UntrustedRoot |
                    // X509ChainStatusFlags.OfflineRevocation |
                    X509ChainStatusFlags.CtlNotSignatureValid;
                    // X509ChainStatusFlags.RevocationStatusUnknown;

services.AddSingleton<ITrustAnchorStore, TrustAnchorFileStore>();
services.AddScoped<TrustChainValidator>(sp => new TrustChainValidator(new X509ChainPolicy(), problemFlags, sp.GetService<ILogger<TrustChainValidator>>()));
services.AddHttpClient<IUdapClient, UdapClient>();
```

### Pushed Authorization Requests (PAR)

A server that accepts Pushed Authorization Requests ([RFC 9126](https://www.rfc-editor.org/rfc/rfc9126))
publishes `pushed_authorization_request_endpoint`. After `ValidateResource`, read it from
`udapClient.UdapServerMetadata.PushedAuthorizationRequestEndpoint`. It is null when the server has none.

The client only trusts the endpoint when it is a claim in the server's `signed_metadata`. A value that
appears only in the unsigned metadata is dropped, with a warning in the log.

Build the request with `PushedAuthorizationRequestBuilder` (Udap.Model) and send it with
`IUdapClient.PushAuthorizationRequest`:

```csharp
var parRequest = PushedAuthorizationRequestBuilder
    .Create(clientId, parEndpoint, clientCertificate)
    .WithScope("openid user/*.read")
    .WithRedirectUri(redirectUri)
    .WithState(state)
    .WithCodeChallenge(codeChallenge)                 // PKCE, S256
    .WithExtension(UdapConstants.UdapAuthorizationExtensions.Hl7B2B, b2bExtension)
    .Build();                                         // RS256 by default

var parResponse = await udapClient.PushAuthorizationRequest(parRequest);

if (parResponse.IsError)
{
    // Refused by the server, or never sent. parResponse.Error says which.
}

// Send the browser to the authorization endpoint with only these two parameters.
var authorizeUrl = $"{authorizationEndpoint}?client_id={clientId}&request_uri={Uri.EscapeDataString(parResponse.RequestUri!)}";
```

- `PushAuthorizationRequest` only posts to the endpoint the server signed. If the request's address is not
  exactly the `pushed_authorization_request_endpoint` from the validated metadata, or `ValidateResource` has
  not succeeded, nothing is sent: the response has `IsError` set and the `TokenError` event is raised. A
  refusal from the server raises `TokenError` too.
- The client authenticates at the PAR endpoint as it does at the token endpoint. Authorization Extension
  Objects go in this request's client assertion, not in the later token request.
- The assertion's `aud` defaults to the PAR endpoint. `WithAudience` changes it; a server also accepts its
  token endpoint or its base URL.
- The `request_uri` is short lived and single use. Build the token request afterwards with
  `AccessTokenRequestForAuthorizationCodeBuilder` as usual: it gets a new client assertion with no
  extension objects.

This follows a draft UDAP profile of PAR, so expect changes.

### TLS 1.3 only

`RequireTls13()` restricts a client to TLS 1.3; servers that can't negotiate it are refused. It is opt-in: without it the operating system's defaults apply.

```csharp
services.AddUdapClient().RequireTls13();
```

Call it after any `ConfigurePrimaryHttpMessageHandler(() => ...)` that replaces the primary handler. It works on any `IHttpClientBuilder`, so other clients that carry UDAP traffic (token, registration, FHIR) can use it too.

It sets the protocol version only. The key exchange, including a hybrid post-quantum group such as `X25519MLKEM768`, is chosen by the platform's TLS library, and .NET has no API to require one. On Linux, restrict the groups with an OpenSSL configuration named by `OPENSSL_CONF` (ML-KEM needs OpenSSL 3.5 or later, for example the `aspnet:10.0-alpine` image):

```ini
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
MinProtocol = TLSv1.3
Groups = X25519MLKEM768
```

OpenSSL before 3.5 ignores the unknown group and falls back to classical key exchange without an error, so check `System.Security.Cryptography.MLKem.IsSupported` at startup when you depend on it.

## Udap.Client Dynamic Client Registration with a ICertificateStore implementation

### Example projects

- [Udap.Config simple dependency injection](../../examples/clients/1_UdapClientMetadata/README.md)
- [Udap.Client configuration with a ITrustAnchorStore implementation](../../examples/clients/2_UdapClientMetadata/README.md)
