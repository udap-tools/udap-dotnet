#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Authorization;
using System.Net.Http.Headers;
using System.Text;
using Google.Apis.Auth.OAuth2;
using Hl7.Fhir.Model;
using Hl7.Fhir.Serialization;
using Duende.IdentityModel;
using Microsoft.IdentityModel.Tokens;
using Serilog;
using Serilog.Templates;
using Serilog.Templates.Themes;
using Tefca.Proxy.Server;
using Udap.Common;
using Udap.Smart.Model;
using Yarp.ReverseProxy.Transforms;
using ZiggyCreatures.Caching.Fusion;

Log.Logger = new LoggerConfiguration()
    .WriteTo.Console()
    .CreateBootstrapLogger();

Log.Information("Starting up");

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSerilog((services, lc) => lc
    .ReadFrom.Configuration(builder.Configuration)
    .ReadFrom.Services(services)
    .Enrich.FromLogContext()
    .WriteTo.Console(new ExpressionTemplate(
        // Include trace and span ids when present.
        "[{@t:HH:mm:ss} {@l:u3}{#if @tr is not null} ({substring(@tr,0,4)}:{substring(@sp,0,4)}){#end}] {@m}\n{@x}",
        theme: TemplateTheme.Code)));

// Mount Cloud Secrets
builder.Configuration.AddJsonFile("/secret/tefcaproxyserverappsettings", true, false);
builder.Configuration.AddJsonFile("/secret/udap.tefca.metadata.options.json", true, false);

// Add services to the container.
builder.Services.AddControllersWithViews();

builder.Services.Configure<SmartMetadata>(builder.Configuration.GetRequiredSection("SmartMetadata"));
builder.Services.Configure<UdapFileCertStoreManifest>(builder.Configuration.GetSection(Constants.UdapFileCertStoreManifestSectionName));

builder.Services.AddSmartMetadata();
builder.Services.AddUdapMetadataServer(builder.Configuration);
builder.Services.AddFusionCache()
    .WithDefaultEntryOptions(new FusionCacheEntryOptions
    {
        Duration = TimeSpan.FromMinutes(10),
        FactorySoftTimeout = TimeSpan.FromMilliseconds(100),
        AllowTimedOutFactoryBackgroundCompletion = true,
        FailSafeMaxDuration = TimeSpan.FromHours(12)
    });

builder.Services.AddAuthentication(OidcConstants.AuthenticationSchemes.AuthorizationHeaderBearer)

    .AddJwtBearer(OidcConstants.AuthenticationSchemes.AuthorizationHeaderBearer, options =>
    {
        options.Authority = builder.Configuration["Jwt:Authority"];
        options.RequireHttpsMetadata = bool.Parse(builder.Configuration["Jwt:RequireHttpsMetadata"] ?? "true");

        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateAudience = false
        };
    });

builder.Services.AddAuthorizationBuilder()
    .AddPolicy("udapPolicy", policy =>
        policy.RequireAuthenticatedUser());

builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .ConfigureHttpClient((_, handler) =>
    {
        // this is required to decompress automatically.  *******   troubleshooting only   *******
        handler.AutomaticDecompression = System.Net.DecompressionMethods.All;
    })
    .AddTransforms(builderContext =>
    {
        // Every route, before any transform that sets a header.
        BackendRequestFilter.AddTo(builderContext, builder.Configuration);

        // Conditionally add a transform for routes that require auth.
        if (builderContext.Route.Metadata != null &&
            (builderContext.Route.Metadata.ContainsKey("GCPKeyResolve") || builderContext.Route.Metadata.ContainsKey("AccessToken")))
        {
            builderContext.AddRequestTransform(async context =>
            {
                var resolveAccessToken = await ResolveAccessToken(builderContext.Route.Metadata);
                context.ProxyRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", resolveAccessToken);
                
                SetProxyHeaders(context);
            });
        }

        // Use the default credentials.  Primary usage: running in Cloud Run under a specific service account
        if (builderContext.Route.Metadata != null && (builderContext.Route.Metadata.TryGetValue("ADC", out string? adc)))
        {
            if (adc.Equals("True", StringComparison.OrdinalIgnoreCase))
            {
                builderContext.AddRequestTransform(async context =>
                {
                    var googleCredentials = GoogleCredential.GetApplicationDefault();
                    string accessToken = await googleCredentials.UnderlyingCredential.GetAccessTokenForRequestAsync();
                    context.ProxyRequest.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

                    SetProxyHeaders(context);
                });
            }
        }

        builderContext.AddResponseTransform(async responseContext =>
        {
            if (responseContext.HttpContext.Request.Path == "/fhir/r4/metadata")
            {
                responseContext.SuppressResponseBody = true;
                var cache = responseContext.HttpContext.RequestServices.GetRequiredService<IFusionCache>();
                var bytes = await cache.GetOrSetAsync("metadata", _ => GetFhirMetadata(responseContext, builder));
                
                // Change Content-Length to match the modified body, or remove it.
                responseContext.HttpContext.Response.ContentLength = bytes?.Length;
                
                // Response headers are copied before transforms are invoked, update any needed headers on the HttpContext.Response.
                await responseContext.HttpContext.Response.Body.WriteAsync(bytes);
            }

            //
            // Rewrite resource URLs
            //
            else if (responseContext.HttpContext.Request.Path.HasValue && 
                     responseContext.HttpContext.Request.Path.Value.StartsWith("/fhir/r4/", StringComparison.OrdinalIgnoreCase))
            {
                responseContext.SuppressResponseBody = true;
                var stream = await responseContext.ProxyResponse!.Content.ReadAsStreamAsync();

                Console.WriteLine($"RESPONSE CODE: {responseContext.ProxyResponse.StatusCode}");
                
                
                using var reader = new StreamReader(stream);
                // TODO: size limits, timeouts
                var body = await reader.ReadToEndAsync();

                var finalBytes = Encoding.UTF8.GetBytes(body.Replace($"\"url\": \"{builder.Configuration["FhirUrlProxy:Back"]}",
                    $"\"url\": \"{builder.Configuration["FhirUrlProxy:Front"]}"));
                responseContext.HttpContext.Response.ContentLength = finalBytes.Length;
                
                await responseContext.HttpContext.Response.Body.WriteAsync(finalBytes);
            }
        });
    });

var app = builder.Build();

// Configure the HTTP request pipeline.

app.UseDefaultFiles();
app.UseStaticFiles();

// Write streamlined request completion events, instead of the more verbose ones from the framework.
// To use the default framework request logging instead, remove this line and set the "Microsoft"
// level in appsettings.json to "Information".
app.UseSerilogRequestLogging();

app.UseUdapMetadataServer();

app.UseAuthentication();
app.UseAuthorization();

app.MapReverseProxy();

app.UseSmartMetadata("fhir/r4");

app.Run();


async Task<string?> ResolveAccessToken(IReadOnlyDictionary<string, string> metadata)
{
    try
    {
        if (metadata.ContainsKey("AccessToken"))
        {
            // You could pass AccessToken as an environment variable
            return builder.Configuration.GetValue<string>(metadata["AccessToken"]);
        }

        var routeAuthorizationPolicy = metadata["GCPKeyResolve"];

        var path = builder.Configuration.GetValue<string>(routeAuthorizationPolicy);

        if (string.IsNullOrWhiteSpace(path))
        {
            throw new InvalidOperationException(
                $"The route metadata '{routeAuthorizationPolicy}' must be set to a valid path.");
        }

        var credentials = new ServiceAccountCredentialCache();
        return await credentials.GetAccessTokenAsync(path, "https://www.googleapis.com/auth/cloud-healthcare");
    }
    catch (Exception ex)
    {
        Console.WriteLine(ex); //todo: Logger

        return string.Empty;
    }

}


async Task<byte[]?> GetFhirMetadata(ResponseTransformContext responseTransformContext,
    WebApplicationBuilder webApplicationBuilder)
{
    var stream = responseTransformContext.ProxyResponse?.Content != null
        ? await responseTransformContext.ProxyResponse.Content.ReadAsStreamAsync()
        : Stream.Null;

    using var reader = new StreamReader(stream);
    var body = await reader.ReadToEndAsync();

    if (!string.IsNullOrEmpty(body))
    {
        // Recoverable matches the Firely 5 FhirJsonParser: the backend's CapabilityStatement is not
        // validated (Strict, the Firely 6 default, rejects e.g. a missing required element). If it still
        // cannot be parsed, return it unchanged instead of failing the request.
        CapabilityStatement capStatement;
        try
        {
            capStatement = new FhirJsonDeserializer(new DeserializerSettings().UsingMode(DeserializationMode.Recoverable))
                .Deserialize<CapabilityStatement>(body);
        }
        catch (Exception ex)
        {
            responseTransformContext.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>()
                .CreateLogger("FhirMetadata")
                .LogError(ex, "Could not parse the backend CapabilityStatement; returning it unchanged");
            return Encoding.UTF8.GetBytes(body);
        }

        // A Google Cloud FHIR store reports its store name as the CapabilityStatement id,
        // but a FHIR id allows only A-Z, a-z, 0-9, '-' and '.' (1-64 characters).
        capStatement.Id = ToFhirId(capStatement.Id);

        var securityComponent = new CapabilityStatement.SecurityComponent();

        securityComponent.Service.Add(
            new CodeableConcept("http://fhir.udap.org/CodeSystem/capability-rest-security-service",
                "UDAP",
                "OAuth2 using UDAP profile (see http://www.udap.org)"));

        //
        // https://build.fhir.org/ig/HL7/fhir-extensions/StructureDefinition-oauth-uris.html
        //
        var oauthUrlExtensions = new Extension();
        var securityExtension = new Extension("http://fhir-registry.smarthealthit.org/StructureDefinition/oauth-uris", oauthUrlExtensions);
        securityExtension.Extension.Add(new Extension() { Url = "token", Value = new FhirUri(webApplicationBuilder.Configuration["Jwt:Token"]) });
        securityExtension.Extension.Add(new Extension() { Url = "authorize", Value = new FhirUri(webApplicationBuilder.Configuration["Jwt:Authorize"]) });
        securityExtension.Extension.Add(new Extension() { Url = "register", Value = new FhirUri(webApplicationBuilder.Configuration["Jwt:Register"]) });
        securityExtension.Extension.Add(new Extension() { Url = "manage", Value = new FhirUri(webApplicationBuilder.Configuration["Jwt:Manage"]) });
        securityComponent.Extension.Add(securityExtension);
        capStatement.Rest.First().Security = securityComponent;

        body = new FhirJsonSerializer().SerializeToString(capStatement);
        var bytes = Encoding.UTF8.GetBytes(body);
        
        return bytes;
    }

    return null;
}

void SetProxyHeaders(RequestTransformContext requestTransformContext)
{
    // The validated principal, never the raw Authorization header: routes without a policy also reach this
    // code, with a token that failed validation.
    var principal = requestTransformContext.HttpContext.User;

    if (principal.Identity is not { IsAuthenticated: true })
    {
        return;
    }

    // The patient comes from the validated token alone. The authorization server chose it when the user
    // signed in; a patient the caller names in a header never gets this far.
    if (BackendAuthorizationHeaders.TrySet(
            requestTransformContext.ProxyRequest,
            principal.FindAll("scope").Select(c => c.Value),
            principal.FindFirst("iss")?.Value,
            principal.FindFirst("patient")?.Value))
    {
        return;
    }

    // A route anyone may call (the capability statement) is not refused over a token it never asked for.
    // It goes on with the token's scopes and no patient, as before.
    if (requestTransformContext.HttpContext.GetEndpoint()?.Metadata.GetMetadata<IAuthorizeData>() == null)
    {
        BackendAuthorizationHeaders.Set(
            requestTransformContext.ProxyRequest,
            principal.FindAll("scope").Select(c => c.Value),
            principal.FindFirst("iss")?.Value);
        return;
    }

    // A response set by a request transform stops YARP from forwarding the request.
    var response = requestTransformContext.HttpContext.Response;
    response.StatusCode = StatusCodes.Status403Forbidden;
    response.Headers.WWWAuthenticate =
        "Bearer error=\"insufficient_scope\", error_description=\"The access token has a patient scope and names no patient\"";
}

// A valid FHIR id: characters other than A-Z, a-z, 0-9, '-' and '.' become '-', at most 64 characters.
static string? ToFhirId(string? id)
{
    if (string.IsNullOrEmpty(id))
    {
        return id;
    }

    var valid = new string(id.Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' ? c : '-').ToArray());

    return valid.Length > 64 ? valid[..64] : valid;
}