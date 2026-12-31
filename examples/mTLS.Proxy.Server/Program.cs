#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Google.Apis.Auth.OAuth2;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Certificate;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Tokens;
using mTLS.Proxy.Server;
using Serilog;
using Serilog.Templates;
using Serilog.Templates.Themes;
using Yarp.ReverseProxy.Transforms;
using ZiggyCreatures.Caching.Fusion;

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
builder.Configuration.AddJsonFile("/secret/mtls_proxy_server_appsettings", true, false);

// Add services to the container.
builder.Services.AddControllersWithViews();

builder.Services.AddFusionCache()
    .WithDefaultEntryOptions(new FusionCacheEntryOptions
    {
        Duration = TimeSpan.FromMinutes(10),
        FactorySoftTimeout = TimeSpan.FromMilliseconds(100),
        AllowTimedOutFactoryBackgroundCompletion = true,
        FailSafeMaxDuration = TimeSpan.FromHours(12)
    });

if (builder.Configuration["BehindLoadBalancer"] == null)
{
    builder.Services.AddAuthorizationBuilder()
        .AddPolicy("mTLS_Policy", policy =>
            policy.RequireAuthenticatedUser());

    builder.WebHost.ConfigureKestrel((_, serverOptions) =>
    {
        serverOptions.ConfigureHttpsDefaults(options =>
        {
            options.ServerCertificate = X509CertificateLoader.LoadPkcs12FromFile(
                builder.Configuration["mTLS_Server_Certificate"]!,
                builder.Configuration["mTLS_Server_Certificate_creds"]);
            options.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
        });
    });

    builder.Services.AddSingleton<ICertificateValidator, CertificateValidator>();
    builder.Services.AddAuthentication(CertificateAuthenticationDefaults.AuthenticationScheme)
        .AddCertificate(options =>
        {
            options.ChainTrustValidationMode = X509ChainTrustMode.CustomRootTrust;
            options.CustomTrustStore.Clear();
            options.CustomTrustStore.AddRange(new X509Certificate2Collection()
                { X509CertificateLoader.LoadCertificateFromFile("SureFhirmTLS_Intermediate.cer"), X509CertificateLoader.LoadCertificateFromFile("SureFhirmTLS_CA.cer") });
            options.AllowedCertificateTypes = CertificateTypes.Chained;
            options.RevocationMode = X509RevocationMode.Online;

            options.Events = new CertificateAuthenticationEvents
            {
                OnCertificateValidated = context =>
                {
                    var validationService =
                        context.HttpContext.RequestServices.GetRequiredService<ICertificateValidator>();
                    if (validationService.Validate(context.ClientCertificate))
                    {
                        context.Success();
                    }
                    else
                    {
                        context.Fail("Invalid certificate");
                    }

                    return Task.CompletedTask;
                }
            };
        });
}

// The client certificate decides who may connect. A bearer token is validated apart from it and only tells the FHIR
// store what to limit the request to. Without Jwt:Authority no token can be validated, and each one is refused.
builder.Services.AddAuthentication()
    .AddJwtBearer(options =>
    {
        options.Authority = builder.Configuration["Jwt:Authority"];
        options.RequireHttpsMetadata = bool.Parse(builder.Configuration["Jwt:RequireHttpsMetadata"] ?? "true");

        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateAudience = false
        };
    });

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

                await SetProxyHeaders(context);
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

                    await SetProxyHeaders(context);
                });
            }
        }

        builderContext.AddResponseTransform(async responseContext =>
        {
            //
            // Rewrite resource URLs
            //
            if (responseContext.HttpContext.Request.Path.HasValue &&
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
if (Environment.GetEnvironmentVariable("GCLOUD_PROJECT") != null)
{
    // This code ensures the app correctly recognizes the original request protocol (HTTP/HTTPS) when running behind a proxy in Google Cloud.
    app.Use((ctx, next) =>
    {
        var header = ctx.Request.Headers[ForwardedHeadersDefaults.XForwardedProtoHeaderName].FirstOrDefault();
        if (header != null)
        {
            ctx.Request.Scheme = header;
        }

        return next();
    });
}

app.UseDefaultFiles();
app.UseStaticFiles();

// app.UseHttpsRedirection(); // Cannot enabled this when deployed to GCP.  Always an HTTP port 8080 behind load balancer.

// Write streamlined request completion events, instead of the more verbose ones from the framework.
// To use the default framework request logging instead, remove this line and set the "Microsoft"
// level in appsettings.json to "Information".
app.UseSerilogRequestLogging();

app.UseAuthentication();
app.UseAuthorization();

app.MapReverseProxy();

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

async Task SetProxyHeaders(RequestTransformContext requestTransformContext)
{
    var httpContext = requestTransformContext.HttpContext;

    // No token: the client certificate alone authorized the request, and the store is given no scopes.
    if (StringValues.IsNullOrEmpty(httpContext.Request.Headers.Authorization))
    {
        return;
    }

    // Asked for by name. HttpContext.User is the client certificate, which says nothing about scopes.
    var token = await httpContext.AuthenticateAsync(JwtBearerDefaults.AuthenticationScheme);

    if (!token.Succeeded)
    {
        // Answered 401, which stops YARP from forwarding the request. Forwarding it without the token's scopes
        // would give a caller with an expired token more than the token ever allowed.
        await httpContext.ChallengeAsync(JwtBearerDefaults.AuthenticationScheme);
        return;
    }

    BackendAuthorizationHeaders.TrySetFromToken(requestTransformContext.ProxyRequest, httpContext, token.Principal);
}
