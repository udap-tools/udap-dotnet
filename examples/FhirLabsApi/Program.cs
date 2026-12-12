#region (c) 2022 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using FhirLabsApi;
using FhirLabsApi.Fhir;
using Duende.IdentityModel;
using Microsoft.IdentityModel.Tokens;
using Serilog;
using Udap.Common;
using Udap.Common.Certificates;
using Udap.Metadata.Server.Security;
using Udap.Smart.Model;
using Constants = Udap.Common.Constants;

var builder = WebApplication.CreateBuilder(args);
builder.Configuration.AddUserSecrets<Program>(optional: true);  // I want user secrets even in release mode.

builder.Host.UseSerilog((ctx, lc) => lc
    .WriteTo.Console(outputTemplate: "[{Timestamp:HH:mm:ss} {Level}] {SourceContext}{NewLine}{Message:lj}{NewLine}{Exception}{NewLine}")
    .Enrich.FromLogContext()
    .ReadFrom.Configuration(ctx.Configuration));

// Add services to the container.

builder.Configuration.AddJsonFile("/secret/fhirlabs_appsettings", true, false);

var settings = builder.Configuration.GetOption<ServerSettings>("ServerSettings");

if (string.IsNullOrEmpty(settings.ServerBaseDirectory))
{
    Log.Error("ServerSettings.ServerBaseDirectory is missing.");
    throw new Exception("ServerSettings.ServerBaseDirectory is missing.");
}

// File-system FHIR store; keeps the brianpos DemoFileSystemFhirServer file layout.
builder.Services.AddSingleton(new FileSystemFhirStore(settings.ServerBaseDirectory));
builder.Services.AddRouting(options => options.ConstraintMap[FhirResourceTypeRouteConstraint.Name] = typeof(FhirResourceTypeRouteConstraint));
builder.Services.AddControllers();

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


builder.Services.Configure<UdapFileCertStoreManifest>(builder.Configuration.GetSection(Constants.UdapFileCertStoreManifestSectionName));

builder.Services
    .AddUdapMetadataServer(builder.Configuration);


#if NET8_0_OR_GREATER
builder.AddSmartMetadata();
#else
builder.Services.Configure<SmartMetadata>(builder.Configuration.GetRequiredSection("SmartMetadata"));
builder.Services.AddSmartMetadata();
#endif




// From Hl7.Fhir.WebApi (brian)
// builder.Services.AddTransient<FhirSmartAppLaunchConfiguration>(options =>
// {
//     var result = new FhirSmartAppLaunchConfiguration();
//     var authBaseAddress = $"{builder.Configuration["Jwt:Authority"].EnsureEndsWith("/")}connect/";
//     result.authorization_endpoint = $"{authBaseAddress}authorize";
//     result.token_endpoint = $"{authBaseAddress}token";
//
//     result.introspection_endpoint = $"{authBaseAddress}introspect";
//     result.revocation_endpoint = $"{authBaseAddress}revocation";
//     result.token_endpoint_auth_methods_supported = new string[] { "client_secret_basic", "client_secret_post" };
//     result.scopes_supported = new string[] { "openid", "profile", "launch", "patient/*.*", "user/*.*", "system/*.*", "offline_access" };
//     result.response_types_supported = new string[] { "code", "code id_token", "id_token", "refresh_token" };
//     result.capabilities = new string[] { "launch-ehr", "launch-standalone", "client-public", "client-confidential-symmetric" };
//     result.code_challenge_methods_supported = new[] { "S256" };
//
//     return result;
// });


var app = builder.Build();

// Configure the HTTP request pipeline.

app.UseSerilogRequestLogging();

app.UsePathBase(new PathString("/fhir/r4"));
app.UseUdapMetadataServer();

app.UseRouting();

app.UseAuthentication();
app.UseSecurityEventLogging();
app.UseAuthorization();

app.Use(async (context, next) =>
{
    if (!context.Request.PathBase.HasValue)
    {
        if (context.Request.Path.HasValue && context.Request.Path.Value == "/")
        {
            context.Response.Redirect("/fhir/r4");
            await context.Response.CompleteAsync();
            return;
        }

        if (context.Request.Path.HasValue && context.Request.Path.Value == "/metadata")
        {
            context.Response.Redirect("/fhir/r4/metadata");
            await context.Response.CompleteAsync();
            return;
        }

        context.Response.StatusCode = (int)HttpStatusCode.NotFound;
        await context.Response.CompleteAsync();
        return;
    }
    await next.Invoke();
});

app.UseHttpsRedirection();

//
// Diagram to decide where cors middleware should be applied.
// https://docs.microsoft.com/en-us/aspnet/core/fundamentals/middleware/?view=aspnetcore-6.0#middleware-order
//
app.UseCors();

app.UseSmartMetadata();

// From Hl7.Fhir.WebApi(brian)
//app.MapFhirSmartAppLaunchController();


app.MapControllers()
    .RequireAuthorization();

app.Run();

//
// Accessible to unit tests
//
namespace FhirLabsApi
{
    // ReSharper disable once ClassNeverInstantiated.Global: Used for UnitTests
    public partial class Program { }
}
