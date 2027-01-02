#region (c) 2023-2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using AspNetCoreRateLimit;
using Duende.IdentityServer;
using Duende.IdentityServer.EntityFramework.DbContexts;
using Duende.IdentityServer.EntityFramework.Stores;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using Serilog;
using Udap.Client.Configuration;
using Udap.Common;
using Udap.Common.Certificates;
using Udap.Model;
using ZiggyCreatures.Caching.Fusion;
using Udap.Server.Configuration;
using Udap.Server.Security.Authentication.TieredOAuth;
using Udap.Server.Storage.DbContexts;
using Udap.Tefca.Model;
using Udap.Tefca.Server;
using Udap.UI;
using Udap.UI.AspNetIdentity;
using Udap.UI.Pages.Account.Login;

namespace Udap.Auth.Server;

internal static class HostingExtensions
{
    public static WebApplication ConfigureServices(this WebApplicationBuilder builder)
    {
        // if (! int.TryParse(Environment.GetEnvironmentVariable("ASPNETCORE_HTTPS_PORT"), out int sslPort))
        // {
        //     sslPort = 5002;
        // }


        // TODO: Maybe build a .ProtectKeysWithCertificate extension method for use on GCP to grab the cert from the secret manager.
        // otherwise the keys are not protected.  This is more of an ASP.NET GCP hosted concern and not a UDAP concern. 
        // Yes, I would like to revisit this. 
        // https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/configuration/overview?view=aspnetcore-6.0#protectkeyswith
        builder.Services.AddDataProtection()
            .PersistKeysToDbContext<UdapDbContext>();
        

        var provider = builder.Configuration.GetValue("provider", "Pgsql");

        var connectionString = builder.Configuration.GetConnectionString("DefaultConnection");
        Log.Logger.Debug($"ConnectionString:: {connectionString}");

        builder.Services.AddHttpLogging(o =>
        {
            o.ResponseHeaders.Add(ForwardedHeadersDefaults.XForwardedProtoHeaderName);
        });

        builder.Services.AddOptions();
        builder.Services.AddMemoryCache();
        builder.Services.Configure<IpRateLimitOptions>(builder.Configuration.GetSection("IpRateLimiting"));
        builder.Services.AddInMemoryRateLimiting();
        builder.Services.AddHttpContextAccessor();
        builder.Services.AddRazorPages();

        // SecuredControls Auth: this server's own sign-in, consent, sign-out and error pages (Pages/) call the
        // Udap.UI interaction services. The library's developer pages (grants, diagnostics...) still render.
        // An app that asks this server to sign the user out, and registered where to come back to
        // (post_logout_redirect_uris), gets the browser back without a further click.
        builder.Services.AddUdapUI(options => options.Logout.AutomaticRedirectAfterSignOut = true);

        // The users sign in against ASP.NET Core Identity, kept in the same database (AspNetUsers...).
        // TestUsers seeds the two demo users at startup; see ConfigurePipeline.
        builder.Services.AddUdapAspNetIdentity(b =>
            _ = provider switch
            {
                "Sqlite" => b.UseSqlite(connectionString),
                "SqlServer" => b.UseSqlServer(connectionString),
                "Pgsql" => b.UseNpgsql(connectionString),
                _ => throw new Exception($"Unsupported provider: {provider}")
            },
            identity =>
            {
                // Length over composition rules (NIST SP 800-63B). The test users' short passwords are seeded as
                // hashes and are not checked against this.
                identity.Password.RequiredLength = 12;
                identity.Password.RequireDigit = false;
                identity.Password.RequireLowercase = false;
                identity.Password.RequireUppercase = false;
                identity.Password.RequireNonAlphanumeric = false;
                identity.Password.RequiredUniqueChars = 4;
            })
            // People create their own accounts (Pages/UdapAccount/Register, ConfirmEmail, ForgotPassword,
            // ResetPassword) when the server can send email ("Smtp" section) or runs in development, where the
            // emails are written to the log. "Accounts:AllowSignUp" overrides either way.
            .AddUdapAccounts(options =>
            {
                options.ServerName = "SecuredControls";
                options.PublicOrigin = builder.Configuration["Accounts:PublicOrigin"];
                options.AllowSignUp = builder.Configuration.GetValue(
                    "Accounts:AllowSignUp",
                    builder.Environment.IsDevelopment() || !string.IsNullOrWhiteSpace(builder.Configuration["Smtp:Host"]));
            })
            .AddUdapSmtpEmail(builder.Configuration.GetSection("Smtp"))
            // The second step of signing in: an authenticator app, passkeys, recovery codes
            // (Pages/UdapAccount/SecondStep and Security). Every account with a password must have one, unless
            // "AccountSecurity:Required" is false. The test users are left out: their passwords are public, so
            // one tester setting up an authenticator would lock the others out. "AccountSecurity:ExemptTestUsers"
            // false asks them too, to try the pages on a developer's own machine.
            .AddUdapAccountSecurity(options =>
            {
                options.Required = builder.Configuration.GetValue("AccountSecurity:Required", true);
                options.Issuer = "SecuredControls";

                if (builder.Configuration.GetValue("AccountSecurity:ExemptTestUsers", true))
                {
                    foreach (var testUser in TestUsers.Users)
                    {
                        options.ExemptSubjects.Add(testUser.SubjectId);
                    }
                }
            });

        // Login page helper: one sign-in row per test user (alice, bob) so testers need not remember credentials.
        builder.Services.AddLoginTestAccounts(TestUsers.Users);

        
        
        builder.Services.Configure<UdapClientOptions>(builder.Configuration.GetSection("UdapClientOptions"));

        builder.Services.AddUdapCertificateCache()
            .WithDefaultEntryOptions(new FusionCacheEntryOptions
            {
                Duration = TimeSpan.FromHours(12),
                FailSafeMaxDuration = TimeSpan.FromHours(48)
            });

        builder.Services.AddUdapServer(
                options =>
                {
                    builder.Configuration.GetSection("ServerSettings").Bind(options);
                },
                // udapClientOptions =>
                // {
                //     var appSettings = builder.Configuration.GetOption<UdapClientOptions>("UdapClientOptions");
                //     udapClientOptions.ClientName = "Udap.Auth.SecuredControls";
                //     udapClientOptions.Contacts = new HashSet<string>
                //         { "mailto:Joseph.Shook@Surescripts.com", "mailto:JoeShook@gmail.com" };
                //     udapClientOptions.Headers = appSettings.Headers;
                // },
                storeOptionAction: options =>
                    _ = provider switch
                    {
                        "Sqlite" => options.UdapDbContext = b =>
                            b.UseSqlite(connectionString,
                                dbOpts => dbOpts.MigrationsAssembly(typeof(Program).Assembly.FullName)),

                        "SqlServer" => options.UdapDbContext = b =>
                            b.UseSqlServer(connectionString,
                                dbOpts => dbOpts.MigrationsAssembly(typeof(Program).Assembly.FullName)),

                        "Pgsql" => options.UdapDbContext = b =>
                            b.UseNpgsql(connectionString,
                                dbOpts => dbOpts.MigrationsAssembly(typeof(Program).Assembly.FullName)),

                        _ => throw new Exception($"Unsupported provider: {provider}")
                    })
            .AddUdapResponseGenerators()
            .AddSmartV2Expander();

        builder.Services.AddUdapSsraaValidation(options =>
        {
            options.Communities.Add("udap://fhirlabs.net");
        });

        // TEFCA communities get the SSRAA protocol rules (PKCE S256, state, https redirect URIs, exact URI
        // comparison) from ServerSettings.SsraaVersion (V3_0 by default), which applies to every community. The TEFCA communities
        // are deliberately not listed in AddUdapSsraaValidation above: the first registered validator
        // that applies to a community supplies its purpose_of_use rules, and the HL7 v3 codes would
        // reject the TEFCA Exchange Purpose codes.
        builder.Services.AddUdapTefcaExtensions();
        builder.Services.AddUdapTefcaValidation(options =>
        {
            options.Communities.Add("tefca://test-community");
            options.Communities.Add("urn:oid:2.16.840.1.113883.3.7204.1.5");
            options.RequireBasicAppCertification = true;
        });

        builder.Services.Configure<UdapFileCertStoreManifest>(builder.Configuration.GetSection(Constants.UdapFileCertStoreManifestSectionName));


        var identityServer = builder.Services.AddIdentityServer(options =>
            {
                // https://docs.duendesoftware.com/identityserver/v6/fundamentals/resources/api_scopes#authorization-based-on-scopes
                options.EmitStaticAudienceClaim = true;
                options.UserInteraction.LoginUrl = "/udapaccount/login";
                options.UserInteraction.LogoutUrl = "/udapaccount/logout";
                // options.KeyManagement.Enabled = false;
                options.InputLengthRestrictions.Scope = 7000;
                // Pushed Authorization Requests (RFC 9126): a request_uri lives for 60 seconds, as in the
                // "UDAP JWT-Based Pushed Authorization Requests" working paper. PAR stays optional for clients.
                options.PushedAuthorization.Lifetime = 60;
                
            });
            // .AddSigningCredential(new X509Certificate2("./CertStore/issued/fhirLabsApiClientLocalhostCert.pfx", "udap-test"), UdapConstants.SupportedAlgorithm.RS256)
            // .AddSigningCredential(new X509Certificate2("./CertStore/issued/fhirLabsApiClientLocalhostCert.pfx", "udap-test"), UdapConstants.SupportedAlgorithm.RS384)

            if (provider == "Pgsql")
            {
                identityServer
                    .AddConfigurationStore<NpgsqlConfigurationDbContext>(options =>
                        options.ConfigureDbContext = b =>
                            b.UseNpgsql(connectionString,
                                dbOpts => dbOpts.MigrationsAssembly(typeof(Program).Assembly.FullName))
                    )
                    .AddOperationalStore<NpgsqlPersistedGrantDbContext>(options =>
                        options.ConfigureDbContext = b =>
                            b.UseNpgsql(connectionString,
                                dbOpts => dbOpts.MigrationsAssembly(typeof(Program).Assembly.FullName))
                    );
            }
            else
            {
                identityServer
                    .AddConfigurationStore<ConfigurationDbContext>(options =>
                        _ = provider switch
                        {
                            "Sqlite" => options.ConfigureDbContext = b =>
                                b.UseSqlite(connectionString,
                                    dbOpts => dbOpts.MigrationsAssembly(typeof(Program).Assembly.FullName)),

                            "SqlServer" => options.ConfigureDbContext = b =>
                                b.UseSqlServer(connectionString,
                                    dbOpts => dbOpts.MigrationsAssembly(typeof(Program).Assembly.FullName)),

                            _ => throw new Exception($"Unsupported provider: {provider}")
                        })
                    .AddOperationalStore<PersistedGrantDbContext>(options =>
                        _ = provider switch
                        {
                            "Sqlite" => options.ConfigureDbContext = b =>
                                b.UseSqlite(connectionString,
                                    dbOpts => dbOpts.MigrationsAssembly(typeof(Program).Assembly.FullName)),

                            "SqlServer" => options.ConfigureDbContext = b =>
                                b.UseSqlServer(connectionString,
                                    dbOpts => dbOpts.MigrationsAssembly(typeof(Program).Assembly.FullName)),

                            _ => throw new Exception($"Unsupported provider: {provider}")
                        });
            }

            identityServer
                .AddResourceStore<ResourceStore>()
                .AddClientStore<ClientStore>();
                // .AddIdentityProviderStore<UdapIdentityProviderStore>();  // last to register wins. Uhg!

        //
        // Don't cache in this example project.  It can hide bugs such as the dynamic UDAP Tiered OAuth Provider
        // options properties as the OIDC handshake bounces from machine to machine.  When caching is enabled
        // TieredOAuthOptions are retained even after the redirect.  This works until you are scaled up.  
        // So best to not cache so we can catch logic errors in integration testing.
        //
        // .AddInMemoryCaching()
        // .AddIdentityProviderStoreCache<UdapIdentityProviderStore>();   // last to register wins. Uhg!


        builder.Services.AddAuthentication()
            .AddTieredOAuth(options =>
            {
                options.SignInScheme = IdentityServerConstants.ExternalCookieAuthenticationScheme;
            });

        builder.Services.AddSingleton<IRateLimitConfiguration, CloudLoadBalancerRateLimitConfiguration>();

        //
        // You don't need this unless you are down with OTEL
        //
        builder.Services.AddOpenTelemetry()
            .WithTracing(traceBuilder =>
            {
                traceBuilder
                    .AddSource(IdentityServerConstants.Tracing.Basic)
                    .AddSource(IdentityServerConstants.Tracing.Cache)
                    .AddSource(IdentityServerConstants.Tracing.Services)
                    .AddSource(IdentityServerConstants.Tracing.Stores)
                    .AddSource(IdentityServerConstants.Tracing.Validation)

                    .SetResourceBuilder(
                        ResourceBuilder.CreateDefault()
                            .AddService("Udap.Idp.Main"))

                    //.SetSampler(new AlwaysOnSampler())
                    .AddHttpClientInstrumentation()
                    .AddAspNetCoreInstrumentation()
                    .AddSqlClientInstrumentation()
                    // .AddConsoleExporter();
                    .AddOtlpExporter(otlpOptions =>
                    {
                        otlpOptions.Endpoint = new Uri("http://localhost:4317");
                    });
            });

        
        // builder.Services.AddHttpLogging(options =>
        // {
        //     options.LoggingFields = HttpLoggingFields.All;
        // });


        var app = builder.Build();

        var serverSettings = app.Services.GetRequiredService<ServerSettings>();
        Log.Information("--- UDAP ServerSettings ---");
        Log.Information("  SsraaVersion:                      {SsraaVersion} ({SsraaVersionInt})",
            serverSettings.SsraaVersion, (int)serverSettings.SsraaVersion);
        Log.Information("  RequirePkce:                        {RequirePkce}", serverSettings.RequirePkce);
        Log.Information("  ForceStateParamOnAuthorizationCode: {ForceState}", serverSettings.ForceStateParamOnAuthorizationCode);
        Log.Information("  EffectiveRequirePkce:               {EffectiveRequirePkce}", serverSettings.EffectiveRequirePkce);
        Log.Information("  EffectiveForceState:                {EffectiveForceState}", serverSettings.EffectiveForceState);
        Log.Information("  LogoRequired:                       {LogoRequired}", serverSettings.LogoRequired);
        Log.Information("  DefaultSystemScopes:                {DefaultSystemScopes}", serverSettings.DefaultSystemScopes);
        Log.Information("  DefaultUserScopes:                  {DefaultUserScopes}", serverSettings.DefaultUserScopes);
        Log.Information("  RequireConsent:                     {RequireConsent}", serverSettings.RequireConsent);
        Log.Information("  RegistrationJtiRequired:            {RegistrationJtiRequired}", serverSettings.RegistrationJtiRequired);
        Log.Information("  TieredIdp:                          {TieredIdp}", serverSettings.TieredIdp);
        Log.Information("--- End UDAP ServerSettings ---");

        return app;
    }

    public static WebApplication ConfigurePipeline(this WebApplication app, string[] args)
    {
        // app.Use(async (context, next) =>
        // {
        //     if (context.Request.Path.Value != null &&
        //         context.Request.Path.Value.Contains("connect/authorize"))
        //     {
        //         var requestParams = context.Request.Query;
        //
        //         if (requestParams.Any())
        //         {
        //             if (requestParams.TryGetValue("idp", out var idp))
        //             {
        //                 context.Request.Path = "/Account/Login";
        //             }
        //         }
        //     }
        //     await next();
        // });

        if (Environment.GetEnvironmentVariable("GCLOUD_PROJECT") != null)
        {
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
        
        app.UseHttpLogging();

        if (!args.Any(a => a.Contains("skipRateLimiting")))
        {
            app.UseIpRateLimiting();
        }

        if (!app.Environment.IsDevelopment())
        {
            app.UseHsts();
        }

        app.UseSerilogRequestLogging();

        if (app.Environment.IsDevelopment())
        {
            app.UseDeveloperExceptionPage();
        }

        // uncomment if you want to add a UI
        app.UseStaticFiles();
        app.UseRouting();

        app.UseUdapServer();
        app.UseIdentityServer();


        // uncomment if you want to add a UI
        app.UseAuthorization();
        app.MapRazorPages().RequireAuthorization();
        app.MapVersion();

        app.Services.SeedUdapTestUsersAsync(TestUsers.Users, createTablesIfMissing: app.Configuration.GetValue("provider", "Pgsql") == "Sqlite").GetAwaiter().GetResult();
        app.Services.SeedPatientLinksAsync(app.Configuration).GetAwaiter().GetResult();

        return app;
    }
}