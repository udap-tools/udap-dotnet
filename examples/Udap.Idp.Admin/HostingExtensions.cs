#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityServer.EntityFramework.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Serilog;
using Udap.Idp.Admin.Security;
using Udap.Idp.Admin.Services;
using Udap.Idp.Admin.UI;
using Udap.Server.Storage.DbContexts;
using Udap.UI.AspNetIdentity;

namespace Udap.Idp.Admin;

public static class HostingExtensions
{
    /// <summary>
    /// Everything the admin tool needs. Refuses to start without a database or on an access configuration
    /// that would leave the tool open.
    /// </summary>
    /// <param name="builder"></param>
    /// <param name="configureDatabase">
    /// The identity provider's database. Left out, it is PostgreSQL at <c>ConnectionStrings:DefaultConnection</c>,
    /// the same connection string the identity provider runs on.
    /// </param>
    public static WebApplicationBuilder AddIdpAdmin(
        this WebApplicationBuilder builder,
        Action<DbContextOptionsBuilder>? configureDatabase = null)
    {
        if (configureDatabase == null)
        {
            var connectionString = builder.Configuration.GetConnectionString("DefaultConnection");

            if (string.IsNullOrWhiteSpace(connectionString))
            {
                throw new InvalidOperationException("ConnectionStrings:DefaultConnection is not configured.");
            }

            configureDatabase = b => b.UseNpgsql(connectionString);
        }

        builder.Host.UseSerilog((ctx, lc) => lc
            .WriteTo.Console(outputTemplate: "[{Timestamp:HH:mm:ss} {Level}] {SourceContext}{NewLine}{Message:lj}{NewLine}{Exception}{NewLine}")
            .Enrich.FromLogContext()
            .ReadFrom.Configuration(ctx.Configuration));

        builder.AddAdminAccess();

        builder.Services.AddProblemDetails();
        // Only this app's own pages and its UI library's. Udap.UI.AspNetIdentity, referenced for the users'
        // context, brings Udap.UI along, and with it the identity provider's sign-in pages: they must not
        // be served here.
        string?[] ownParts = [typeof(HostingExtensions).Assembly.GetName().Name, typeof(Routes).Assembly.GetName().Name];
        builder.Services.AddRazorPages().ConfigureApplicationPartManager(manager =>
        {
            foreach (var part in manager.ApplicationParts.Where(part => !ownParts.Contains(part.Name)).ToList())
            {
                manager.ApplicationParts.Remove(part);
            }
        });
        builder.Services.AddServerSideBlazor();
        builder.Services.AddCascadingAuthenticationState();

        // The pages are Udap.Idp.Admin.UI's. This host gives them the signed-in name and, below, the data.
        builder.Services.AddIdpAdminUI();
        builder.Services.AddScoped<ICurrentAdmin, CurrentAdmin>();

        builder.Services.AddIdpAdminData(configureDatabase);

        return builder;
    }

    /// <summary>
    /// The three contexts the identity provider keeps its data in, all in one database, and the service the
    /// pages read them through: the UDAP tables and IdentityServer's clients (<see cref="UdapDbContext"/>),
    /// IdentityServer's grants, sessions and keys (<see cref="NpgsqlPersistedGrantDbContext"/>) and the users
    /// (<see cref="UdapIdentityDbContext"/>). Only the contexts: no user manager, no stores.
    /// </summary>
    public static IServiceCollection AddIdpAdminData(
        this IServiceCollection services,
        Action<DbContextOptionsBuilder> configureDatabase)
    {
        services.AddUdapDbContext<UdapDbContext>(options => options.UdapDbContext = configureDatabase);
        services.AddOperationalDbContext<NpgsqlPersistedGrantDbContext>(options => options.ConfigureDbContext = configureDatabase);
        services.AddDbContext<UdapIdentityDbContext>(configureDatabase);

        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<IdpAdminDataService>();
        services.AddSingleton<IIdpAdminData>(provider => provider.GetRequiredService<IdpAdminDataService>());

        return services;
    }

    /// <summary>
    /// Reads the <c>AdminAccess</c> section, refuses to start on a configuration that would leave the tool
    /// open, and makes the admin policy the rule for every endpoint that does not opt out.
    /// The same rule as Udap.Auth.Server.Admin; the Security folder is a copy of that project's.
    /// </summary>
    public static WebApplicationBuilder AddAdminAccess(this WebApplicationBuilder builder)
    {
        var section = builder.Configuration.GetSection(AdminAccessOptions.SectionName);
        var access = section.Get<AdminAccessOptions>() ?? new AdminAccessOptions();
        var errors = access.Validate(builder.Environment.IsDevelopment());

        if (errors.Count > 0)
        {
            throw new InvalidOperationException(
                "The admin tool will not start with this access configuration: " + string.Join(" ", errors));
        }

        if (!access.RequireIap)
        {
            Log.Warning(
                "AdminAccess:RequireIap is off: anyone who can reach this app can read the identity provider's users, sessions and clients.");
        }

        builder.Services.Configure<AdminAccessOptions>(section);
        builder.Services.TryAddSingleton(TimeProvider.System);
        builder.Services.AddHttpClient(HttpIapSigningKeyProvider.HttpClientName,
            client => client.Timeout = TimeSpan.FromSeconds(10));
        builder.Services.AddSingleton<IIapSigningKeyProvider, HttpIapSigningKeyProvider>();

        builder.Services
            .AddAuthentication(IapDefaults.AuthenticationScheme)
            .AddScheme<IapAuthenticationOptions, IapAuthenticationHandler>(
                IapDefaults.AuthenticationScheme,
                options => options.Audience = access.IapAudience);

        var policy = AdminAccessPolicy.Build(access);

        builder.Services.AddAuthorizationBuilder()
            .AddPolicy(AdminAccessPolicy.Name, policy)
            .SetDefaultPolicy(policy)
            .SetFallbackPolicy(policy);

        return builder;
    }

    public static WebApplication ConfigurePipeline(this WebApplication app)
    {
        app.UseSerilogRequestLogging();

        if (app.Environment.IsDevelopment())
        {
            app.UseDeveloperExceptionPage();
        }
        else
        {
            app.UseExceptionHandler("/Error");
            app.UseHsts();
        }

        app.UseStatusCodePages();
        app.UseHttpsRedirection();
        app.UseRouting();

        app.UseAuthentication();
        app.UseAuthorization();

        // After UseAuthorization, so the fallback policy covers the static files too.
        app.UseStaticFiles();

        app.MapVersion();
        app.MapBlazorHub().RequireAuthorization(AdminAccessPolicy.Name);
        app.MapFallbackToPage("/_Host").RequireAuthorization(AdminAccessPolicy.Name);

        return app;
    }
}
