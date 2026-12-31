/*
 Copyright (c) 2022-2026 Joseph Shook. All rights reserved.
 Authors:
    Joseph Shook   Joseph.Shook@Surescripts.com

 See LICENSE in the project root for license information.
*/

using Duende.IdentityServer.EntityFramework.Storage;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using Serilog;
using Udap.Auth.Server.Admin.Security;
using Udap.Auth.Server.Admin.Services;
using Udap.Auth.Server.Admin.Services.DataBase;
using Udap.Auth.Server.Admin.UI;
using Udap.Server.Storage.DbContexts;
using Udap.Server.Storage.Entities;
using Udap.UI.AspNetIdentity;

namespace Udap.Auth.Server.Admin;

public static class HostingExtensions
{
    public static WebApplication ConfigureServices(this WebApplicationBuilder builder)
    {
        var connectionString = builder.Configuration.GetConnectionString("DefaultConnection");

        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException("ConnectionStrings:DefaultConnection is not configured.");
        }

        builder.AddAdminAccess();

        builder.Services.AddProblemDetails();
        builder.Services.AddRazorPages();
        builder.Services.AddServerSideBlazor();
        builder.Services.AddCascadingAuthenticationState();

        builder.Services.AddAuthAdminData(b => b.UseNpgsql(connectionString));

        // The pages are Udap.Auth.Server.Admin.UI's. This host gives them the signed-in name and, above, the data.
        builder.Services.AddAuthAdminUI();
        builder.Services.AddScoped<ICurrentAdmin, CurrentAdmin>();

        return builder.Build();
    }

    /// <summary>
    /// What answers the pages' <see cref="IAuthAdminData"/> from the authorization server's database.
    /// </summary>
    public static IServiceCollection AddAuthAdminData(this IServiceCollection services, Action<DbContextOptionsBuilder> configureDatabase)
    {
        services.AddUdapDbContext<UdapDbContext>(options =>
        {
            options.UdapDbContext = configureDatabase;
        });
        // Only read, for when a client last had a token grant stored.
        services.AddOperationalDbContext<NpgsqlPersistedGrantDbContext>(options => options.ConfigureDbContext = configureDatabase);
        // The users and their claims, for the patient record a user is tied to. Only the context: no user
        // manager, no stores.
        services.AddDbContext<UdapIdentityDbContext>(configureDatabase);

        services.AddScoped<ICommunityService, CommunityService>();
        services.AddScoped<IAnchorService, AnchorService>();
        services.AddScoped<IIntermediateCertificateService, IntermediateCertificateService>();
        services.AddScoped<IUdapAdminCommunityValidator, UdapAdminCommunityValidator>();
        services.AddScoped<IUdapCertificateValidator<Anchor>, UdapAdminAnchorValidator>();
        services.AddScoped<IUdapCertificateValidator<Intermediate>, UdapAdminRootCertificateValidator>();
        services.AddSingleton<AdminDataService>();
        services.AddSingleton<IAuthAdminData>(provider => provider.GetRequiredService<AdminDataService>());
        services.AddHttpClient(IdentityServiceKeyReader.HttpClientName, client => client.Timeout = TimeSpan.FromSeconds(10));
        services.AddSingleton<IdentityServiceKeyReader>();

        return services;
    }

    /// <summary>
    /// Reads the <c>AdminAccess</c> section, refuses to start on a configuration that would leave the tool
    /// open, and makes the admin policy the rule for every endpoint that does not opt out.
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
                "AdminAccess:RequireIap is off: anyone who can reach this app can change the auth server's trust anchors.");
        }

        builder.Services.Configure<AdminAccessOptions>(section);
        builder.Services.AddSingleton(TimeProvider.System);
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
            // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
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
