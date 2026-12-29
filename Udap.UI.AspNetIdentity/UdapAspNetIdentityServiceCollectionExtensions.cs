#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityServer.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Configuration;
using Udap.UI.AspNetIdentity.Accounts;
using Udap.UI.AspNetIdentity.Security;
using Udap.UI.Services;

namespace Udap.UI.AspNetIdentity;

public static class UdapAspNetIdentityServiceCollectionExtensions
{
    /// <summary>
    /// Signs Udap.UI users in against ASP.NET Core Identity, stored in <see cref="UdapIdentityDbContext"/>.
    /// Replaces the <see cref="IUdapUserStore"/> and IdentityServer's <see cref="IProfileService"/>, so call it
    /// instead of <c>AddTestUsers</c>. It can be called before or after <c>AddUdapUI</c> and
    /// <c>AddIdentityServer</c>.
    /// </summary>
    /// <param name="services"></param>
    /// <param name="configureDbContext">The database provider and connection, for example <c>b => b.UseNpgsql(...)</c>.</param>
    /// <param name="configureIdentity">Password, lockout and user rules.</param>
    public static IdentityBuilder AddUdapAspNetIdentity(
        this IServiceCollection services,
        Action<DbContextOptionsBuilder> configureDbContext,
        Action<IdentityOptions>? configureIdentity = null)
    {
        services.AddDbContext<UdapIdentityDbContext>(configureDbContext);

        // UdapIdentityDbContext has Identity's version 3 schema, which adds the passkey table.
        services.Configure<IdentityOptions>(options => options.Stores.SchemaVersion = IdentitySchemaVersions.Version3);

        return services.AddUdapAspNetIdentity<IdentityUser, UdapIdentityDbContext>(configureIdentity);
    }

    /// <summary>
    /// The same as <see cref="AddUdapAspNetIdentity(IServiceCollection,Action{DbContextOptionsBuilder},Action{IdentityOptions})"/>
    /// for a host with its own user type and context. The host registers <typeparamref name="TContext"/> itself.
    /// </summary>
    /// <remarks>
    /// Only Identity's user and password services are added (<c>AddIdentityCore</c>). Identity's own cookies and
    /// sign-in manager are not: Udap.UI issues the IdentityServer session cookie.
    /// </remarks>
    public static IdentityBuilder AddUdapAspNetIdentity<TUser, TContext>(
        this IServiceCollection services,
        Action<IdentityOptions>? configureIdentity = null)
        where TUser : IdentityUser, new()
        where TContext : DbContext
    {
        var builder = services
            .AddIdentityCore<TUser>(options => configureIdentity?.Invoke(options))
            .AddEntityFrameworkStores<TContext>();

        services.RemoveAll<IUdapUserStore>();
        services.AddScoped<IUdapUserStore, AspNetIdentityUdapUserStore<TUser>>();

        services.RemoveAll<IProfileService>();
        services.AddScoped<IProfileService, UdapUserProfileService>();

        return builder;
    }

    /// <summary>
    /// Adds sign-up, email confirmation and password reset (<see cref="IUdapAccountService"/>). An account
    /// cannot sign in until its email address is confirmed. Emails go to the registered
    /// <see cref="IUdapEmailSender"/>; without one they are written to the log, which suits a developer's machine
    /// only. Call <see cref="AddUdapSmtpEmail"/> to send them. The host supplies the pages.
    /// </summary>
    /// <remarks>
    /// Existing users whose <c>EmailConfirmed</c> is false can no longer sign in with a password; test users
    /// seeded by this package are stored as confirmed.
    /// </remarks>
    public static IdentityBuilder AddUdapAccounts(this IdentityBuilder builder, Action<UdapAccountOptions>? configure = null)
    {
        var services = builder.Services;

        services.AddOptions<UdapAccountOptions>();
        if (configure != null)
        {
            services.Configure(configure);
        }

        services.Configure<IdentityOptions>(options => options.SignIn.RequireConfirmedEmail = true);

        // The confirmation and reset links carry Identity's Data Protection tokens.
        services.AddDataProtection();
        builder.AddDefaultTokenProviders();

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<UdapEmailBudget>();
        services.TryAddSingleton<UdapEmailOutbox>();
        services.AddHostedService(sp => sp.GetRequiredService<UdapEmailOutbox>());
        services.TryAddScoped<IUdapEmailSender, LoggingEmailSender>();
        services.TryAddScoped(
            typeof(IUdapAccountService),
            typeof(UdapAccountService<>).MakeGenericType(builder.UserType));

        return builder;
    }

    /// <summary>
    /// Sends the account emails through the SMTP server described by <paramref name="configuration"/>
    /// (<see cref="UdapSmtpOptions"/>), when it names a host and a From address. Otherwise nothing changes.
    /// </summary>
    public static IdentityBuilder AddUdapSmtpEmail(this IdentityBuilder builder, IConfiguration configuration)
    {
        builder.Services.Configure<UdapSmtpOptions>(configuration);

        if (configuration.Get<UdapSmtpOptions>()?.IsConfigured == true)
        {
            builder.Services.RemoveAll<IUdapEmailSender>();
            builder.Services.AddScoped<IUdapEmailSender, SmtpEmailSender>();
        }

        return builder;
    }

    /// <summary>
    /// Adds the second step of signing in: an authenticator app (one-time codes, set up from a QR code),
    /// passkeys and recovery codes. After a correct password, a user who has a second step is sent to
    /// <see cref="UdapAccountSecurityOptions.SecondStepPath"/>, and gets a session only once it is given.
    /// The host supplies the pages; they call <see cref="IUdapAccountSecurityService"/>.
    /// </summary>
    /// <remarks>
    /// Passkeys need Identity's version 3 schema (<c>AspNetUserPasskeys</c>). <see cref="UdapIdentityDbContext"/>
    /// has it; a host with its own context sets <c>options.Stores.SchemaVersion</c> itself. The challenge of a
    /// passkey request and the pending sign-in are protected with ASP.NET Core Data Protection, so servers that
    /// run more than one instance must share its keys.
    /// </remarks>
    public static IdentityBuilder AddUdapAccountSecurity(this IdentityBuilder builder, Action<UdapAccountSecurityOptions>? configure = null)
    {
        var services = builder.Services;

        services.AddOptions<UdapAccountSecurityOptions>();
        if (configure != null)
        {
            services.Configure(configure);
        }

        services.Configure<IdentityOptions>(options => options.Stores.SchemaVersion = IdentitySchemaVersions.Version3);

        // Identity's own check compares the browser's Origin header with the origin inside the signed answer.
        // Pages served with "Referrer-Policy: no-referrer", as Udap.UI's are, post with "Origin: null", so that
        // check always fails. What must hold is that the signed origin is this server and no other site was
        // involved, and that is checked here.
        services.AddOptions<IdentityPasskeyOptions>()
            .Configure<IOptionsMonitor<UdapAccountSecurityOptions>>((passkeys, security) =>
                passkeys.ValidateOrigin ??= context =>
                {
                    var allowed = security.CurrentValue.PasskeyOrigins;
                    var request = context.HttpContext.Request;

                    return ValueTask.FromResult(
                        !context.CrossOrigin &&
                        (allowed.Count != 0
                            ? allowed.Contains(context.Origin)
                            : string.Equals(context.Origin, $"{request.Scheme}://{request.Host}", StringComparison.OrdinalIgnoreCase)));
                });

        services.AddDataProtection();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddScoped(
            typeof(IPasskeyHandler<>).MakeGenericType(builder.UserType),
            typeof(PasskeyHandler<>).MakeGenericType(builder.UserType));
        services.TryAddScoped(
            typeof(IUdapAccountSecurityService),
            typeof(UdapAccountSecurityService<>).MakeGenericType(builder.UserType));
        services.TryAddScoped<IUdapSecondStepGate, UdapSecondStepGate>();

        // The cookie between the password and the second step. It is not a session.
        services.AddAuthentication().AddCookie(UdapPendingSignIn.Scheme);
        services.AddOptions<CookieAuthenticationOptions>(UdapPendingSignIn.Scheme)
            .Configure<IOptions<UdapAccountSecurityOptions>>((cookie, security) =>
            {
                cookie.Cookie.Name = "udap.secondstep";
                cookie.Cookie.HttpOnly = true;
                cookie.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                cookie.Cookie.SameSite = SameSiteMode.Lax;
                cookie.Cookie.IsEssential = true;
                cookie.ExpireTimeSpan = security.Value.PendingLifetime;
                cookie.SlidingExpiration = false;
            });

        return builder;
    }
}
