#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Udap.UI.AspNetIdentity;

/// <summary>
/// The ASP.NET Core Identity tables (users, their claims and external logins, roles) for a server that signs users
/// in through Udap.UI. It has Identity's version 3 schema, which adds the table for passkeys
/// (<c>AspNetUserPasskeys</c>), and <see cref="IdentityUser"/>; a host that needs its
/// own user type or context uses <see cref="UdapAspNetIdentityServiceCollectionExtensions.AddUdapAspNetIdentity{TUser,TContext}"/>.
/// </summary>
public class UdapIdentityDbContext : IdentityDbContext<IdentityUser>
{
    public UdapIdentityDbContext(DbContextOptions<UdapIdentityDbContext> options) : base(options)
    {
    }

    // Identity reads its schema version from the IdentityOptions of the application's services, and from
    // nowhere else. A context built without them (a design-time factory making a migration, a tool applying
    // one) gets these, so the tables are the same there as when the server runs.
    private static readonly IServiceProvider SchemaServices = new ServiceCollection()
        .Configure<IdentityOptions>(options => options.Stores.SchemaVersion = IdentitySchemaVersions.Version3)
        .BuildServiceProvider();

    /// <inheritdoc />
    protected override void OnConfiguring(DbContextOptionsBuilder optionsBuilder)
    {
        if (optionsBuilder.Options.FindExtension<CoreOptionsExtension>()?.ApplicationServiceProvider == null)
        {
            optionsBuilder.UseApplicationServiceProvider(SchemaServices);
        }

        base.OnConfiguring(optionsBuilder);
    }
}
