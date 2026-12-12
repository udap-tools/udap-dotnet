#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityServer.EntityFramework.DbContexts;
using Duende.IdentityServer.EntityFramework.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Microsoft.Extensions.DependencyInjection;

namespace UdapServer.Tests;

/// <summary>
/// Lets dotnet ef build the SQLite contexts the tests use (see <see cref="SeedData"/>), so the test migrations can
/// follow Duende schema changes:
/// <code>
/// dotnet dotnet-ef migrations add &lt;Name&gt; -p _tests/UdapServer.Tests -s _tests/UdapServer.Tests -c ConfigurationDbContext -o Migrations/ConfigurationDb --namespace UdapServer.Tests.Migrations.ConfigurationDb
/// dotnet dotnet-ef migrations add &lt;Name&gt; -p _tests/UdapServer.Tests -s _tests/UdapServer.Tests -c PersistedGrantDbContext -o Migrations/PersistedGrantDb --namespace UdapServer.Tests.Migrations.PersistedGrantDb
/// </code>
/// </summary>
public sealed class DesignTimeConfigurationDbContextFactory : IDesignTimeDbContextFactory<ConfigurationDbContext>
{
    public ConfigurationDbContext CreateDbContext(string[] args)
    {
        var services = new ServiceCollection();
        services.AddConfigurationDbContext(options =>
            options.ConfigureDbContext = db => db.UseSqlite("Data Source=design-time.db",
                sql => sql.MigrationsAssembly(typeof(SeedData).Assembly.FullName)));

        return services.BuildServiceProvider().GetRequiredService<ConfigurationDbContext>();
    }
}

/// <inheritdoc cref="DesignTimeConfigurationDbContextFactory"/>
public sealed class DesignTimePersistedGrantDbContextFactory : IDesignTimeDbContextFactory<PersistedGrantDbContext>
{
    public PersistedGrantDbContext CreateDbContext(string[] args)
    {
        var services = new ServiceCollection();
        services.AddOperationalDbContext(options =>
            options.ConfigureDbContext = db => db.UseSqlite("Data Source=design-time.db",
                sql => sql.MigrationsAssembly(typeof(SeedData).Assembly.FullName)));

        return services.BuildServiceProvider().GetRequiredService<PersistedGrantDbContext>();
    }
}
