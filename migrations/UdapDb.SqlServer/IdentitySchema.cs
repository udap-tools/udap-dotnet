#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Udap.UI.AspNetIdentity;

namespace UdapDb;

/// <summary>
/// The ASP.NET Core Identity tables (Migrations/IdentityDb), which hold the users of the example servers.
/// </summary>
public static class IdentitySchema
{
    public static DbContextOptions<UdapIdentityDbContext> Options(string connectionString)
    {
        return new DbContextOptionsBuilder<UdapIdentityDbContext>()
            .UseSqlServer(connectionString, sql => sql.MigrationsAssembly(typeof(Program).Assembly.FullName))
            .Options;
    }

    public static async Task MigrateAsync(string connectionString)
    {
        await using var context = new UdapIdentityDbContext(Options(connectionString));
        await context.Database.MigrateAsync();
    }
}

/// <summary>
/// Lets <c>dotnet ef migrations add ... --context UdapIdentityDbContext</c> build the context without starting
/// the seeder. No connection is opened to add a migration or to script one.
/// </summary>
public class UdapIdentityDbContextFactory : IDesignTimeDbContextFactory<UdapIdentityDbContext>
{
    public UdapIdentityDbContext CreateDbContext(string[] args)
    {
        return new UdapIdentityDbContext(IdentitySchema.Options("Server=localhost;Database=design-time"));
    }
}