#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityServer.Test;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Udap.UI.AspNetIdentity;

public static class UdapIdentitySeedExtensions
{
    /// <summary>
    /// Creates an Identity user for each test user that is not stored yet, for development and test databases.
    /// The user keeps the test user's subject id as its id, so tokens carry the same <c>sub</c> as before, and
    /// gets the test user's password, claims and external logins. An existing user is left as it is.
    /// </summary>
    /// <returns>The number of users created.</returns>
    public static async Task<int> EnsureTestUsersAsync<TUser>(
        this UserManager<TUser> userManager,
        IEnumerable<TestUser> testUsers)
        where TUser : IdentityUser, new()
    {
        var created = 0;

        foreach (var testUser in testUsers)
        {
            if (await userManager.FindByIdAsync(testUser.SubjectId) != null ||
                await userManager.FindByNameAsync(testUser.Username) != null)
            {
                continue;
            }

            var user = new TUser
            {
                Id = testUser.SubjectId,
                UserName = testUser.Username,
                Email = testUser.Claims.FirstOrDefault(c => c.Type == "email")?.Value,
                EmailConfirmed = true
            };

            // Not CreateAsync(user, password): test passwords such as "bob" would not pass the password rules.
            user.PasswordHash = userManager.PasswordHasher.HashPassword(user, testUser.Password);
            ThrowIfFailed(await userManager.CreateAsync(user), testUser.Username);

            if (testUser.Claims.Count != 0)
            {
                ThrowIfFailed(await userManager.AddClaimsAsync(user, testUser.Claims), testUser.Username);
            }

            if (!string.IsNullOrEmpty(testUser.ProviderName) && !string.IsNullOrEmpty(testUser.ProviderSubjectId))
            {
                ThrowIfFailed(
                    await userManager.AddLoginAsync(
                        user,
                        new UserLoginInfo(testUser.ProviderName, testUser.ProviderSubjectId, testUser.ProviderName)),
                    testUser.Username);
            }

            created++;
        }

        return created;
    }

    /// <summary>
    /// Runs <see cref="EnsureTestUsersAsync{TUser}"/> at startup against the host's <see cref="UdapIdentityDbContext"/>
    /// users, for an example or development server. A failure is logged and does not stop the server: the usual
    /// cause is that the Identity tables have not been created yet, and the server can still serve everything
    /// that needs no user sign-in.
    /// </summary>
    /// <param name="services"></param>
    /// <param name="testUsers"></param>
    /// <param name="createTablesIfMissing">
    /// Creates the Identity tables from the model when they are missing. For a throwaway database such as a
    /// test's SQLite file; a real database gets them from a migration.
    /// </param>
    public static async Task SeedUdapTestUsersAsync(
        this IServiceProvider services,
        IEnumerable<TestUser> testUsers,
        bool createTablesIfMissing = false)
    {
        using var scope = services.CreateScope();
        var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(UdapIdentitySeedExtensions));

        try
        {
            if (createTablesIfMissing)
            {
                await CreateTablesIfMissingAsync(scope.ServiceProvider.GetRequiredService<UdapIdentityDbContext>());
            }

            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser>>();
            var created = await userManager.EnsureTestUsersAsync(testUsers);

            if (created != 0)
            {
                logger.LogInformation("Created {Count} test user(s)", created);
            }
        }
        catch (Exception ex)
        {
            logger.LogError(ex,
                "Could not seed the test users. If the ASP.NET Core Identity tables are missing, apply the IdentityDb migration.");
        }
    }

    private static async Task CreateTablesIfMissingAsync(UdapIdentityDbContext context)
    {
        try
        {
            await context.Users.AnyAsync();
        }
        catch (Exception)
        {
            await context.GetService<IRelationalDatabaseCreator>().CreateTablesAsync();
        }
    }

    private static void ThrowIfFailed(IdentityResult result, string username)
    {
        if (!result.Succeeded)
        {
            throw new InvalidOperationException(
                $"Could not seed test user '{username}': {string.Join("; ", result.Errors.Select(e => e.Description))}");
        }
    }
}
