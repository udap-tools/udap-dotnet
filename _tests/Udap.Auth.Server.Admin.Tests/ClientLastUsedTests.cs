#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityServer.EntityFramework.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Udap.Auth.Server.Admin.UI;
using Udap.Server.Storage.DbContexts;

namespace Udap.Auth.Server.Admin.Tests;

/// <summary>
/// When a registered client was last used: IdentityServer never fills its own last-accessed column, so the
/// newest token grant stored for the client stands in for it.
/// </summary>
public class ClientLastUsedTests
{
    [Fact]
    public async Task AClient_IsLastUsedWhenItsNewestGrantWasStored()
    {
        var created = new DateTime(2026, 11, 1, 8, 0, 0, DateTimeKind.Utc);
        var database = Guid.NewGuid().ToString();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddAuthAdminData(b => b.UseInMemoryDatabase(database));
        await using var provider = services.BuildServiceProvider();

        await using (var scope = provider.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<UdapDbContext>();
            db.Clients.AddRange(
                new Duende.IdentityServer.EntityFramework.Entities.Client { ClientId = "used", ClientName = "Used", Created = created },
                new Duende.IdentityServer.EntityFramework.Entities.Client { ClientId = "idle", ClientName = "Idle", Created = created },
                new Duende.IdentityServer.EntityFramework.Entities.Client { ClientId = "stamped", ClientName = "Stamped", Created = created, LastAccessed = created.AddDays(20) });
            await db.SaveChangesAsync();

            var grants = scope.ServiceProvider.GetRequiredService<NpgsqlPersistedGrantDbContext>();
            grants.PersistedGrants.AddRange(
                new PersistedGrant { Key = "1", Type = "refresh_token", ClientId = "used", CreationTime = created.AddDays(2), Data = "not read" },
                new PersistedGrant { Key = "2", Type = "authorization_code", ClientId = "used", CreationTime = created.AddDays(9), Data = "not read" },
                new PersistedGrant { Key = "3", Type = "refresh_token", ClientId = "stamped", CreationTime = created.AddDays(4), Data = "not read" });
            await grants.SaveChangesAsync();
        }

        var clients = await provider.GetRequiredService<IAuthAdminData>().GetClients();

        clients.Single(client => client.ClientId == "used").LastAccessed.ShouldBe(created.AddDays(9));
        clients.Single(client => client.ClientId == "idle").LastAccessed.ShouldBeNull();
        clients.Single(client => client.ClientId == "stamped").LastAccessed.ShouldBe(created.AddDays(20));
    }
}
