#region (c) 2022-2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityServer.EntityFramework.DbContexts;
using Duende.IdentityServer.EntityFramework.Entities;
using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Udap.Server.Extensions;
using Udap.Server.Storage.Entities;
using Udap.Server.Storage.Extensions;
using Udap.Server.Storage.Options;

namespace Udap.Server.Storage.DbContexts;

public interface IUdapDbAdminContext : IDisposable
{
    DbSet<Duende.IdentityServer.EntityFramework.Entities.Client> Clients { get; set; }
    DbSet<Anchor> Anchors { get; set; }
    DbSet<Intermediate> IntermediateCertificates { get; set; }
    DbSet<Community> Communities { get; set; }
    DbSet<Certification> Certifications { get; set; }
    DbSet<TieredClient> TieredClients { get; set; }

    /// <summary>
    /// The certificates registered clients have used: one row per certificate, history kept.
    /// The default implementation, for a context written before this member existed, is the context's
    /// <see cref="DbContext.Set{TEntity}()"/>; such a context still has to map <see cref="ClientCertificate"/>
    /// (<c>ConfigureUdapContext</c> does).
    /// </summary>
    DbSet<ClientCertificate> ClientCertificates
    {
        get => this is DbContext context
            ? context.Set<ClientCertificate>()
            : throw new NotSupportedException($"{GetType().Name} does not provide {nameof(ClientCertificates)}.");
        set => throw new NotSupportedException($"{GetType().Name} does not provide {nameof(ClientCertificates)}.");
    }

    /// <summary>
    /// Saves the changes.
    /// </summary>
    /// <returns></returns>
    /// <summary>
    /// The identity services whose ID tokens are accepted (udap-user-id-token). Implemented by default over
    /// <see cref="DbContext.Set{TEntity}()"/>, so contexts written before it was added keep compiling.
    /// </summary>
    DbSet<UserIdTokenIssuer> UserIdTokenIssuers
    {
        get => this is DbContext context
            ? context.Set<UserIdTokenIssuer>()
            : throw new NotSupportedException($"{GetType().Name} does not provide {nameof(UserIdTokenIssuers)}.");
        set => throw new NotSupportedException($"{GetType().Name} does not provide {nameof(UserIdTokenIssuers)}.");
    }

    Task<int> SaveChangesAsync(CancellationToken cancellationToken = default);
}

public interface IUdapDbContext : IDisposable
{
    DbSet<Duende.IdentityServer.EntityFramework.Entities.Client> Clients { get; set; }
    DbSet<Anchor> Anchors { get; set; }
    DbSet<Intermediate> IntermediateCertificates { get; set; }
    DbSet<Community> Communities { get; set; }
    DbSet<Certification> Certifications { get; set; }
    DbSet<TieredClient> TieredClients { get; set; }

    /// <summary>
    /// The identity services whose ID tokens are accepted (udap-user-id-token). Implemented by default over
    /// <see cref="DbContext.Set{TEntity}()"/>, so contexts written before it was added keep compiling.
    /// </summary>
    DbSet<UserIdTokenIssuer> UserIdTokenIssuers
    {
        get => this is DbContext context
            ? context.Set<UserIdTokenIssuer>()
            : throw new NotSupportedException($"{GetType().Name} does not provide {nameof(UserIdTokenIssuers)}.");
        set => throw new NotSupportedException($"{GetType().Name} does not provide {nameof(UserIdTokenIssuers)}.");
    }
}

public class UdapDbContext : UdapDbContext<UdapDbContext>
{
    public UdapDbContext(DbContextOptions<UdapDbContext> options)
        : base(options)
    {
    }

    public UdapDbContext(DbContextOptions<UdapDbContext> options, bool migrateClientTables = false) 
        : base(options, migrateClientTables)
    {
    }
}

public class UdapDbContext<TContext> : DbContext, IUdapDbAdminContext, IUdapDbContext, IDataProtectionKeyContext
    where TContext : DbContext, IUdapDbAdminContext, IUdapDbContext
{
    private readonly bool _migrateClientTables;

    /// <summary>
    /// The udap store options.
    /// Overrides ConfigurationStoreOptions.
    /// </summary>
    public UdapConfigurationStoreOptions? UdapStoreOptions { get; set; }


    public DbSet<Anchor> Anchors { get; set; } = null!;
    public DbSet<Intermediate> IntermediateCertificates { get; set; } = null!;

    public DbSet<Duende.IdentityServer.EntityFramework.Entities.Client> Clients { get; set; } = null!;
    public DbSet<Community> Communities { get; set; } = null!;
    public DbSet<Certification> Certifications { get; set; } = null!;
    public DbSet<TieredClient> TieredClients { get; set; } = null!;
    public DbSet<ClientCertificate> ClientCertificates { get; set; } = null!;
    public DbSet<UserIdTokenIssuer> UserIdTokenIssuers { get; set; } = null!;
    public DbSet<DataProtectionKey> DataProtectionKeys { get; set; } = null!;

    public UdapDbContext(DbContextOptions<TContext> options, bool migrateClientTables = false) : base(options)
    {
        _migrateClientTables = migrateClientTables;
        UdapStoreOptions = this.GetService<UdapConfigurationStoreOptions>();
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        if (UdapStoreOptions is null)
        {
            UdapStoreOptions = this.GetService<UdapConfigurationStoreOptions>();

            if (UdapStoreOptions is null)
            {
                throw new ArgumentNullException(nameof(UdapStoreOptions), "UdapConfigurationStoreOptions must be configured in the DI system.");
            }
        }
        modelBuilder.ConfigureUdapContext(UdapStoreOptions);

        //
        // Need these mappings to correct things like the table names
        //
        // modelBuilder.ConfigureClientContext(UdapStoreOptions);
        // modelBuilder.ConfigureResourcesContext(UdapStoreOptions);
        // modelBuilder.ConfigureIdentityProviderContext(UdapStoreOptions);

        //
        // Reference to DbSet<Client> builds the schema of all Clients table related entities.  
        // Do not want to own the ConfigurationDbContext from Identity Server, so exclude them
        // from EF migration.
        //

        if (!_migrateClientTables)
        {
            modelBuilder.Entity<Duende.IdentityServer.EntityFramework.Entities.Client>().ToTable("Clients", t => t.ExcludeFromMigrations());
            modelBuilder.Entity<ClientClaim>().ToTable("ClientClaims", t => t.ExcludeFromMigrations());
            modelBuilder.Entity<ClientCorsOrigin>().ToTable("ClientCorsOrigins", t => t.ExcludeFromMigrations());
            modelBuilder.Entity<ClientGrantType>().ToTable("ClientGrantTypes", t => t.ExcludeFromMigrations());
            modelBuilder.Entity<ClientIdPRestriction>().ToTable("ClientIdPRestrictions", t => t.ExcludeFromMigrations());
            modelBuilder.Entity<ClientPostLogoutRedirectUri>().ToTable("ClientPostLogoutRedirectUris", t => t.ExcludeFromMigrations());
            modelBuilder.Entity<ClientProperty>().ToTable("ClientProperties", t => t.ExcludeFromMigrations());
            modelBuilder.Entity<ClientRedirectUri>().ToTable("ClientRedirectUris", t => t.ExcludeFromMigrations());
            modelBuilder.Entity<ClientSecret>().ToTable("ClientSecrets", t => t.ExcludeFromMigrations());
            modelBuilder.Entity<ClientScope>().ToTable("ClientScopes", t => t.ExcludeFromMigrations());
        }
        else
        {
            modelBuilder.Entity<Duende.IdentityServer.EntityFramework.Entities.Client>().ToTable("Clients");
            modelBuilder.Entity<ClientClaim>().ToTable("ClientClaims");
            modelBuilder.Entity<ClientCorsOrigin>().ToTable("ClientCorsOrigins");
            modelBuilder.Entity<ClientGrantType>().ToTable("ClientGrantTypes");
            modelBuilder.Entity<ClientIdPRestriction>().ToTable("ClientIdPRestrictions");
            modelBuilder.Entity<ClientPostLogoutRedirectUri>().ToTable("ClientPostLogoutRedirectUris");
            modelBuilder.Entity<ClientProperty>().ToTable("ClientProperties");
            modelBuilder.Entity<ClientRedirectUri>().ToTable("ClientRedirectUris");
            modelBuilder.Entity<ClientSecret>().ToTable("ClientSecrets");
            modelBuilder.Entity<ClientScope>().ToTable("ClientScopes");
        }


        base.OnModelCreating(modelBuilder);

        if (Database.ProviderName == "Npgsql.EntityFrameworkCore.PostgreSQL")
        {
            var schema = UdapStoreOptions?.DefaultSchema?.Trim() ?? "udap";
            modelBuilder.HasDefaultSchema(schema);

            foreach (var entity in modelBuilder.Model.GetEntityTypes())
            {
                // Replace table names
                entity.SetTableName(entity.GetTableName()?.ToSnakeCase());

                // Replace column names            
                foreach (var property in entity.GetProperties())
                {
                    property.SetColumnName(property.GetColumnName().ToSnakeCase());
                }

                foreach (var key in entity.GetKeys())
                {
                    key.SetName(key.GetName()?.ToSnakeCase());
                }

                foreach (var key in entity.GetForeignKeys())
                {
                    key.SetConstraintName(key.GetConstraintName()?.ToSnakeCase());
                }

                foreach (var index in entity.GetIndexes())
                {
                    index.SetDatabaseName(index.GetDatabaseName()?.ToSnakeCase());
                }
            }
        }
    }

}

/// <summary>
/// Override naming conventions of the base ConfigurationDbContext during OnModelCreating
/// </summary>
public class NpgsqlConfigurationDbContext : ConfigurationDbContext<NpgsqlConfigurationDbContext>
{
    private readonly UdapConfigurationStoreOptions? _storeOptions;

    public NpgsqlConfigurationDbContext(
        DbContextOptions<NpgsqlConfigurationDbContext> options,
        UdapConfigurationStoreOptions? storeOptions = null)
        : base(options)
    {
        _storeOptions = storeOptions;
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // Use schema from storeOptions, or fallback
        var schema = _storeOptions?.DefaultSchema ?? "udap";
        modelBuilder.HasDefaultSchema(schema);

        foreach (var entity in modelBuilder.Model.GetEntityTypes())
        {
            entity.SetTableName(entity.GetTableName()?.ToSnakeCase());
            foreach (var property in entity.GetProperties())
            {
                property.SetColumnName(property.GetColumnName().ToSnakeCase());
            }

            foreach (var key in entity.GetKeys())
            {
                key.SetName(key.GetName()?.ToSnakeCase());
            }

            foreach (var key in entity.GetForeignKeys())
            {
                key.SetConstraintName(key.GetConstraintName()?.ToSnakeCase());
            }

            foreach (var index in entity.GetIndexes())
            {
                index.SetDatabaseName(index.GetDatabaseName()?.ToSnakeCase());
            }
        }
    }
}

/// <summary>
/// Override naming conventions of the base PersistedGrantDbContext during OnModelCreating
/// </summary>
public class NpgsqlPersistedGrantDbContext : PersistedGrantDbContext<NpgsqlPersistedGrantDbContext>
{
    private readonly UdapConfigurationStoreOptions? _storeOptions;

    public NpgsqlPersistedGrantDbContext(
        DbContextOptions<NpgsqlPersistedGrantDbContext> options,
        UdapConfigurationStoreOptions? storeOptions = null)
        : base(options)
    {
        _storeOptions = storeOptions;
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // Use schema from storeOptions, or fallback
        var schema = _storeOptions?.DefaultSchema ?? "udap";
        modelBuilder.HasDefaultSchema(schema);

        foreach (var entity in modelBuilder.Model.GetEntityTypes())
        {
            entity.SetTableName(entity.GetTableName()?.ToSnakeCase());
            foreach (var property in entity.GetProperties())
            {
                property.SetColumnName(property.GetColumnName().ToSnakeCase());
            }

            foreach (var key in entity.GetKeys())
            {
                key.SetName(key.GetName()?.ToSnakeCase());
            }

            foreach (var key in entity.GetForeignKeys())
            {
                key.SetConstraintName(key.GetConstraintName()?.ToSnakeCase());
            }

            foreach (var index in entity.GetIndexes())
            {
                index.SetDatabaseName(index.GetDatabaseName()?.ToSnakeCase());
            }
        }
    }
}
