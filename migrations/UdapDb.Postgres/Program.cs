#region (c) 2022-2025 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using Duende.IdentityServer.EntityFramework.Storage;
using Microsoft.EntityFrameworkCore;
using Serilog;
using Udap.Server.Storage.DbContexts;
using Udap.Server.Storage.Options;
using UdapDb;

Log.Logger = new LoggerConfiguration()
    .WriteTo.Console()
    .CreateBootstrapLogger();

Log.Information("Starting up");

var builder = WebApplication.CreateBuilder(args);
// Log.Logger.Information(string.Join(',', args));
// Add services to the container.


var connStrName = Environment.GetEnvironmentVariable("ConnStrName");
var connectionString = builder.Configuration.GetConnectionString(connStrName);

// A database whose migrations history is not in EF's default table (public."__EFMigrationsHistory") names its
// table here, so that "dotnet ef migrations script --idempotent" checks and records migrations in that table.
var historyTable = Environment.GetEnvironmentVariable("MigrationsHistoryTable");
var historySchema = Environment.GetEnvironmentVariable("MigrationsHistorySchema");

void Migrations(Npgsql.EntityFrameworkCore.PostgreSQL.Infrastructure.NpgsqlDbContextOptionsBuilder sql)
{
    sql.MigrationsAssembly(typeof(Program).Assembly.FullName);

    if (!string.IsNullOrWhiteSpace(historyTable))
    {
        sql.MigrationsHistoryTable(historyTable, string.IsNullOrWhiteSpace(historySchema) ? null : historySchema);
    }
}

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(new UdapConfigurationStoreOptions());


builder.Services.AddUdapDbContext(options =>
{
    options.UdapDbContext = db => db
        .UseNpgsql(connStrName, Migrations);
});


builder.Services.AddOperationalDbContext<NpgsqlPersistedGrantDbContext>(options =>
{
    options.ConfigureDbContext = db => db
        .UseNpgsql(connectionString, Migrations);
});

builder.Services.AddConfigurationDbContext<NpgsqlConfigurationDbContext>(options =>
{
    options.ConfigureDbContext = db => db
        .UseNpgsql(connectionString, Migrations);
});


var app = builder.Build();

if (connStrName.Equals("db_identity_provider", StringComparison.OrdinalIgnoreCase))
{
    await SeedDataIdentityProvider.EnsureSeedData(
        connectionString,
        "../../../../../_tests/Udap.PKI.Generator/certstores",
        Log.Logger);
}
if (connStrName.Equals("db_identity_provider2", StringComparison.OrdinalIgnoreCase))
{
    await SeedDataIdentityProvider2.EnsureSeedData(
        connectionString,
        "../../../../../_tests/Udap.PKI.Generator/certstores",
        Log.Logger);
}
else if (connStrName.Equals("DefaultConnection", StringComparison.OrdinalIgnoreCase))
{
    await SeedDataAuthServer.EnsureSeedData(
        connectionString,
        "../../../../../_tests/Udap.PKI.Generator/certstores",
        Log.Logger);
}
else if (connStrName.Equals("gcp_alloydb", StringComparison.OrdinalIgnoreCase))
{
    await Seed_GCP_Auth_Server.EnsureSeedData(
        connectionString,
        "../../../../../_tests/Udap.PKI.Generator/certstores",
        Log.Logger);
}
else if (connStrName.Equals("gcp_alloydb_Idp1", StringComparison.OrdinalIgnoreCase))
{
    await Seed_GCP_Idp1.EnsureSeedData(
        connectionString,
        "../../../../../_tests/Udap.PKI.Generator/certstores",
        Log.Logger);
}
else if (connStrName.Equals("gcp_alloydb_Idp2", StringComparison.OrdinalIgnoreCase))
{
    await Seed_GCP_Idp2.EnsureSeedData(
        connectionString,
        "../../../../../_tests/Udap.PKI.Generator/certstores",
        Log.Logger);
}

// Configure the HTTP request pipeline.

await app.RunAsync(new CancellationTokenSource(500).Token);


namespace UdapDb
{
    public partial class Program { }
}