# udap-dotnet migrations for PostgreSQL


Install dotnet ef tools

dotnet tool install --global dotnet-ef

### Deploy Migratons (new or migrated)

Deploy the schema by simple running this project.  Notice the launchSettings.json file has special configurations
for many environments.  So from Visual Studio you can choose the appropriate environment to migrate.

### How to build the the first migration

 - #### ConfigurationDbContext

 ``` dotnet dotnet-ef migrations add ConfigurationDB_Initial  -c NpgsqlConfigurationDbContext -o Migrations/ConfigurationDb   -- --provider=Pgsql ```
 ``` dotnet dotnet-ef migrations script -c NpgsqlConfigurationDbContext -o Migrations/ConfigurationDb.sql ```

 - #### PersistedGrantDbContext

   ``` dotnet dotnet-ef migrations add PersistedGrantDb_Initial  -c NpgsqlPersistedGrantDbContext -o Migrations/PersistedGrantDb   -- --provider=Pgsql ```
   ``` dotnet dotnet-ef migrations script -c NpgsqlPersistedGrantDbContext -o Migrations/PersistedGrantDb.sql ```

- #### UdapDbContext

   ``` dotnet dotnet-ef migrations add UdapDb_Initial  -c UdapDbContext -o Migrations/UdapDb   -- --provider=Pgsql ```
   ``` dotnet dotnet-ef migrations script -c UdapDbContext -o Migrations/UdapDb.sql ```
- 
Add the --verbose flag if troubleshooting.

### How to add a later migration

The same two commands with a new name. `UdapDb_ClientCertificates` (the `udap_client_certificates` table) was added with:

   ``` dotnet dotnet-ef migrations add UdapDb_ClientCertificates  -c UdapDbContext -o Migrations/UdapDb   -- --provider=Pgsql ```
   ``` dotnet dotnet-ef migrations script -c UdapDbContext -o Migrations/UdapDb.sql ```

Neither command connects to a database. `Program.cs` reads the `ConnStrName` environment variable; set it to any name.

### Deployed databases

`.github/workflows/deploy-examples.yml` migrates the deployed authorization server's database before it deploys the
server or the admin tool. It scripts `UdapDbContext` with `--idempotent`, so only the migrations the database does
not list are applied:

   ``` dotnet dotnet-ef migrations script --idempotent -c UdapDbContext -o migrate.sql ```

That database keeps its migrations history in `udap.__migrations_history`, not in EF's default
`public."__EFMigrationsHistory"`. Set the `MigrationsHistoryTable` and `MigrationsHistorySchema` environment
variables to name such a table; `Program.cs` passes them to `MigrationsHistoryTable`. Without them the default table
is used. Do not run `dotnet ef database update` against a database whose history is elsewhere: it would find no
history and try to create every table again.

### Client registration layout

After applying migrations the local development seeders (`SeedData.*`) run `UdapClientRegistrationLayoutMigrator`, which moves clients registered by an
earlier release from the three legacy secrets to client properties, a thumbprint secret and a `udap_client_certificates` row.
A server on an earlier release cannot authenticate a converted client, so run this project against a database only when
every server instance using it is on the release that reads the new layout. The `Seed_GCP_*` seeders for deployed databases do not run it: they are
used before a deploy, and a deployed server converts each client itself when it next authenticates or registers again.
See "Client Storage During Registration" in
`Udap.Server/docs/README.md`.


