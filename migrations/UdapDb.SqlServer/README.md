# udap-dotnet

### udap-dotnet migrations.

Run buildSchema.bat to regenerate migrations.  It will place migrations in Udap/Server folder

buildSchema.bat starts over with a single initial migration, which a database that already has the earlier migrations
cannot apply. To add a migration and keep the history, as `UdapDb_ClientCertificates` (the `UdapClientCertificates` table) was:

   ```dotnet dotnet-ef migrations add UdapDb_ClientCertificates  -c UdapDbContext -o Udap/Server/Migrations/SqlServer/UdapDb  --namespace=Udap.Server.Migrations.SqlServer.UdapDb -- --provider=SqlServer```
   ```dotnet dotnet-ef migrations script -c UdapDbContext -o Udap/Server/Migrations/SqlServer/udapSqlServerDb.sql```

Neither command connects to a database. `Program.cs` reads the `ConnStrName` environment variable; set it to any name.

After applying migrations the local development seeders (`SeedData.*`) run `UdapClientRegistrationLayoutMigrator`, which moves clients registered by an
earlier release from the three legacy secrets to client properties, a thumbprint secret and a `UdapClientCertificates` row.
A server on an earlier release cannot authenticate a converted client, so run this project against a database only when
every server instance using it is on the release that reads the new layout. The `Seed_GCP_*` seeders for deployed databases do not run it: they are
used before a deploy, and a deployed server converts each client itself when it next authenticates or registers again.
See "Client Storage During Registration" in
`Udap.Server/docs/README.md`.

Note: Identity Server migrations were generated from the Duende source code and placed in the Migrations folder at Identity Server version 6.3.

Install dotnet ef tools

dotnet tool install --global dotnet-ef

### Deploy Migratons (new or migrated)

Deploy the schema by simple running this project.  Notice the launchSettings.json file has special configurations
for many environments.  So from Visual Studio you can choose the appropriate environment to migrate.

### How to update Duende Identity Server Migrations
During the Identity Server upgrade to v7 which by the way, is dotnet 8.0 only, the following command was ran to generate the migrations.

 - #### ConfigurationDbContext

   ```dotnet dotnet-ef migrations add ConfigurationDb__v6Tov7  -c ConfigurationDbContext -o Migrations/ConfigurationDb  --namespace=IdentityServerDb.Migrations.ConfigurationDb -- --provider=SqlServer```
 ```dotnet dotnet-ef migrations script -c ConfigurationDbContext -o Migrations/ConfigurationDb.sql```

 - #### PersistedGrantDbContext

   ```dotnet dotnet-ef migrations add PersistedGrantDb__v6Tov7  -c PersistedGrantDbContext -o Migrations/PersistedGrantDb  --namespace=IdentityServerDb.Migrations.PersistedGrantDb -- --provider=SqlServer```
   ```dotnet dotnet-ef migrations script -c PersistedGrantDbContext -o Migrations/PersistedGrantDb.sql```


Add the --verbose flag if troubleshooting.


