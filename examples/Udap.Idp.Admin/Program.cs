#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Serilog;
using Udap.Idp.Admin;

Log.Logger = new LoggerConfiguration()
    .WriteTo.Console()
    .CreateBootstrapLogger();

Log.Information("Starting up");

try
{
    var builder = WebApplication.CreateBuilder(args);

    // Mount Cloud Secrets: the connection string and the AdminAccess settings.
    builder.Configuration.AddJsonFile("/secret/udap_idp_admin_appsettings", true, false);

    var app = builder
        .AddIdpAdmin()
        .Build()
        .ConfigurePipeline();

    app.Run();

    return 0;
}
catch (Exception ex)
{
    Log.Fatal(ex, "Unhandled exception");

    return 1;
}
finally
{
    Log.Information("Shut down complete");
    Log.CloseAndFlush();
}


//
// Accessible to unit tests
//
namespace Udap.Idp.Admin
{
    public partial class Program { }
}
