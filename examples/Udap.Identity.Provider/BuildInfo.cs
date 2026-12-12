#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Reflection;

namespace Udap.Identity.Provider;

/// <summary>
/// The versions of this server and of the libraries it runs on, for the start page and <c>GET /version</c>.
/// </summary>
/// <remarks>
/// A deploy sets this server's version from its deploy tag (cloudbuild.yaml passes TAG_NAME to Dockerfile.gcp,
/// which publishes with it as the Version). Built for Cloud Run, the server restores the Udap.* packages from
/// nuget.org, so the Udap.Server version shows which release it got.
/// </remarks>
internal static class BuildInfo
{
    /// <summary>This server's version: the deploy tag's version, or the project default in a local build.</summary>
    public static string Version { get; } = Of(typeof(BuildInfo).Assembly);

    /// <summary>The Udap.Server library's version.</summary>
    public static string UdapVersion { get; } = Of(typeof(global::Udap.Server.Configuration.ServerSettings).Assembly);

    /// <summary>Duende IdentityServer's version.</summary>
    public static string IdentityServerVersion { get; } = Of(typeof(global::Duende.IdentityServer.Hosting.IdentityServerMiddleware).Assembly);

    /// <summary>Maps <c>GET /version</c>: these versions as JSON, for people and for the deploy's smoke check.</summary>
    public static void MapVersion(this WebApplication app) =>
        app.MapGet("/version", () => Results.Json(new
            {
                server = "Udap.Identity.Provider",
                version = Version,
                udapServer = UdapVersion, identityServer = IdentityServerVersion
            }))
            .AllowAnonymous();

    private static string Of(Assembly assembly) =>
        assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? assembly.GetName().Version?.ToString()
        ?? "unknown";
}
