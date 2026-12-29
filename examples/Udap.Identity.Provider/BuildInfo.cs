#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Udap.Identity.Provider;

/// <summary>
/// The versions of this server and of the libraries it runs on, and the platform under it, for the start page
/// and <c>GET /version</c>.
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

    /// <summary>The operating system this server runs on.</summary>
    public static string OperatingSystem { get; } = RuntimeInformation.OSDescription.Trim();

    /// <summary>The .NET runtime.</summary>
    public static string Runtime { get; } = RuntimeInformation.FrameworkDescription;

    /// <summary>The library .NET does its cryptography with; on Linux, OpenSSL and its version.</summary>
    public static string Cryptography { get; } = CryptographyLibrary();

    /// <summary>The post-quantum algorithm families this host offers. On Linux they need OpenSSL 3.5 or newer.</summary>
    public static string[] PostQuantum { get; } = PostQuantumFamilies(supported: true);

    /// <summary>The post-quantum algorithm families this host lacks.</summary>
    public static string[] PostQuantumMissing { get; } = PostQuantumFamilies(supported: false);

    /// <summary>One line for the start page: which post-quantum families work here.</summary>
    public static string PostQuantumSummary =>
        PostQuantumMissing.Length == 0 ? "all available"
        : PostQuantum.Length == 0 ? "not available"
        : $"{string.Join(", ", PostQuantum)} only";

    /// <summary>Maps <c>GET /version</c>: these versions and the platform as JSON, for people and for the deploy's smoke check.</summary>
    public static void MapVersion(this WebApplication app) =>
        app.MapGet("/version", () => Results.Json(new
            {
                server = "Udap.Identity.Provider",
                version = Version,
                udapServer = UdapVersion, identityServer = IdentityServerVersion,
                platform = new
                {
                    operatingSystem = OperatingSystem,
                    runtime = Runtime,
                    cryptography = Cryptography,
                    postQuantum = PostQuantum,
                    postQuantumMissing = PostQuantumMissing
                }
            }))
            .AllowAnonymous();

    private static string Of(Assembly assembly) =>
        assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? assembly.GetName().Version?.ToString()
        ?? "unknown";

    private static string CryptographyLibrary()
    {
        if (System.OperatingSystem.IsWindows()) return "Windows CNG";
        if (System.OperatingSystem.IsMacOS()) return "Apple CryptoKit / Security framework";
        try
        {
            // OpenSSL packs its version into one number. Since 3.0 that is 0xMNN00PP0: 0x30500050 is 3.5.5.
            var version = SafeEvpPKeyHandle.OpenSslVersion;
            return $"OpenSSL {(version >> 28) & 0xF}.{(version >> 20) & 0xFF}.{(version >> 4) & 0xFF}";
        }
        catch (Exception e) when (e is PlatformNotSupportedException or DllNotFoundException or EntryPointNotFoundException)
        {
            return "OpenSSL (version unknown)";
        }
    }

#pragma warning disable SYSLIB5006 // SLH-DSA and composite ML-DSA are still marked experimental in .NET 10
    private static string[] PostQuantumFamilies(bool supported) =>
        new (string Name, bool Supported)[]
            {
                ("ML-DSA", MLDsa.IsSupported),
                ("ML-KEM", MLKem.IsSupported),
                ("SLH-DSA", SlhDsa.IsSupported),
                ("Composite ML-DSA", CompositeMLDsa.IsSupported)
            }
            .Where(family => family.Supported == supported)
            .Select(family => family.Name)
            .ToArray();
#pragma warning restore SYSLIB5006
}
