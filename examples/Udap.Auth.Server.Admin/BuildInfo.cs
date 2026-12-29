#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Udap.Auth.Server.Admin;

/// <summary>
/// The versions of this app and of the Udap.Server library it runs on, for the overview page and
/// <c>GET /version</c>. A deploy sets the app's version from its deploy tag (cloudbuild.yaml passes TAG_NAME
/// to Dockerfile.gcp, which publishes with it as the Version).
/// </summary>
internal static class BuildInfo
{
    public static string Version { get; } = Of(typeof(BuildInfo).Assembly);

    public static string UdapVersion { get; } = Of(typeof(global::Udap.Server.Storage.DbContexts.UdapDbContext).Assembly);

    /// <summary>When this process started, which is when the running deploy took over.</summary>
    public static DateTimeOffset Started { get; } = Process.GetCurrentProcess().StartTime.ToUniversalTime();

    public static string OperatingSystem { get; } =
        $"{RuntimeInformation.OSDescription.Trim()} ({RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant()})";

    public static string Runtime { get; } = RuntimeInformation.FrameworkDescription;

    /// <summary>
    /// The library .NET does its cryptography with on this host. It decides which algorithms work: ML-DSA
    /// needs OpenSSL 3.5 or newer on Linux.
    /// </summary>
    public static string Cryptography { get; } = CryptographyLibrary();

    public static bool MlDsaSupported { get; } = MLDsa.IsSupported;

    /// <summary>
    /// Maps <c>GET /version</c>, the one anonymous endpoint: nothing but version numbers, so a deploy can be
    /// checked without signing in.
    /// </summary>
    public static void MapVersion(this WebApplication app) =>
        app.MapGet("/version", () => Results.Json(new
            {
                server = "Udap.Auth.Server.Admin",
                version = Version,
                udapServer = UdapVersion
            }))
            .AllowAnonymous();

    private static string CryptographyLibrary()
    {
        if (System.OperatingSystem.IsWindows())
        {
            return "Windows CNG";
        }

        if (System.OperatingSystem.IsMacOS())
        {
            return "Apple Security framework";
        }

        try
        {
            return $"OpenSSL {FormatOpenSslVersion(SafeEvpPKeyHandle.OpenSslVersion)}";
        }
        catch (Exception)
        {
            return "unknown";
        }
    }

    /// <summary>OpenSSL 3 packs its version as 0xMNN00PP0: major, minor, patch.</summary>
    internal static string FormatOpenSslVersion(long version) =>
        $"{(version >> 28) & 0xF}.{(version >> 20) & 0xFF}.{(version >> 4) & 0xFF}";

    private static string Of(Assembly assembly) =>
        assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? assembly.GetName().Version?.ToString()
        ?? "unknown";
}
