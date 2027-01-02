#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.FluentUI.AspNetCore.Components;

namespace Udap.Auth.Server.Admin.UI;

public static class AuthAdminUI
{
    public const string AppName = "UDAP Auth Server Admin";

    /// <summary>
    /// The one accent colour. A host puts it on its page's body as data-theme-color, which FluentUI builds its
    /// own accent shades from. look.css has the same value as --sg-accent.
    /// </summary>
    public const string AccentColor = "#3d35b8";

    /// <summary>
    /// The largest certificate file a page reads. An ML-DSA-87 certificate is about 7.5 KB as DER and over 10 KB
    /// as PEM, where an RSA or ECDSA one is 1 to 2 KB, so the limit leaves room for the post-quantum ones.
    /// </summary>
    public const long MaxCertificateBytes = 1024 * 32;

    /// <summary>
    /// What the pages need besides the host's own <see cref="IAuthAdminData"/> and <see cref="ICurrentAdmin"/>.
    /// </summary>
    public static IServiceCollection AddAuthAdminUI(this IServiceCollection services)
    {
        // A form's own layout spaces its fields; FluentUI's margin around each labelled one is not wanted.
        services.AddFluentUIComponents(options => options.DefaultStyles.FluentFieldClass = null);
        services.TryAddSingleton(TimeProvider.System);

        return services;
    }

    /// <summary>How every page shows a UTC time.</summary>
    public static string Utc(DateTime? value) => value?.ToString("yyyy-MM-dd HH:mm") ?? string.Empty;

    public static string Date(DateTime? value) => value?.ToString("yyyy-MM-dd") ?? string.Empty;

    /// <summary>"1 client", "3 clients".</summary>
    public static string Count(int number, string one, string many) => number == 1 ? $"1 {one}" : $"{number} {many}";

    public static string Enabled(bool enabled) => enabled ? "Enabled" : "Disabled";

    /// <summary>
    /// Where a certificate is in its life: "Expired", "Not yet valid", "Expiring" inside thirty days,
    /// otherwise "Valid".
    /// </summary>
    public static string Validity(DateTime? notBefore, DateTime? notAfter, DateTimeOffset now)
    {
        var utcNow = now.UtcDateTime;

        if (notAfter is { } end && end.ToUniversalTime() < utcNow)
        {
            return "Expired";
        }

        if (notBefore is { } begin && begin.ToUniversalTime() > utcNow)
        {
            return "Not yet valid";
        }

        if (notAfter is { } soon && (soon.ToUniversalTime() - utcNow).TotalDays <= 30)
        {
            return "Expiring";
        }

        return "Valid";
    }

    public static string Validity(X509Certificate2? certificate, DateTimeOffset now) =>
        certificate == null ? string.Empty : Validity(certificate.NotBefore, certificate.NotAfter, now);

    /// <summary>The colour of a status word: nothing for a good one, "warn", "bad" or "quiet" otherwise.</summary>
    public static string Tone(string status) => status switch
    {
        "Expired" or "Keys not read" or "Action needed" => "bad",
        "Expiring" or "Not yet valid" or "No anchors" or "Not available on this host" => "warn",
        "Disabled" or "Retired" or "Default" => "quiet",
        _ when status.StartsWith("Retired ", StringComparison.Ordinal) => "quiet",
        _ => string.Empty
    };
}
