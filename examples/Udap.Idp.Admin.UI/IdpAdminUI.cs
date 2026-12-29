#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.FluentUI.AspNetCore.Components;

namespace Udap.Idp.Admin.UI;

public static class IdpAdminUI
{
    public const string AppName = "Kappi Admin";

    /// <summary>
    /// The one accent colour. A host puts it on its page's body as data-theme-color, which FluentUI builds its
    /// own accent shades from. look.css has the same value as --sg-accent.
    /// </summary>
    public const string AccentColor = "#3d35b8";

    /// <summary>
    /// What the pages need besides the host's own <see cref="IIdpAdminData"/> and <see cref="ICurrentAdmin"/>.
    /// </summary>
    public static IServiceCollection AddIdpAdminUI(this IServiceCollection services)
    {
        // A page's own layout spaces its fields; FluentUI's margin around each labelled one is not wanted.
        services.AddFluentUIComponents(options => options.DefaultStyles.FluentFieldClass = null);
        services.TryAddSingleton(TimeProvider.System);

        return services;
    }

    /// <summary>How every page shows a UTC time.</summary>
    public static string Utc(DateTime? value) => value?.ToString("yyyy-MM-dd HH:mm") ?? string.Empty;

    public static string Date(DateTime value) => value.ToString("yyyy-MM-dd");

    /// <summary>"1 user", "3 users", and "no users" for none.</summary>
    public static string Count(int number, string one, string many) =>
        $"{(number == 0 ? "no" : number.ToString("N0"))} {(number == 1 ? one : many)}";

    /// <summary>The colour of a status word: nothing for a good or neutral one, "warn" or "bad" otherwise.</summary>
    public static string Tone(string status) => status switch
    {
        "Expired" => "bad",
        "Expiring" or "No anchors" or "Not yet valid" or "Locked out" => "warn",
        "Disabled" or "Consumed" or "Ended" or "Retired" => "quiet",
        _ => string.Empty
    };
}
