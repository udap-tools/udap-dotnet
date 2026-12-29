#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.Auth.Server.Admin.Security;

/// <summary>
/// Who may use the admin tool: the <c>AdminAccess</c> configuration section.
/// </summary>
public class AdminAccessOptions
{
    public const string SectionName = "AdminAccess";

    /// <summary>
    /// Every request must carry a valid Identity-Aware Proxy assertion for a user in <see cref="AllowedEmails"/>.
    /// On unless configuration turns it off.
    /// </summary>
    public bool RequireIap { get; set; } = true;

    /// <summary>
    /// The <c>aud</c> claim IAP signs for this app. For IAP on a Cloud Run service:
    /// <c>/projects/PROJECT_NUMBER/locations/REGION/services/SERVICE_NAME</c>. For IAP on a load balancer's
    /// backend service: <c>/projects/PROJECT_NUMBER/global/backendServices/SERVICE_ID</c>.
    /// </summary>
    public string? IapAudience { get; set; }

    /// <summary>
    /// The email addresses allowed in, compared without regard to case.
    /// </summary>
    public List<string> AllowedEmails { get; set; } = [];

    /// <summary>
    /// Lets the app run without IAP outside the Development environment, when <see cref="RequireIap"/> is off.
    /// Only for a machine nobody else can reach.
    /// </summary>
    public bool AllowAnonymousLocal { get; set; }

    /// <summary>
    /// Where IAP publishes its public keys (a JWK set).
    /// </summary>
    public string IapKeysUrl { get; set; } = IapDefaults.KeysUrl;

    /// <summary>
    /// The reasons this configuration must not run, empty when it may. The app refuses to start on any.
    /// </summary>
    public IReadOnlyList<string> Validate(bool isDevelopment)
    {
        var errors = new List<string>();

        if (RequireIap)
        {
            if (string.IsNullOrWhiteSpace(IapAudience))
            {
                errors.Add($"{SectionName}:{nameof(IapAudience)} is empty.");
            }

            if (!AllowedEmails.Any(email => !string.IsNullOrWhiteSpace(email)))
            {
                errors.Add($"{SectionName}:{nameof(AllowedEmails)} is empty.");
            }

            if (!Uri.TryCreate(IapKeysUrl, UriKind.Absolute, out var keysUrl) || keysUrl.Scheme != Uri.UriSchemeHttps)
            {
                errors.Add($"{SectionName}:{nameof(IapKeysUrl)} is not an https URL.");
            }
        }
        else if (!isDevelopment && !AllowAnonymousLocal)
        {
            errors.Add(
                $"{SectionName}:{nameof(RequireIap)} is false outside the Development environment. " +
                $"Turn it on, or set {SectionName}:{nameof(AllowAnonymousLocal)} to true to run without sign-in.");
        }

        return errors;
    }
}
