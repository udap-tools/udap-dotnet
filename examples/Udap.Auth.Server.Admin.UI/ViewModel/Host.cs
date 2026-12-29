#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.Auth.Server.Admin.UI.ViewModel
{
    /// <summary>One signing key an identity service publishes.</summary>
    public record IdentityServiceKey(string? KeyId, string? KeyType, string? Algorithm, string? Use);

    /// <summary>The keys read for one identity service, or why they could not be read.</summary>
    public record IdentityServiceKeys(string? JwksUri, IReadOnlyList<IdentityServiceKey> Keys, string? Error);

    /// <summary>What the tool runs on, for the header's information panel and the overview.</summary>
    public record About
    {
        public string Version { get; init; } = string.Empty;
        public string UdapVersion { get; init; } = string.Empty;
        public DateTimeOffset Started { get; init; }
        public string OperatingSystem { get; init; } = string.Empty;
        public string Runtime { get; init; } = string.Empty;
        public string Cryptography { get; init; } = string.Empty;
        public bool MlDsaSupported { get; init; }
    }
}
