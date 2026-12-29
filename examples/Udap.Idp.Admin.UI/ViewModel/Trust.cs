#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

namespace Udap.Idp.Admin.UI.ViewModel;

/// <summary>
/// A community the identity provider trusts, with its anchors and their intermediates, read-only.
/// </summary>
public class TrustCommunity
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public bool Enabled { get; set; }
    public bool Default { get; set; }
    public List<TrustCertificate> Anchors { get; set; } = [];

    public int IntermediateCount => Anchors.Sum(a => a.Intermediates.Count);

    /// <summary>The anchors and intermediates, anchors first, each followed by its own intermediates.</summary>
    public IEnumerable<(string Kind, TrustCertificate Certificate)> Certificates() =>
        Anchors.SelectMany(a => a.Intermediates.Select(i => ("Intermediate", i)).Prepend(("Anchor", a)));

    /// <summary>
    /// One word for the row: Disabled, No anchors, Expired (an enabled certificate is past its end date),
    /// Expiring (one ends within <see cref="TrustCertificate.ExpiringSoon"/>) or Healthy.
    /// </summary>
    public string Status(DateTime utcNow)
    {
        if (!Enabled) return "Disabled";
        if (Anchors.Count == 0) return "No anchors";

        var states = Certificates().Select(c => c.Certificate.Status(utcNow)).ToList();

        return states.Contains("Expired") ? "Expired" : states.Contains("Expiring") ? "Expiring" : "Healthy";
    }
}

/// <summary>
/// An anchor or an intermediate, as stored: its subject, thumbprint and validity.
/// </summary>
public class TrustCertificate
{
    public string Name { get; set; } = string.Empty;
    public string Thumbprint { get; set; } = string.Empty;
    public DateTime BeginDate { get; set; }
    public DateTime EndDate { get; set; }
    public bool Enabled { get; set; }

    /// <summary>Of an anchor: the intermediates issued under it.</summary>
    public List<TrustCertificate> Intermediates { get; set; } = [];

    /// <summary>How long before its end date a certificate counts as expiring.</summary>
    public static readonly TimeSpan ExpiringSoon = TimeSpan.FromDays(30);

    public string Status(DateTime utcNow) =>
        !Enabled ? "Disabled"
        : EndDate <= utcNow ? "Expired"
        : BeginDate > utcNow ? "Not yet valid"
        : EndDate <= utcNow + ExpiringSoon ? "Expiring"
        : "Valid";
}

/// <summary>
/// A client registered with the identity provider, read-only. Its secrets are not read.
/// </summary>
public class RegisteredClient
{
    public string ClientId { get; set; } = string.Empty;
    public string? ClientName { get; set; }
    public bool Enabled { get; set; }
    public DateTime Created { get; set; }

    /// <summary>When the client last registered again. Null when it registered once.</summary>
    public DateTime? Updated { get; set; }

    /// <summary>
    /// When the client was last seen in use: the newest token grant on record for it. Null when there is none,
    /// which is also the case for a client whose tokens leave no grant behind (client credentials).
    /// </summary>
    public DateTime? LastAccessed { get; set; }
    public string? Issuer { get; set; }
    public string? Community { get; set; }
    public List<string> GrantTypes { get; set; } = [];
    public List<string> Scopes { get; set; } = [];
    public List<string> RedirectUris { get; set; } = [];
    public List<KeyValuePair<string, string>> Properties { get; set; } = [];
    public List<RegisteredClientCertificate> Certificates { get; set; } = [];
    public string? CertificateProblem { get; set; }
}

public class RegisteredClientCertificate
{
    public string Subject { get; set; } = string.Empty;
    public string Issuer { get; set; } = string.Empty;
    public string Thumbprint { get; set; } = string.Empty;
    public string KeyAlgorithm { get; set; } = string.Empty;
    public DateTime NotBefore { get; set; }
    public DateTime NotAfter { get; set; }
    public bool IsCurrent { get; set; }
    public DateTime? RetiredUtc { get; set; }
}
