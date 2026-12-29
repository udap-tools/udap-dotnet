namespace Udap.Auth.Server.Admin.UI.ViewModel
{
    /// <summary>
    /// The numbers on the overview page. A count is null when its table could not be read.
    /// </summary>
    public class Overview
    {
        public string DatabaseProvider { get; set; } = string.Empty;
        public string DatabaseHost { get; set; } = string.Empty;
        public string DatabaseName { get; set; } = string.Empty;
        public int? Communities { get; set; }
        public int? Anchors { get; set; }
        public int? Intermediates { get; set; }
        public int? Clients { get; set; }
        public int? TieredClients { get; set; }
        public IReadOnlyList<string> Problems { get; set; } = [];
    }

    /// <summary>
    /// A client registered with the auth server, read-only.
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
        public bool ShowDetails { get; set; }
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

    /// <summary>
    /// A registration this auth server holds at an upstream identity provider, read-only.
    /// </summary>
    public class TieredClientRegistration
    {
        public string ClientName { get; set; } = string.Empty;
        public string ClientId { get; set; } = string.Empty;
        public string IdPBaseUrl { get; set; } = string.Empty;
        public string RedirectUri { get; set; } = string.Empty;
        public string ClientUriSan { get; set; } = string.Empty;
        public string Community { get; set; } = string.Empty;
        public bool Enabled { get; set; }
        public string TokenEndpoint { get; set; } = string.Empty;
    }
}
