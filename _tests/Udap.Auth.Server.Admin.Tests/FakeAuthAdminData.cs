#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Udap.Auth.Server.Admin.UI;
using Udap.Auth.Server.Admin.UI.ViewModel;

namespace Udap.Auth.Server.Admin.Tests;

/// <summary>
/// What a host that is not the web host could be: the pages' data from memory, with no database.
/// </summary>
public class FakeAuthAdminData : IAuthAdminData
{
    public static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    /// <summary>When set, every read fails with this message.</summary>
    public string? Failure { get; set; }

    public List<Community> Communities { get; } = [];
    public List<RegisteredClient> Clients { get; } = [];
    public List<TieredClientRegistration> TieredClients { get; } = [];
    public List<TrustedIdentityService> Services { get; } = [];
    public List<AuthUser> Users { get; } = [];
    public Overview Overview { get; } = new()
    {
        DatabaseProvider = "A test", DatabaseHost = "nowhere", DatabaseName = "memory",
        Communities = 2, Anchors = 2, Intermediates = 1, Clients = 1, TieredClients = 1
    };

    public int KeyReads { get; private set; }

    public FakeAuthAdminData()
    {
        var anchor = new Anchor
        {
            Id = 11, CommunityId = 1, Community = "udap://Clinics", Name = "Clinics root", Enabled = true,
            Certificate = Certificate("CN=Clinics Root", Now.AddYears(-1), Now.AddYears(5))
        };
        anchor.Thumbprint = anchor.Certificate.Thumbprint;
        anchor.BeginDate = anchor.Certificate.NotBefore;
        anchor.EndDate = anchor.Certificate.NotAfter;

        var intermediate = new IntermediateCertificate
        {
            Id = 21, AnchorId = 11, Name = "Clinics issuing", Enabled = false,
            Certificate = Certificate("CN=Clinics Issuing", Now.AddYears(-1), Now.AddDays(10))
        };
        intermediate.Thumbprint = intermediate.Certificate.Thumbprint;
        intermediate.BeginDate = intermediate.Certificate.NotBefore;
        intermediate.EndDate = intermediate.Certificate.NotAfter;
        anchor.Intermediates = [intermediate];

        var expired = new Anchor
        {
            Id = 12, CommunityId = 2, Community = "udap://Labs", Name = "Labs root", Enabled = true,
            Certificate = Certificate("CN=Labs Root", Now.AddYears(-3), Now.AddDays(-2)), Intermediates = []
        };
        expired.Thumbprint = expired.Certificate.Thumbprint;
        expired.BeginDate = expired.Certificate.NotBefore;
        expired.EndDate = expired.Certificate.NotAfter;

        Communities.Add(new Community { Id = 1, Name = "udap://Clinics", Enabled = true, Default = true, Anchors = [anchor] });
        Communities.Add(new Community { Id = 2, Name = "udap://Labs", Enabled = false, Anchors = [expired] });
        Communities.Add(new Community { Id = 3, Name = "udap://Empty", Enabled = true });

        Clients.Add(new RegisteredClient
        {
            ClientId = "client-1", ClientName = "Clinic Portal", Enabled = true, Created = Now.UtcDateTime.AddDays(-9),
            Community = "udap://Clinics", Issuer = "https://portal.example.com", GrantTypes = ["authorization_code"],
            Scopes = ["openid", "user/Patient.read"], RedirectUris = ["https://portal.example.com/cb"],
            Certificates =
            [
                new RegisteredClientCertificate
                {
                    Subject = "CN=portal.example.com", Issuer = "CN=Clinics Issuing", Thumbprint = "AB12", KeyAlgorithm = "RSA 2048",
                    NotBefore = Now.UtcDateTime.AddDays(-30), NotAfter = Now.UtcDateTime.AddDays(300), IsCurrent = true
                }
            ]
        });

        TieredClients.Add(new TieredClientRegistration
        {
            ClientName = "Auth server", ClientId = "tiered-1", IdPBaseUrl = "https://idp.example.com", Community = "udap://Clinics",
            RedirectUri = "https://auth.example.com/signin", ClientUriSan = "https://auth.example.com", Enabled = true,
            TokenEndpoint = "https://idp.example.com/token"
        });

        Services.Add(new TrustedIdentityService { Id = 1, Issuer = "https://idp.example.com", Name = "Example identity provider", Enabled = true });
        Services.Add(new TrustedIdentityService { Id = 2, Issuer = "https://login.example.org", Enabled = false, Audiences = "app-one" });

        Users.Add(new AuthUser { Id = "idp-1-1", UserName = "alice@example.com", Name = "Alice Newman", Email = "alice@example.com", HasPassword = true, Patient = "patient-alice-1" });
        Users.Add(new AuthUser { Id = "ext-2", UserName = "external-2", ExternalLogins = 1 });
    }

    public static X509Certificate2 Certificate(string subject, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));

        using var withKey = request.CreateSelfSigned(notBefore, notAfter);

        return X509CertificateLoader.LoadCertificate(withKey.Export(X509ContentType.Cert));
    }

    private Task<T> Read<T>(T value) => Failure == null ? Task.FromResult(value) : Task.FromException<T>(new InvalidOperationException(Failure));

    public Task<Overview> GetOverview(CancellationToken token = default) => Read(Overview);

    public Task<About> GetAbout(CancellationToken token = default) => Read(new About
    {
        Version = "9.9.9", UdapVersion = "8.8.8", Started = Now.AddHours(-2), OperatingSystem = "Test OS", Runtime = ".NET test",
        Cryptography = "Test crypto", MlDsaSupported = false
    });

    public Task<ICollection<Community>> GetCommunities(CancellationToken token = default) => Read<ICollection<Community>>(Communities);
    public Task<Community> Save(Community community, CancellationToken token = default) => Task.FromResult(community);
    public Task Update(Community community, CancellationToken token = default) => Task.CompletedTask;
    public Task<bool> DeleteCommunity(long communityId, CancellationToken token = default) => Task.FromResult(true);
    public Task<Anchor> Save(Anchor anchor, CancellationToken token = default) => Task.FromResult(anchor);
    public Task Update(Anchor anchor, CancellationToken token = default) => Task.CompletedTask;
    public Task<bool> DeleteAnchor(long anchorId, CancellationToken token = default) => Task.FromResult(true);
    public Task<IntermediateCertificate> Save(IntermediateCertificate intermediate, CancellationToken token = default) => Task.FromResult(intermediate);
    public Task Update(IntermediateCertificate intermediate, CancellationToken token = default) => Task.CompletedTask;
    public Task<bool> DeleteIntermediateCertificate(long intermediateId, CancellationToken token = default) => Task.FromResult(true);
    public Task<List<RegisteredClient>> GetClients(CancellationToken token = default) => Read(Clients);
    public Task<List<TieredClientRegistration>> GetTieredClients(CancellationToken token = default) => Read(TieredClients);
    public Task<List<TrustedIdentityService>> GetTrustedIdentityServices(CancellationToken token = default) => Read(Services);
    public Task<TrustedIdentityService> Save(TrustedIdentityService service, CancellationToken token = default) => Task.FromResult(service);
    public Task<bool> DeleteTrustedIdentityService(int id, CancellationToken token = default) => Task.FromResult(true);
    public Task<List<AuthUser>> GetUsers(CancellationToken token = default) => Read(Users);
    public Task SetUserPatient(string userId, string? patient, CancellationToken token = default) => Task.CompletedTask;

    public Task<IdentityServiceKeys> ReadIdentityServiceKeys(string issuer, string? jwksUri, CancellationToken token = default)
    {
        KeyReads++;

        return Task.FromResult(issuer.Contains("idp.example.com")
            ? new IdentityServiceKeys(issuer + "/jwks", [new IdentityServiceKey("key-1", "EC", "ES384", "sig")], null)
            : new IdentityServiceKeys(null, [], "It did not answer."));
    }

    public sealed class FixedTime : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
