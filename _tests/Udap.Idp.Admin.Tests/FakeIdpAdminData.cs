#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Udap.Idp.Admin.UI;
using Udap.Idp.Admin.UI.ViewModel;

namespace Udap.Idp.Admin.Tests;

/// <summary>
/// The pages' data without a database or a server behind it: what a host other than the web one would
/// supply. Counts the calls, and fails every read when <see cref="Failure"/> is set.
/// </summary>
public class FakeIdpAdminData : IIdpAdminData
{
    public Overview Overview { get; set; } = new()
    {
        Users = 2, LockedOutUsers = 0, Sessions = 1, ActiveSessions = 1, Grants = 4, Clients = 1, DisabledClients = 0,
        Communities = 1, Anchors = 1, Intermediates = 0, ExpiredCertificates = 0, ExpiringCertificates = 0,
        CommunitiesWithoutAnchors = 0, SigningKeys = 1, NewestSigningKey = TestData.Now.AddDays(-3),
        DatabaseProvider = "A fake", DatabaseName = "nowhere",
        Server = [new("Host", "A test")]
    };

    public List<IdpUser> Users { get; set; } =
    [
        new() { Id = "sub-1", UserName = "dana@example.com", Name = "Dana Reyes", Email = "dana@example.com", HasPassword = true },
        new() { Id = "sub-2", UserName = "eli@example.com", Email = "eli@example.com", ExternalLogins = 1, LockoutEnd = TestData.Now.AddMinutes(3) }
    ];

    public string? Failure { get; set; }
    public int UserDetailCalls { get; private set; }

    public Task<Overview> GetOverview(CancellationToken token = default) => Answer(Overview);

    public Task<List<IdpUser>> GetUsers(CancellationToken token = default) => Answer(Users);

    public Task<IdpUserDetail> GetUserDetail(string userId, CancellationToken token = default)
    {
        UserDetailCalls++;

        return Answer(new IdpUserDetail());
    }

    public Task<Listing<UserSession>> GetSessions(CancellationToken token = default) =>
        Answer(new Listing<UserSession>
        {
            Total = 1,
            Items = [new() { SubjectId = "sub-1", DisplayName = "Dana Reyes", SessionId = "SESSION-1", Scheme = "idsrv", Created = TestData.Now.AddHours(-1), Renewed = TestData.Now }]
        });

    public Task<Listing<Grant>> GetGrants(CancellationToken token = default) =>
        Answer(new Listing<Grant>
        {
            Total = 2500,
            Items = [new() { Type = "refresh_token", ClientId = "client-1", SubjectId = "sub-1", Created = TestData.Now.AddDays(-1), Expires = TestData.Now.AddDays(29) }]
        });

    public Task<List<SigningKey>> GetSigningKeys(CancellationToken token = default) =>
        Answer(new List<SigningKey> { new() { Id = "KEY-1", Algorithm = "ES384", Use = "signing", Created = TestData.Now.AddDays(-3), DataProtected = true } });

    public Task<List<TrustCommunity>> GetCommunities(CancellationToken token = default) =>
        Answer(new List<TrustCommunity>
        {
            new()
            {
                Id = 1, Name = "udap://Clinics", Enabled = true, Default = true,
                Anchors = [new() { Name = "CN=Clinics Root", Thumbprint = "AA11", Enabled = true, BeginDate = TestData.Now.AddYears(-1), EndDate = TestData.Now.AddDays(12) }]
            }
        });

    public Task<List<RegisteredClient>> GetClients(CancellationToken token = default) =>
        Answer(new List<RegisteredClient>
        {
            new() { ClientId = "client-1", ClientName = "Clinic Auth Server", Enabled = true, Community = "udap://Clinics", Created = TestData.Now.AddDays(-9), Scopes = ["openid", "udap"] }
        });

    private Task<T> Answer<T>(T value) =>
        Failure == null ? Task.FromResult(value) : Task.FromException<T>(new InvalidOperationException(Failure));
}
