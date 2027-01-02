#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Udap.Auth.Server.Admin.UI.ViewModel;

namespace Udap.Auth.Server.Admin.UI;

/// <summary>
/// Everything the pages read and write. The web host answers from the authorization server's database;
/// another host (a Blazor Hybrid app, say) can answer from an HTTP API. A write that is refused throws, and
/// the page shows the exception's message.
/// </summary>
public interface IAuthAdminData
{
    Task<Overview> GetOverview(CancellationToken token = default);

    /// <summary>What the tool runs on.</summary>
    Task<About> GetAbout(CancellationToken token = default);

    /// <summary>The communities with their anchors and the anchors' intermediates.</summary>
    Task<ICollection<Community>> GetCommunities(CancellationToken token = default);

    Task<Community> Save(Community community, CancellationToken token = default);
    Task Update(Community community, CancellationToken token = default);
    Task<bool> DeleteCommunity(long communityId, CancellationToken token = default);

    Task<Anchor> Save(Anchor anchor, CancellationToken token = default);
    Task Update(Anchor anchor, CancellationToken token = default);
    Task<bool> DeleteAnchor(long anchorId, CancellationToken token = default);

    Task<IntermediateCertificate> Save(IntermediateCertificate intermediate, CancellationToken token = default);
    Task Update(IntermediateCertificate intermediate, CancellationToken token = default);
    Task<bool> DeleteIntermediateCertificate(long intermediateId, CancellationToken token = default);

    /// <summary>The registered clients with their certificates. Read-only.</summary>
    Task<List<RegisteredClient>> GetClients(CancellationToken token = default);

    /// <summary>The registrations this server holds at upstream identity providers. Read-only.</summary>
    Task<List<TieredClientRegistration>> GetTieredClients(CancellationToken token = default);

    Task<List<TrustedIdentityService>> GetTrustedIdentityServices(CancellationToken token = default);

    /// <summary>Adds the entry (Id 0) or updates it.</summary>
    Task<TrustedIdentityService> Save(TrustedIdentityService service, CancellationToken token = default);
    Task<bool> DeleteTrustedIdentityService(int id, CancellationToken token = default);

    /// <summary>The people who sign in at the authorization server, each with the patient record it is tied to.</summary>
    Task<List<AuthUser>> GetUsers(CancellationToken token = default);

    /// <summary>
    /// Ties the user to one patient record, replacing any other, or to none when <paramref name="patient"/>
    /// is null or empty.
    /// </summary>
    Task SetUserPatient(string userId, string? patient, CancellationToken token = default);

    /// <summary>
    /// The signing keys an identity service publishes, read the way the authorization server will. Never
    /// throws for a service that does not answer: the reason is in <see cref="IdentityServiceKeys.Error"/>.
    /// </summary>
    Task<IdentityServiceKeys> ReadIdentityServiceKeys(string issuer, string? jwksUri, CancellationToken token = default);
}

/// <summary>
/// Who is using the tool, for the header. The host knows; the pages do not ask how.
/// </summary>
public interface ICurrentAdmin
{
    /// <summary>The signed-in person's name, or null when the host runs without sign-in.</summary>
    Task<string?> GetNameAsync();
}
