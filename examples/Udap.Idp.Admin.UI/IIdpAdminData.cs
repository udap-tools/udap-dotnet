#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Udap.Idp.Admin.UI.ViewModel;

namespace Udap.Idp.Admin.UI;

/// <summary>
/// Everything the pages read. The web host answers from the identity provider's database; another host
/// (a Blazor Hybrid app, say) can answer from an HTTP API. Every member is a read.
/// </summary>
public interface IIdpAdminData
{
    Task<Overview> GetOverview(CancellationToken token = default);

    /// <summary>The users, without their claims and external logins.</summary>
    Task<List<IdpUser>> GetUsers(CancellationToken token = default);

    /// <summary>One user's claims and external logins.</summary>
    Task<IdpUserDetail> GetUserDetail(string userId, CancellationToken token = default);

    /// <summary>The sign-in sessions, most recently used first.</summary>
    Task<Listing<UserSession>> GetSessions(CancellationToken token = default);

    /// <summary>The persisted grants, newest first.</summary>
    Task<Listing<Grant>> GetGrants(CancellationToken token = default);

    Task<List<SigningKey>> GetSigningKeys(CancellationToken token = default);

    /// <summary>The communities with their anchors and the anchors' intermediates.</summary>
    Task<List<TrustCommunity>> GetCommunities(CancellationToken token = default);

    /// <summary>The registered clients with their certificates.</summary>
    Task<List<RegisteredClient>> GetClients(CancellationToken token = default);
}

/// <summary>
/// Who is using the tool, for the header. The host knows; the pages do not ask how.
/// </summary>
public interface ICurrentAdmin
{
    /// <summary>The signed-in person's name, or null when the host runs without sign-in.</summary>
    Task<string?> GetNameAsync();
}
