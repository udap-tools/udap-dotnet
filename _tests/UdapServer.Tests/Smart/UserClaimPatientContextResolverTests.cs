#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Duende.IdentityServer;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Services;
using Shouldly;
using Udap.Server.Smart;

namespace UdapServer.Tests.Smart;

public class UserClaimPatientContextResolverTests
{
    private static readonly ClaimsPrincipal Alice = new IdentityServerUser("alice").CreatePrincipal();
    private static readonly Client App = new() { ClientId = "app" };

    [Fact]
    public async Task OnePatientClaim_IsThePatient()
    {
        (await ResolveAsync(new Claim("name", "Alice"), new Claim("patient", "alice-1"))).ShouldBe("alice-1");
    }

    [Fact]
    public async Task SamePatientClaimTwice_IsThePatient()
    {
        (await ResolveAsync(new Claim("patient", "alice-1"), new Claim("patient", "alice-1"))).ShouldBe("alice-1");
    }

    [Fact]
    public async Task TwoDifferentPatientClaims_GiveNoPatient()
    {
        (await ResolveAsync(new Claim("patient", "alice-1"), new Claim("patient", "alice-2"))).ShouldBeNull();
    }

    [Fact]
    public async Task ValidAndInvalidPatientClaims_GiveNoPatient()
    {
        (await ResolveAsync(new Claim("patient", "not an id"), new Claim("patient", "alice-1"))).ShouldBeNull();
    }

    [Fact]
    public async Task NoPatientClaim_GivesNoPatient()
    {
        (await ResolveAsync(new Claim("name", "Alice"))).ShouldBeNull();
    }

    [Fact]
    public async Task PatientClaimThatIsNotAFhirId_GivesNoPatient()
    {
        (await ResolveAsync(new Claim("patient", "Patient/alice-1"))).ShouldBeNull();
    }

    [Fact]
    public async Task ProfileService_IsAskedForThePatientClaimOfThisUserAndClient()
    {
        var profile = new StubProfileService();

        await new UserClaimPatientContextResolver(profile).ResolveAsync(Alice, App);

        var asked = profile.Asked.ShouldNotBeNull();
        asked.Subject.ShouldBeSameAs(Alice);
        asked.Application.ShouldBeSameAs(App);
        asked.Caller.ShouldBe(UserClaimPatientContextResolver.ProfileCaller);
        asked.RequestedClaimTypes.ShouldBe(["patient"]);
    }

    private static Task<string?> ResolveAsync(params Claim[] userClaims) =>
        new UserClaimPatientContextResolver(new StubProfileService(userClaims)).ResolveAsync(Alice, App);

    /// <summary>Issues every claim it has, whether or not it was asked for.</summary>
    private sealed class StubProfileService(params Claim[] userClaims) : IProfileService
    {
        public ProfileDataRequestContext? Asked { get; private set; }

        public Task GetProfileDataAsync(ProfileDataRequestContext context, CancellationToken ct)
        {
            Asked = context;
            context.IssuedClaims.AddRange(userClaims);

            return Task.CompletedTask;
        }

        public Task IsActiveAsync(IsActiveContext context, CancellationToken ct) => Task.CompletedTask;
    }
}
