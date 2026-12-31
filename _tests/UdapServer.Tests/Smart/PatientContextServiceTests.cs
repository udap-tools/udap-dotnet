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
using Duende.IdentityServer.Validation;
using NSubstitute;
using Shouldly;
using Udap.Server.Smart;

namespace UdapServer.Tests.Smart;

public class PatientContextServiceTests
{
    private static readonly string[] PatientScopes = ["openid", "patient/Observation.rs"];

    private readonly IPatientContextResolver _resolver = Substitute.For<IPatientContextResolver>();
    private readonly PatientContextService _service;

    public PatientContextServiceTests()
    {
        _service = new PatientContextService(_resolver);
    }

    [Fact]
    public async Task SameRequest_AsksTheResolverOnce()
    {
        ResolverAnswers("alice-1", "alice-2");
        var request = UserRequest();

        (await _service.GetAsync(request, PatientScopes)).ShouldBe("alice-1");
        (await _service.GetAsync(request, PatientScopes)).ShouldBe("alice-1");

        await ResolverWasAsked(times: 1);
    }

    [Fact]
    public async Task SameRequest_WithoutAPatient_AsksTheResolverOnce()
    {
        ResolverAnswers(null, "alice-1");
        var request = UserRequest();

        (await _service.GetAsync(request, PatientScopes)).ShouldBeNull();
        (await _service.GetAsync(request, PatientScopes)).ShouldBeNull();

        await ResolverWasAsked(times: 1);
    }

    [Fact]
    public async Task AnotherRequest_GetsItsOwnAnswer()
    {
        ResolverAnswers("alice-1", "bob-1");

        (await _service.GetAsync(UserRequest(), PatientScopes)).ShouldBe("alice-1");
        (await _service.GetAsync(UserRequest(), PatientScopes)).ShouldBe("bob-1");
    }

    [Fact]
    public async Task NoPatientLevelScope_GivesNoPatient_AndDoesNotAskTheResolver()
    {
        ResolverAnswers("alice-1");

        (await _service.GetAsync(UserRequest(), ["openid", "user/*.read"])).ShouldBeNull();

        await ResolverWasAsked(times: 0);
    }

    [Fact]
    public async Task RequestWithoutAUser_GivesNoPatient_AndDoesNotAskTheResolver()
    {
        ResolverAnswers("alice-1");
        var request = UserRequest();
        request.Subject = null;

        (await _service.GetAsync(request, PatientScopes)).ShouldBeNull();

        await ResolverWasAsked(times: 0);
    }

    [Fact]
    public async Task Refresh_TakesThePatientFromTheStoredAccessToken_AndDoesNotAskTheResolver()
    {
        ResolverAnswers("alice-2");

        (await _service.GetAsync(RefreshRequest(new Claim("patient", "alice-1")), PatientScopes)).ShouldBe("alice-1");

        await ResolverWasAsked(times: 0);
    }

    [Fact]
    public async Task Refresh_OfAnAuthorizationWithoutAPatient_StaysWithoutOne()
    {
        ResolverAnswers("alice-1");

        (await _service.GetAsync(RefreshRequest(new Claim("sub", "alice")), PatientScopes)).ShouldBeNull();

        await ResolverWasAsked(times: 0);
    }

    private void ResolverAnswers(string? first, params string?[] next) =>
        _resolver.ResolveAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<Client>(), Arg.Any<CancellationToken>())
            .Returns(first, next);

    private Task ResolverWasAsked(int times) =>
        _resolver.Received(times).ResolveAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<Client>(), Arg.Any<CancellationToken>());

    private static ValidatedTokenRequest UserRequest() => new()
    {
        Subject = new IdentityServerUser("alice").CreatePrincipal(),
        Client = new Client { ClientId = "app" }
    };

    private static ValidatedTokenRequest RefreshRequest(params Claim[] accessTokenClaims)
    {
        var refreshToken = new RefreshToken();
        refreshToken.SetAccessToken(new Token { Claims = accessTokenClaims });

        var request = UserRequest();
        request.RefreshToken = refreshToken;

        return request;
    }
}
