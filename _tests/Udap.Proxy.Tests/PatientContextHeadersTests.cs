#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Http.Headers;
using Shouldly;
using Udap.Proxy.Server.IDIPatientMatch;

namespace Udap.Proxy.Tests;

/// <summary>
/// The FHIR store is told the patient of the validated access token, never one the caller names, and a token
/// whose patient scopes cannot be honored is refused before the store is called. A route anyone may call is never
/// refused over the token: it goes on without a patient.
/// </summary>
public abstract class PatientContextHeadersTests<TFactory, TEntryPoint>(TFactory proxy) : IClassFixture<TFactory>
    where TFactory : ProxyFactory<TEntryPoint>
    where TEntryPoint : class
{
    private const string SecuredPath = "/fhir/r4/Observation";
    private const string PatientHeader = "X-Authorization-Patient";

    [Fact]
    public async Task TokensPatient_ReachesTheBackend()
    {
        var token = ProxyFactory<TEntryPoint>.CreatePatientToken("alice-1", "udap", "patient/Observation.rs");

        var received = await proxy.SendAsync(SecuredPath, token);

        received.GetValues(PatientHeader).ShouldBe(["alice-1"]);
        received.GetValues("X-Authorization-Scope").ShouldBe(["patient/Observation.rs"]);
        received.GetValues("X-Authorization-Issuer").ShouldBe([proxy.TokenIssuer]);
    }

    [Theory]
    [InlineData("X-Authorization-Patient")]
    [InlineData("x-authorization-patient")]
    public async Task CallersPatient_DoesNotReachTheBackend_WhileTheTokensDoes(string callerHeader)
    {
        var token = ProxyFactory<TEntryPoint>.CreatePatientToken("alice-1", "patient/Observation.rs");

        var received = await proxy.SendAsync(SecuredPath, token, (callerHeader, "bob-1"));

        received.GetValues(PatientHeader).ShouldBe(["alice-1"]);
    }

    [Fact]
    public async Task TokenWithoutPatientScopeOrPatient_ReachesTheBackendWithoutOne()
    {
        var token = ProxyFactory<TEntryPoint>.CreateToken("user/Observation.rs");

        var received = await proxy.SendAsync(SecuredPath, token, (PatientHeader, "bob-1"));

        received.Contains(PatientHeader).ShouldBeFalse();
        received.GetValues("X-Authorization-Scope").ShouldBe(["user/Observation.rs"]);
    }

    [Theory]
    [InlineData("/fhir/r4", null)]
    [InlineData("/fhir/r4", "Patient/alice-1")]
    [InlineData("/fhir/r4/metadata", null)]
    [InlineData("/fhir/r4/metadata", "Patient/alice-1")]
    public async Task PublicRoute_PatientScopeWithoutAValidPatient_IsForwardedWithoutOne(string path, string? tokensPatient)
    {
        var token = tokensPatient == null
            ? ProxyFactory<TEntryPoint>.CreateToken("udap", "patient/Observation.rs")
            : ProxyFactory<TEntryPoint>.CreatePatientToken(tokensPatient, "udap", "patient/Observation.rs");

        var received = await proxy.SendAsync(path, token, (PatientHeader, "bob-1"));

        received.Contains(PatientHeader).ShouldBeFalse();
        received.GetValues("X-Authorization-Scope").ShouldBe(["patient/Observation.rs"]);
        received.GetValues("X-Authorization-Issuer").ShouldBe([proxy.TokenIssuer]);
    }

    [Theory]
    [InlineData("/fhir/r4")]
    [InlineData("/fhir/r4/metadata")]
    public async Task PublicRoute_TokensPatient_ReachesTheBackend(string path)
    {
        var token = ProxyFactory<TEntryPoint>.CreatePatientToken("alice-1", "patient/Observation.rs");

        var received = await proxy.SendAsync(path, token, (PatientHeader, "bob-1"));

        received.GetValues(PatientHeader).ShouldBe(["alice-1"]);
        received.GetValues("X-Authorization-Scope").ShouldBe(["patient/Observation.rs"]);
        received.GetValues("X-Authorization-Issuer").ShouldBe([proxy.TokenIssuer]);
    }

    [Fact]
    public Task PatientScopeWithoutAPatient_IsRefused() =>
        ShouldBeRefused(ProxyFactory<TEntryPoint>.CreateToken("user/Observation.rs", "patient/Observation.rs"));

    // The same path is public for GET.
    [Fact]
    public Task PatientScopeWithoutAPatient_IsRefused_OnTheSecuredBaseRoute() =>
        ShouldBeRefused(HttpMethod.Post, "/fhir/r4", ProxyFactory<TEntryPoint>.CreateToken("patient/Observation.rs"));

    [Fact]
    public Task PatientScopeWithoutAPatient_IsRefused_EvenWhenTheCallerNamesOne() =>
        ShouldBeRefused(ProxyFactory<TEntryPoint>.CreateToken("patient/Observation.rs"), (PatientHeader, "bob-1"));

    [Theory]
    [InlineData("two words")]
    [InlineData("Patient/alice-1")]
    [InlineData("alice-1,bob-1")]
    public Task PatientThatIsNotAFhirId_IsRefused(string patient) =>
        ShouldBeRefused(ProxyFactory<TEntryPoint>.CreatePatientToken(patient, "patient/Observation.rs"));

    [Fact]
    public Task PatientThatIsNotAFhirId_IsRefused_WithoutAPatientScopeToo() =>
        ShouldBeRefused(ProxyFactory<TEntryPoint>.CreatePatientToken("Patient/alice-1", "user/Observation.rs"));

    private Task ShouldBeRefused(string token, params (string Name, string Value)[] callerHeaders) =>
        ShouldBeRefused(HttpMethod.Get, SecuredPath, token, callerHeaders);

    private async Task ShouldBeRefused(
        HttpMethod method, string path, string token, params (string Name, string Value)[] callerHeaders)
    {
        using var request = new HttpRequestMessage(method, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        foreach (var (name, value) in callerHeaders)
        {
            request.Headers.Add(name, value);
        }

        var (response, received) = await proxy.ExchangeAsync(request);
        using var _ = response;

        received.ShouldBeNull();
        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        var challenge = response.Headers.WwwAuthenticate.ShouldHaveSingleItem();
        challenge.Scheme.ShouldBe("Bearer");
        challenge.Parameter.ShouldNotBeNull().ShouldContain("error=\"insufficient_scope\"");
    }
}

public class UdapProxyPatientContextTests(UdapProxyFactory proxy)
    : PatientContextHeadersTests<UdapProxyFactory, OperationMiddleware>(proxy);

public class TefcaProxyPatientContextTests(TefcaProxyFactory proxy)
    : PatientContextHeadersTests<TefcaProxyFactory, global::Tefca.Proxy.Server.ServiceAccountCredentialCache>(proxy);

public class MtlsProxyPatientContextTests(MtlsProxyFactory proxy)
    : PatientContextHeadersTests<MtlsProxyFactory, global::mTLS.Proxy.Server.ServiceAccountCredentialCache>(proxy);
