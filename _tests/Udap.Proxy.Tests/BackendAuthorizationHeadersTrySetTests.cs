#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Shouldly;

namespace Udap.Proxy.Tests;

/// <summary>
/// The authorization headers are set together or not at all. Every proxy's copy of BackendAuthorizationHeaders
/// runs the same tests.
/// </summary>
public abstract class BackendAuthorizationHeadersTrySetTests
{
    private const string Issuer = "https://as.example.com";

    private readonly HttpRequestMessage _proxyRequest = new();

    protected abstract bool TrySet(HttpRequestMessage proxyRequest, IEnumerable<string> scopes, string? issuer, string? patient);

    [Fact]
    public void PatientScopeAndPatient_SetsScopeIssuerAndPatient()
    {
        TrySet(["udap", "openid", "patient/Observation.rs"], "alice-1").ShouldBeTrue();

        SetHeaders().ShouldBe(
            [
                ("X-Authorization-Scope", "openid patient/Observation.rs"),
                ("X-Authorization-Issuer", Issuer),
                ("X-Authorization-Patient", "alice-1")
            ],
            ignoreOrder: true);
    }

    [Fact]
    public void PatientScopeWithoutAPatient_SetsNothing()
    {
        TrySet(["openid", "patient/Observation.rs"], patient: null).ShouldBeFalse();

        SetHeaders().ShouldBeEmpty();
    }

    [Theory]
    [InlineData("")]
    [InlineData("two words")]
    [InlineData("Patient/alice-1")]
    [InlineData("alice-1\r\nX-Injected: 1")]
    [InlineData("65-characters-012345678901234567890123456789012345678901234567890")]
    public void PatientThatIsNotAFhirId_SetsNothing(string patient)
    {
        TrySet(["patient/Observation.rs"], patient).ShouldBeFalse();
        TrySet(["user/Observation.rs"], patient).ShouldBeFalse();

        SetHeaders().ShouldBeEmpty();
    }

    [Theory]
    [InlineData("user/Patient.rs")]
    [InlineData("system/Patient.rs")]
    [InlineData("launch/patient")]
    public void NoPatientScopeAndNoPatient_SetsScopeAndIssuerOnly(string scope)
    {
        TrySet([scope], patient: null).ShouldBeTrue();

        SetHeaders().ShouldBe(
            [("X-Authorization-Scope", scope), ("X-Authorization-Issuer", Issuer)],
            ignoreOrder: true);
    }

    [Fact]
    public void ScopesThatCanBeReadOnlyOnce_AreStillPassedOn()
    {
        var once = new Queue<string>(["patient/Observation.rs"]);

        TrySet(ReadOnce(once), "alice-1").ShouldBeTrue();

        SetHeaders().ShouldContain(("X-Authorization-Scope", "patient/Observation.rs"));
    }

    private bool TrySet(IEnumerable<string> scopes, string? patient) => TrySet(_proxyRequest, scopes, Issuer, patient);

    private IEnumerable<(string Name, string Value)> SetHeaders() =>
        _proxyRequest.Headers.NonValidated.Select(header => (header.Key, header.Value.ToString()));

    private static IEnumerable<string> ReadOnce(Queue<string> values)
    {
        while (values.TryDequeue(out var value))
        {
            yield return value;
        }
    }
}

public class UdapProxyTrySetTests : BackendAuthorizationHeadersTrySetTests
{
    protected override bool TrySet(HttpRequestMessage proxyRequest, IEnumerable<string> scopes, string? issuer, string? patient) =>
        global::Udap.Proxy.Server.BackendAuthorizationHeaders.TrySet(proxyRequest, scopes, issuer, patient);
}

public class TefcaProxyTrySetTests : BackendAuthorizationHeadersTrySetTests
{
    protected override bool TrySet(HttpRequestMessage proxyRequest, IEnumerable<string> scopes, string? issuer, string? patient) =>
        global::Tefca.Proxy.Server.BackendAuthorizationHeaders.TrySet(proxyRequest, scopes, issuer, patient);
}

public class MtlsProxyTrySetTests : BackendAuthorizationHeadersTrySetTests
{
    protected override bool TrySet(HttpRequestMessage proxyRequest, IEnumerable<string> scopes, string? issuer, string? patient) =>
        global::mTLS.Proxy.Server.BackendAuthorizationHeaders.TrySet(proxyRequest, scopes, issuer, patient);
}
