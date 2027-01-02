#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Http.Headers;
using Shouldly;
using Udap.Proxy.Server.IDIPatientMatch;

namespace Udap.Proxy.Tests;

/// <summary>
/// The FHIR store trusts the proxy's authorization headers, so it must never see a caller's own copy of one.
/// Every example proxy runs the same tests.
/// </summary>
public abstract class BackendAuthorizationHeadersTests<TFactory, TEntryPoint>(TFactory proxy) : IClassFixture<TFactory>
    where TFactory : ProxyFactory<TEntryPoint>
    where TEntryPoint : class
{
    private const string SecuredPath = "/fhir/r4/Observation";
    private const string Forged = "forged-by-caller";

    protected TFactory Proxy { get; } = proxy;

    private static readonly (string, string)[] CallerHeaders =
    [
        ("X-Authorization-Scope", Forged),
        ("X-Authorization-Issuer", Forged),
        ("X-Authorization-Subject", Forged),
        ("X-Authorization-Patient", Forged),
        ("x-authorization-patient", Forged),
        ("X-Authorization-Not-Invented-Yet", Forged),
        ("X-Consent-Scope", Forged),
        ("X-Request-Id", "kept")
    ];

    [Fact]
    public async Task SecuredRoute_BackendSeesOnlyTheTokensContext()
    {
        var token = ProxyFactory<TEntryPoint>.CreateToken("udap", "system/Observation.rs", "system/Patient.rs");

        var received = await Proxy.SendAsync(SecuredPath, token, CallerHeaders);

        ShouldHoldNothingForged(received);
        received.GetValues("X-Authorization-Scope").ShouldBe(["system/Observation.rs system/Patient.rs"]);
        received.GetValues("X-Authorization-Issuer").ShouldBe([Proxy.TokenIssuer]);
        received.GetValues("X-Request-Id").ShouldBe(["kept"]);
    }

    [Theory]
    [InlineData("/fhir/r4")]
    [InlineData("/fhir/r4/metadata")]
    public async Task AnonymousRequest_BackendSeesNoAuthorizationContext(string path)
    {
        var received = await Proxy.SendAsync(path, bearerToken: null, CallerHeaders);

        ShouldHoldNothingForged(received);
        received.Contains("X-Authorization-Scope").ShouldBeFalse();
        received.Contains("X-Authorization-Issuer").ShouldBeFalse();
        received.GetValues("X-Request-Id").ShouldBe(["kept"]);
    }

    private static void ShouldHoldNothingForged(HttpRequestHeaders received) =>
        received.Where(header => header.Value.Any(value => value.Contains(Forged)))
            .Select(header => header.Key)
            .ShouldBeEmpty();
}

public class UdapProxyHeadersTests(UdapProxyFactory proxy)
    : BackendAuthorizationHeadersTests<UdapProxyFactory, OperationMiddleware>(proxy)
{
    [Fact]
    public async Task UntrustedToken_OnAnAnonymousRoute_GivesNoAuthorizationContext()
    {
        var token = UdapProxyFactory.CreateForgedToken("system/*.cruds");

        var received = await Proxy.SendAsync("/fhir/r4/metadata", token);

        received.Contains("X-Authorization-Scope").ShouldBeFalse();
        received.Contains("X-Authorization-Issuer").ShouldBeFalse();
    }
}

public class TefcaProxyHeadersTests(TefcaProxyFactory proxy)
    : BackendAuthorizationHeadersTests<TefcaProxyFactory, global::Tefca.Proxy.Server.ServiceAccountCredentialCache>(proxy)
{
    [Fact]
    public async Task UntrustedToken_OnAnAnonymousRoute_GivesNoAuthorizationContext()
    {
        var token = TefcaProxyFactory.CreateForgedToken("system/*.cruds");

        var received = await Proxy.SendAsync("/fhir/r4/metadata", token);

        received.Contains("X-Authorization-Scope").ShouldBeFalse();
        received.Contains("X-Authorization-Issuer").ShouldBeFalse();
    }
}

public class MtlsProxyHeadersTests(MtlsProxyFactory proxy)
    : BackendAuthorizationHeadersTests<MtlsProxyFactory, global::mTLS.Proxy.Server.ServiceAccountCredentialCache>(proxy);
