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

namespace Udap.Proxy.Tests;

/// <summary>
/// The client certificate lets a caller in. A token it also presents reaches the FHIR store as scopes only after the
/// token was validated, and is never written out.
/// </summary>
public class MtlsProxyTokenTests(MtlsProxyFactory proxy) : IClassFixture<MtlsProxyFactory>
{
    public static TheoryData<string, string> UntrustedAuthorization
    {
        get
        {
            string[] scopes = ["system/*.cruds"];
            string[] values =
            [
                $"Bearer {MtlsProxyFactory.CreateForgedToken(scopes)}",
                $"Bearer {MtlsProxyFactory.CreateExpiredToken(scopes)}",
                $"Bearer {MtlsProxyFactory.CreateOtherIssuersToken(scopes)}",
                "Bearer not-a-jwt",
                $"DPoP {MtlsProxyFactory.CreateToken(scopes)}",
                "Basic dXNlcjpwYXNz"
            ];

            var data = new TheoryData<string, string>();
            foreach (var path in new[] { "/fhir/r4/Observation", "/fhir/r4/metadata" })
            {
                foreach (var value in values)
                {
                    data.Add(path, value);
                }
            }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(UntrustedAuthorization))]
    public async Task UntrustedToken_IsRefused_AndNeverWrittenOut(string path, string authorization)
    {
        var (response, received, output) = await proxy.ExchangeAndCaptureAsync(Get(path, authorization));
        using var _ = response;

        received.ShouldBeNull();
        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        response.Headers.WwwAuthenticate.ShouldHaveSingleItem().Scheme.ShouldBe("Bearer");
        output.ShouldNotContain(authorization.Split(' ')[1]);
    }

    [Fact]
    public async Task ClientCertificateWithoutAToken_IsForwardedWithoutAuthorizationContext()
    {
        var received = await proxy.SendAsync("/fhir/r4/Observation", bearerToken: null);

        received.ShouldNotContain(header => header.Key.StartsWith("X-Authorization-"));
    }

    [Fact]
    public async Task ValidToken_NeitherItNorAnyOtherHeaderIsWrittenOut()
    {
        var token = MtlsProxyFactory.CreateToken("system/Observation.rs");
        var request = Get("/fhir/r4/Observation", $"Bearer {token}");
        request.Headers.Add("Cookie", "session=secret-cookie");
        request.Headers.Add("X-Request-Id", "some-request-id");

        var (response, received, output) = await proxy.ExchangeAndCaptureAsync(request);
        using var _ = response;

        received.ShouldNotBeNull().Headers.GetValues("X-Authorization-Scope").ShouldBe(["system/Observation.rs"]);
        // Proves the output was captured.
        output.ShouldContain("/fhir/r4/Observation");
        output.ShouldNotContain(token);
        output.ShouldNotContain("secret-cookie");
        output.ShouldNotContain("some-request-id");
    }

    internal static HttpRequestMessage Get(string path, string authorization)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Authorization = AuthenticationHeaderValue.Parse(authorization);
        return request;
    }
}

public class MtlsProxyWithoutAuthorityTests(MtlsProxyWithoutAuthorityFactory proxy)
    : IClassFixture<MtlsProxyWithoutAuthorityFactory>
{
    [Fact]
    public async Task NoTokenCanBeValidated_SoEveryTokenIsRefused()
    {
        var token = MtlsProxyFactory.CreateToken("system/Observation.rs");

        var (response, received) = await proxy.ExchangeAsync(MtlsProxyTokenTests.Get("/fhir/r4/Observation", $"Bearer {token}"));
        using var _ = response;

        received.ShouldBeNull();
        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }
}
