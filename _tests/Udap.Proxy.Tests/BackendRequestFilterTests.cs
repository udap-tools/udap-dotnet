#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net.Http.Headers;
using Microsoft.AspNetCore.WebUtilities;
using Shouldly;
using Udap.Proxy.Server;
using Udap.Proxy.Server.IDIPatientMatch;

namespace Udap.Proxy.Tests;

/// <summary>
/// The FHIR store receives only the headers and query parameters a FHIR client needs. Every example proxy runs the
/// same tests.
/// </summary>
public abstract class BackendRequestFilterTests<TFactory, TEntryPoint>(TFactory proxy) : IClassFixture<TFactory>
    where TFactory : ProxyFactory<TEntryPoint>
    where TEntryPoint : class
{
    private const string SecuredPath = "/fhir/r4/Observation";
    private const string AlsoAllowed = BackendRequestFilter.AlsoAllowedHeadersKey;

    private static string Token => ProxyFactory<TEntryPoint>.CreateToken("system/Observation.rs");

    [Theory]
    [InlineData("Accept", "application/fhir+json")]
    [InlineData("Accept-Charset", "utf-8")]
    [InlineData("Accept-Encoding", "gzip")]
    [InlineData("Accept-Language", "en-US")]
    [InlineData("If-Match", "W/\"3\"")]
    [InlineData("If-Modified-Since", "Thu, 31 Dec 2026 00:00:00 GMT")]
    [InlineData("If-None-Exist", "identifier=urn:oid:1.2|3")]
    [InlineData("If-None-Match", "W/\"3\"")]
    [InlineData("Prefer", "return=minimal")]
    [InlineData("prefer", "return=minimal")]
    [InlineData("traceparent", "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")]
    [InlineData("tracestate", "vendor=value")]
    [InlineData("User-Agent", "proxy-tests/1.0")]
    [InlineData("X-Request-Id", "42")]
    public async Task AllowedHeader_ReachesTheBackend(string name, string value)
    {
        var received = await proxy.ForwardAsync(Get(SecuredPath, Token, (name, value)));

        received.Headers.NonValidated[name].ToString().ShouldBe(value);
    }

    [Fact]
    public async Task ContentHeaders_ReachTheBackend()
    {
        var content = new ByteArrayContent([1, 2, 3]);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/fhir+json");
        content.Headers.ContentEncoding.Add("gzip");
        var request = new HttpRequestMessage(HttpMethod.Post, SecuredPath) { Content = content };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);

        var received = await proxy.ForwardAsync(request);

        received.Method.ShouldBe(HttpMethod.Post);
        received.Content.ShouldNotBeNull();
        received.Content.Headers.ContentType?.MediaType.ShouldBe("application/fhir+json");
        received.Content.Headers.ContentEncoding.ShouldBe(["gzip"]);
        received.Content.Headers.ContentLength.ShouldBe(3);
    }

    [Theory]
    [InlineData(SecuredPath, true)]
    [InlineData("/fhir/r4", false)]
    [InlineData("/fhir/r4/metadata", false)]
    public async Task OtherHeaders_DoNotReachTheBackend(string path, bool authenticated)
    {
        var received = await proxy.ForwardAsync(Get(path, authenticated ? Token : null,
            ("X-HTTP-Method-Override", "DELETE"),
            ("X-Goog-User-Project", "someone-elses-project"),
            ("X-Goog-Request-Reason", "text for the audit log"),
            ("X-Goog-Api-Key", "key"),
            ("Cookie", "session=1"),
            ("DPoP", "proof"),
            ("X-Whatever", "1"),
            ("Content-Language", "en"),
            ("Accept", "application/fhir+json")));

        // The whole set, so that a header nobody thought of fails the test.
        string[] expected = ["Accept", "Authorization", "X-Forwarded-Host", "X-Forwarded-Proto"];
        string[] fromToken = authenticated ? ["X-Authorization-Issuer", "X-Authorization-Scope"] : [];

        received.Headers.Select(header => header.Key).ShouldBe(expected.Concat(fromToken), ignoreOrder: true);
        received.Headers.Authorization?.ToString().ShouldBe($"Bearer {ProxyFactory<TEntryPoint>.BackendToken}");
        received.Content.ShouldNotBeNull();
        received.Content.Headers.Select(header => header.Key).ShouldBe(["Content-Length"]);
    }

    [Fact]
    public async Task ConfiguredHeader_ReachesTheBackend_UnlessItIsNeverForwarded()
    {
        string[] refused =
            ["X-Authorization-Patient", "X-Consent-Scope", "x-http-method-override", "Cookie", "DPoP", "Authorization"];

        var received = await proxy.ForwardAsync(
            Get(SecuredPath, Token,
                ("X-Provenance", "kept"),
                ("X-Whatever", "dropped"),
                ("Prefer", "return=minimal"),
                ("X-Authorization-Patient", "forged"),
                ("X-Consent-Scope", "forged"),
                ("X-HTTP-Method-Override", "DELETE"),
                ("Cookie", "session=1"),
                ("DPoP", "proof")),
            [
                ($"{AlsoAllowed}:0", "x-provenance"),
                .. refused.Select((name, index) => ($"{AlsoAllowed}:{index + 1}", name))
            ]);

        received.Headers.GetValues("X-Provenance").ShouldBe(["kept"]);
        received.Headers.GetValues("Prefer").ShouldBe(["return=minimal"]);
        received.Headers.Contains("X-Whatever").ShouldBeFalse();
        received.Headers.Authorization?.ToString().ShouldBe($"Bearer {ProxyFactory<TEntryPoint>.BackendToken}");

        foreach (var name in refused.Except(["Authorization"]))
        {
            received.Headers.Contains(name).ShouldBeFalse(name);
        }
    }

    [Fact]
    public async Task RoutesOwnTransforms_KeepWhatTheySet_ButCannotCopyAReservedHeader()
    {
        const string transforms = "ReverseProxy:Routes:gFhirLab-route:Transforms";

        var received = await proxy.ForwardAsync(
            Get(SecuredPath, Token, ("X-Set-By-Route", "caller"), ("X-HTTP-Method-Override", "DELETE")),
            ($"{transforms}:1:RequestHeader", "X-Set-By-Route"),
            ($"{transforms}:1:Set", "route"),
            ($"{transforms}:2:RequestHeadersAllowed", "X-HTTP-Method-Override"));

        received.Headers.GetValues("X-Set-By-Route").ShouldBe(["route"]);
        received.Headers.Contains("X-HTTP-Method-Override").ShouldBeFalse();
    }

    [Theory]
    [InlineData("access_token")]
    [InlineData("oauth_token")]
    [InlineData("key")]
    [InlineData("KEY")]
    [InlineData("k%65y")]
    [InlineData("$key")]
    [InlineData("%24key")]
    [InlineData("$userProject")]
    [InlineData("quotaUser")]
    [InlineData("callback")]
    [InlineData("$callback")]
    [InlineData("$ct")]
    [InlineData("fields")]
    [InlineData("$fields")]
    [InlineData("alt")]
    [InlineData("$alt")]
    [InlineData("upload_protocol")]
    [InlineData("uploadType")]
    [InlineData("prettyPrint")]
    [InlineData("$prettyPrint")]
    [InlineData("$.xgafv")]
    [InlineData("$httpMethod")]
    [InlineData("$httpHeaders")]
    public async Task SystemParameter_DoesNotReachTheBackend(string name)
    {
        var received = await proxy.ForwardAsync(Get($"{SecuredPath}?{name}=1&_count=5&{name}=2", Token));

        received.RequestUri!.Query.ShouldBe("?_count=5");
    }

    [Theory]
    [InlineData("/fhir/r4")]
    [InlineData("/fhir/r4/metadata")]
    public async Task SystemParameter_OnAnAnonymousRoute_DoesNotReachTheBackend(string path)
    {
        var received = await proxy.ForwardAsync(Get($"{path}?$httpMethod=DELETE&_format=json", bearerToken: null));

        received.RequestUri!.Query.ShouldBe("?_format=json");
    }

    private const string Search =
        "date=ge2026-01-01&date=lt2027-01-01&_include=Observation:subject&_include=Observation:performer" +
        "&subject:Patient.name:exact=O%27Neil%20%26%20Sons%3D1&code=http%3A%2F%2Floinc.org%7C1234-5,5678-9" +
        "&code-value-quantity=8480-6$gt140&note=1%2B1&_page_token=Cj%3D%3D&monkey=1";

    [Fact]
    public async Task Search_ReachesTheBackendUnchanged()
    {
        var received = await proxy.ForwardAsync(Get($"{SecuredPath}?{Search}", Token));

        received.RequestUri!.Query.ShouldBe($"?{Search}");
    }

    [Fact]
    public async Task Search_KeepsItsMeaning_WhenASystemParameterIsRemoved()
    {
        var received = await proxy.ForwardAsync(Get($"{SecuredPath}?{Search}&$httpMethod=DELETE", Token));

        // The query string is written anew, so the encoding may differ but not what it decodes to.
        var expected = QueryHelpers.ParseQuery(Search);
        var actual = QueryHelpers.ParseQuery(received.RequestUri!.Query);

        actual.Keys.ShouldBe(expected.Keys, ignoreOrder: true);

        foreach (var (name, values) in expected)
        {
            actual[name].ToArray().ShouldBe(values.ToArray(), name);
        }
    }

    private static HttpRequestMessage Get(
        string pathAndQuery, string? bearerToken, params (string Name, string Value)[] headers)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, pathAndQuery);

        if (bearerToken != null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        }

        foreach (var (name, value) in headers)
        {
            if (!request.Headers.TryAddWithoutValidation(name, value))
            {
                request.Content ??= new ByteArrayContent([]);
                request.Content.Headers.TryAddWithoutValidation(name, value).ShouldBeTrue(name);
            }
        }

        return request;
    }
}

public class UdapProxyRequestFilterTests(UdapProxyFactory proxy)
    : BackendRequestFilterTests<UdapProxyFactory, OperationMiddleware>(proxy);

public class TefcaProxyRequestFilterTests(TefcaProxyFactory proxy)
    : BackendRequestFilterTests<TefcaProxyFactory, global::Tefca.Proxy.Server.ServiceAccountCredentialCache>(proxy);

public class MtlsProxyRequestFilterTests(MtlsProxyFactory proxy)
    : BackendRequestFilterTests<MtlsProxyFactory, global::mTLS.Proxy.Server.ServiceAccountCredentialCache>(proxy);
