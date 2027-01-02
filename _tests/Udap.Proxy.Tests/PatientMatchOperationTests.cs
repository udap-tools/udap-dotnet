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
using System.Text;
using Shouldly;

namespace Udap.Proxy.Tests;

/// <summary>
/// Udap.Proxy.Server answers the match operations itself. Its search on the FHIR store is held to the caller's token
/// like any forwarded request, and the demographics it handles are not written out.
/// </summary>
public class PatientMatchOperationTests : IClassFixture<UdapProxyFactory>
{
    private const string Match = "/fhir/r4/Patient/$match";
    private const string IdiMatch = "/fhir/r4/Patient/$idi-match";

    private const string BackendBundle =
        """
        {"resourceType":"Bundle","type":"searchset","entry":[{"resource":
          {"resourceType":"Patient","id":"alice-1","name":[{"family":"Storedfamily"}],"birthDate":"1971-02-03"}}]}
        """;

    // What the caller sends and what the store answers.
    private static readonly string[] Demographics =
        ["Sentfamily", "Sentgiven", "1970-01-02", "sent-identifier", "Storedfamily", "1971-02-03"];

    private readonly UdapProxyFactory _proxy;

    public PatientMatchOperationTests(UdapProxyFactory proxy)
    {
        _proxy = proxy;
        _proxy.BackendAnswer = (HttpStatusCode.OK, BackendBundle);
    }

    [Theory]
    [InlineData(Match)]
    [InlineData(IdiMatch)]
    public async Task TokensContext_ReachesTheBackend_AndTheCallersDoesNot(string path)
    {
        var token = UdapProxyFactory.CreatePatientToken("alice-1", "udap", "patient/Patient.rs");

        var (response, received) = await _proxy.ExchangeAsync(Post(path, token,
            ("X-Authorization-Scope", "system/*.cruds"),
            ("X-Authorization-Issuer", "forged"),
            ("X-Authorization-Patient", "bob-1"),
            ("X-Authorization-Subject", "forged"),
            ("X-Consent-Scope", "forged")));
        using var _ = response;

        response.StatusCode.ShouldBe(HttpStatusCode.OK);
        (await response.Content.ReadAsStringAsync()).ShouldContain("Storedfamily");

        // The whole set, so that a header nobody thought of fails the test.
        received.ShouldNotBeNull().Headers.Select(header => (header.Key, header.Value.ShouldHaveSingleItem())).ShouldBe(
            [
                ("Authorization", $"Bearer {UdapProxyFactory.BackendToken}"),
                ("X-Authorization-Scope", "patient/Patient.rs"),
                ("X-Authorization-Issuer", _proxy.TokenIssuer),
                ("X-Authorization-Patient", "alice-1")
            ],
            ignoreOrder: true);
    }

    [Theory]
    [InlineData(Match)]
    [InlineData(IdiMatch)]
    public async Task TokenWithoutAPatient_ReachesTheBackendWithoutOne(string path)
    {
        var token = UdapProxyFactory.CreateToken("system/Patient.rs");

        var (response, received) = await _proxy.ExchangeAsync(Post(path, token, ("X-Authorization-Patient", "bob-1")));
        using var _ = response;

        var headers = received.ShouldNotBeNull().Headers;
        headers.GetValues("X-Authorization-Scope").ShouldBe(["system/Patient.rs"]);
        headers.GetValues("X-Authorization-Issuer").ShouldBe([_proxy.TokenIssuer]);
        headers.Contains("X-Authorization-Patient").ShouldBeFalse();
    }

    [Theory]
    [InlineData(Match)]
    [InlineData(IdiMatch)]
    public async Task PatientScopeWithoutAPatient_IsRefused(string path)
    {
        var (response, received) = await _proxy.ExchangeAsync(Post(path, UdapProxyFactory.CreateToken("patient/Patient.rs")));
        using var _ = response;

        received.ShouldBeNull();
        response.StatusCode.ShouldBe(HttpStatusCode.Forbidden);
        response.Headers.WwwAuthenticate.ShouldHaveSingleItem()
            .Parameter.ShouldNotBeNull().ShouldContain("error=\"insufficient_scope\"");
    }

    [Theory]
    [InlineData(Match, false)]
    [InlineData(IdiMatch, false)]
    [InlineData(Match, true)]
    [InlineData(IdiMatch, true)]
    public async Task CallerWithoutAValidToken_IsRefused(string path, bool forged)
    {
        var token = forged ? UdapProxyFactory.CreateForgedToken("system/*.cruds") : null;

        var (response, received) = await _proxy.ExchangeAsync(Post(path, token));
        using var _ = response;

        received.ShouldBeNull();
        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    // The proxy logs at its most verbose level in these tests.
    [Theory]
    [InlineData(Match)]
    [InlineData(IdiMatch)]
    public async Task Demographics_AreNotWrittenOut(string path)
    {
        var token = UdapProxyFactory.CreateToken("system/Patient.rs");

        var (response, received, output) = await _proxy.ExchangeAndCaptureAsync(Post(path, token));
        using var _ = response;

        received.ShouldNotBeNull().RequestUri!.Query.ShouldContain("family=Sentfamily");
        output.ShouldContain("answered 200 with 1 entries");
        ShouldHoldNothingPrivate(output, token);
    }

    [Theory]
    [InlineData(Match, HttpStatusCode.OK)]
    [InlineData(IdiMatch, HttpStatusCode.OK)]
    [InlineData(Match, HttpStatusCode.Forbidden)]
    [InlineData(IdiMatch, HttpStatusCode.Forbidden)]
    public async Task Demographics_AreNotWrittenOut_WhenTheBackendsAnswerCannotBeUsed(string path, HttpStatusCode status)
    {
        // Cannot be parsed, and the parser's message quotes what it could not parse.
        _proxy.BackendAnswer = (status, BackendBundle.Replace("\"Patient\"", "\"Storedfamily\""));
        var token = UdapProxyFactory.CreateToken("system/Patient.rs");

        var (response, received, output) = await _proxy.ExchangeAndCaptureAsync(Post(path, token));
        using var _ = response;

        received.ShouldNotBeNull();
        (await response.Content.ReadAsStringAsync()).ShouldContain("OperationOutcome");
        output.ShouldContain(" failed: ");
        ShouldHoldNothingPrivate(output, token);
    }

    [Theory]
    [InlineData("not json, about Sentfamily")]
    [InlineData("")]
    [InlineData("[\"Sentfamily\"]")]
    [InlineData("{\"resourceType\":\"Patient\",\"name\":[{\"family\":\"Sentfamily\"}]}")]
    [InlineData("{\"resourceType\":\"Parameters\",\"parameter\":[{\"name\":\"patient\",\"resource\":{\"resourceType\":\"Patient\",\"birthDate\":\"Sentfamily\"}}]}")]
    public async Task BodyThatCannotBeParsed_IsABadRequest_AndNotWrittenOut(string body)
    {
        var token = UdapProxyFactory.CreateToken("system/Patient.rs");
        var request = Post(Match, token);
        request.Content = new StringContent(body, Encoding.UTF8, "application/fhir+json");

        var (response, received, output) = await _proxy.ExchangeAndCaptureAsync(request);
        using var _ = response;

        received.ShouldBeNull();
        response.StatusCode.ShouldBe(HttpStatusCode.BadRequest);
        ShouldHoldNothingPrivate(output, token);
    }

    private static void ShouldHoldNothingPrivate(string output, string token)
    {
        output.ShouldNotContain(token);
        output.ShouldNotContain(UdapProxyFactory.BackendToken);

        foreach (var value in Demographics)
        {
            output.ShouldNotContain(value);
        }
    }

    private static HttpRequestMessage Post(
        string path, string? bearerToken, params (string Name, string Value)[] headers)
    {
        // $match reads the patient from "resource", $idi-match from "patient".
        var parameter = path == Match ? "resource" : "patient";
        var request = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new StringContent(
                $$$"""
                {"resourceType":"Parameters","parameter":[{"name":"{{{parameter}}}","resource":
                  {"resourceType":"Patient","identifier":[{"value":"sent-identifier"}],
                   "name":[{"family":"Sentfamily","given":["Sentgiven"]}],"birthDate":"1970-01-02"}}]}
                """,
                Encoding.UTF8, "application/fhir+json")
        };

        if (bearerToken != null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        }

        foreach (var (name, value) in headers)
        {
            request.Headers.Add(name, value);
        }

        return request;
    }
}
