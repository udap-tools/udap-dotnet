#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using Duende.IdentityModel.Client;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Udap.Client;
using Udap.Client.Configuration;
using Udap.Common.Certificates;
using Udap.Model;

namespace Udap.Common.Tests.Client;

/// <summary>
/// <see cref="UdapClient.PushAuthorizationRequest"/> only posts to the PAR endpoint the server signed.
/// </summary>
public class UdapClientPushAuthorizationRequestTests
{
    private const string SignedParEndpoint = "https://as.example/connect/par";

    [Fact]
    public async Task SendsToTheSignedEndpoint()
    {
        var handler = new RecordingHandler(HttpStatusCode.Created,
            """{"request_uri":"urn:ietf:params:oauth:request_uri:abc","expires_in":60}""");
        var client = CreateClient(handler);
        client.UdapServerMetadata = new UdapMetadata { PushedAuthorizationRequestEndpoint = SignedParEndpoint };
        var errors = new List<string>();
        client.TokenError += errors.Add;

        var response = await client.PushAuthorizationRequest(Request(SignedParEndpoint));

        Assert.False(response.IsError);
        Assert.Equal("urn:ietf:params:oauth:request_uri:abc", response.RequestUri);
        Assert.Equal(60, response.ExpiresIn);
        Assert.Equal(SignedParEndpoint, handler.Requests.Single());
        Assert.Empty(errors);
    }

    [Fact]
    public async Task DoesNotSendBeforeMetadataIsValidated()
    {
        var handler = new RecordingHandler(HttpStatusCode.Created, "{}");
        var client = CreateClient(handler);
        var errors = new List<string>();
        client.TokenError += errors.Add;

        var response = await client.PushAuthorizationRequest(Request(SignedParEndpoint));

        Assert.True(response.IsError);
        Assert.Contains("ValidateResource", response.Error);
        Assert.Empty(handler.Requests);
        Assert.Single(errors);
    }

    [Fact]
    public async Task DoesNotSendWhenTheServerSignedNoParEndpoint()
    {
        var handler = new RecordingHandler(HttpStatusCode.Created, "{}");
        var client = CreateClient(handler);
        client.UdapServerMetadata = new UdapMetadata { TokenEndpoint = "https://as.example/connect/token" };
        var errors = new List<string>();
        client.TokenError += errors.Add;

        var response = await client.PushAuthorizationRequest(Request(SignedParEndpoint));

        Assert.True(response.IsError);
        Assert.Contains("signed_metadata", response.Error);
        Assert.Empty(handler.Requests);
        Assert.Single(errors);
    }

    [Theory]
    [InlineData("https://evil.example/connect/par")]
    [InlineData("https://as.example/connect/par/")]
    [InlineData("https://AS.example/connect/par")]
    public async Task DoesNotSendToAnyOtherEndpoint(string address)
    {
        var handler = new RecordingHandler(HttpStatusCode.Created, "{}");
        var client = CreateClient(handler);
        client.UdapServerMetadata = new UdapMetadata { PushedAuthorizationRequestEndpoint = SignedParEndpoint };
        var errors = new List<string>();
        client.TokenError += errors.Add;

        var response = await client.PushAuthorizationRequest(Request(address));

        Assert.True(response.IsError);
        Assert.Contains(address, response.Error);
        Assert.Empty(handler.Requests);
        Assert.Single(errors);
    }

    [Fact]
    public async Task ReportsAServerRefusalThroughTokenError()
    {
        var handler = new RecordingHandler(HttpStatusCode.BadRequest,
            """{"error":"invalid_request","error_description":"state is required"}""");
        var client = CreateClient(handler);
        client.UdapServerMetadata = new UdapMetadata { PushedAuthorizationRequestEndpoint = SignedParEndpoint };
        var errors = new List<string>();
        client.TokenError += errors.Add;

        var response = await client.PushAuthorizationRequest(Request(SignedParEndpoint));

        Assert.True(response.IsError);
        Assert.Equal("invalid_request", response.Error);
        Assert.Single(handler.Requests);
        Assert.Contains("invalid_request", errors.Single());
        Assert.Contains("state is required", errors.Single());
    }

    private static PushedAuthorizationRequest Request(string address) => new()
    {
        Address = address,
        ClientId = "client",
        ClientCredentialStyle = ClientCredentialStyle.PostBody,
        ResponseType = "code",
        Scope = "openid",
        RedirectUri = "https://client.example/callback",
        State = "state"
    };

    private static UdapClient CreateClient(HttpMessageHandler handler)
    {
        var validator = new UdapClientDiscoveryValidator(
            new TrustChainValidator(new ChainProblemStatus(), false, NullLogger<TrustChainValidator>.Instance),
            NullLogger<UdapClientDiscoveryValidator>.Instance,
            null);

        var options = Substitute.For<IOptionsMonitor<UdapClientOptions>>();
        options.CurrentValue.Returns(new UdapClientOptions());

        return new UdapClient(new HttpClient(handler), validator, options, NullLogger<UdapClient>.Instance);
    }

    private sealed class RecordingHandler(HttpStatusCode status, string body) : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!.OriginalString);

            return Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json")
            });
        }
    }
}
