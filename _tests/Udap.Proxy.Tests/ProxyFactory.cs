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
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Microsoft.Extensions.Logging;
using Udap.Proxy.Server.IDIPatientMatch;
using Udap.Proxy.Server.Services;
using Serilog;
using Serilog.Core;
using Yarp.ReverseProxy.Forwarder;
using ILogger = Microsoft.Extensions.Logging.ILogger;

// The proxies share Serilog's static logger, so only one may run at a time.
[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace Udap.Proxy.Tests;

/// <summary>
/// An example proxy, started from its own Program.cs with its own routes, in front of a backend that only
/// records what it receives. Nothing leaves the process.
/// </summary>
public abstract class ProxyFactory<TEntryPoint> : WebApplicationFactory<TEntryPoint> where TEntryPoint : class
{
    private const string Issuer = "https://proxy-tests.example.com";
    public const string BackendToken = "backend-token";
    private static readonly SymmetricSecurityKey SigningKey = Key("proxy-tests-signing-key-0123456789-0123456789");
    private static readonly SymmetricSecurityKey UntrustedKey = Key("some-other-signing-key-0123456789-0123456789");

    private readonly RecordingBackend _backend = new();

    // Serilog's static logger outlives a proxy, and a bootstrap logger the last proxy froze stops the next from starting.
    protected ProxyFactory() => Log.Logger = Logger.None;

    public string TokenIssuer => Issuer;

    /// <summary>Settings that let this proxy start and reach the backend without real credentials.</summary>
    protected virtual IEnumerable<KeyValuePair<string, string?>> Settings => [];

    protected virtual void ConfigureProxyServices(IServiceCollection services) { }

    /// <summary>
    /// Sends a GET through the proxy. Returns the headers the backend received.
    /// </summary>
    public async Task<HttpRequestHeaders> SendAsync(
        string path, string? bearerToken, params (string Name, string Value)[] callerHeaders)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);

        if (bearerToken != null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        }

        foreach (var (name, value) in callerHeaders)
        {
            request.Headers.Add(name, value);
        }

        return (await ForwardAsync(request)).Headers;
    }

    /// <summary>
    /// Sends a request through the proxy. Returns the request the backend received.
    /// </summary>
    public Task<HttpRequestMessage> ForwardAsync(HttpRequestMessage request) => ForwardAsync(this, request);

    /// <summary>
    /// The same, through a proxy started with extra configuration.
    /// </summary>
    public async Task<HttpRequestMessage> ForwardAsync(
        HttpRequestMessage request, params (string Key, string Value)[] configuration)
    {
        Log.Logger = Logger.None;
        await using var proxy = WithWebHostBuilder(builder => builder.ConfigureAppConfiguration((_, configurationBuilder) =>
            configurationBuilder.AddInMemoryCollection(
                configuration.Select(setting => new KeyValuePair<string, string?>(setting.Key, setting.Value)))));

        return await ForwardAsync(proxy, request);
    }

    private async Task<HttpRequestMessage> ForwardAsync(
        WebApplicationFactory<TEntryPoint> proxy, HttpRequestMessage request)
    {
        var (response, received) = await ExchangeAsync(proxy, request);
        using var _ = response;

        return received
               ?? throw new InvalidOperationException($"The backend was not called; the proxy answered {response.StatusCode}.");
    }

    /// <summary>
    /// Sends a request the proxy may refuse. Returns its answer, and the request the backend received, or null
    /// when the proxy did not call the backend.
    /// </summary>
    public Task<(HttpResponseMessage Response, HttpRequestMessage? Received)> ExchangeAsync(HttpRequestMessage request) =>
        ExchangeAsync(this, request);

    private async Task<(HttpResponseMessage Response, HttpRequestMessage? Received)> ExchangeAsync(
        WebApplicationFactory<TEntryPoint> proxy, HttpRequestMessage request)
    {
        using var client = proxy.CreateClient();

        _backend.Received = null;
        var response = await client.SendAsync(request);

        return (response, _backend.Received);
    }

    public static string CreateToken(params string[] scopes) => CreateToken(SigningKey, scopes);

    /// <summary>A token the authorization server issued for one patient.</summary>
    public static string CreatePatientToken(string patient, params string[] scopes) =>
        CreateToken(SigningKey, scopes, new Claim("patient", patient));

    /// <summary>A well-formed token the proxy has no reason to believe.</summary>
    public static string CreateForgedToken(params string[] scopes) => CreateToken(UntrustedKey, scopes);

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");

        foreach (var (key, value) in Settings)
        {
            builder.UseSetting(key, value);
        }

        // Last, so a developer's user secrets do not change the outcome.
        builder.ConfigureAppConfiguration((_, configuration) => configuration.AddInMemoryCollection(Settings));

        builder.ConfigureTestServices(services =>
        {
            services.RemoveAll<IForwarderHttpClientFactory>();
            services.AddSingleton<IForwarderHttpClientFactory>(_backend);
            services.PostConfigureAll<JwtBearerOptions>(options =>
            {
                options.Authority = null;
                options.ConfigurationManager = null;
                options.Configuration = new OpenIdConnectConfiguration();
                options.TokenValidationParameters.ValidIssuer = Issuer;
                options.TokenValidationParameters.IssuerSigningKey = SigningKey;
            });

            ConfigureProxyServices(services);
        });
    }

    private static SymmetricSecurityKey Key(string value) => new(Encoding.UTF8.GetBytes(value));

    private static string CreateToken(SecurityKey key, string[] scopes, params Claim[] otherClaims) =>
        new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Subject = new ClaimsIdentity([.. scopes.Select(scope => new Claim("scope", scope)), .. otherClaims]),
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256)
        });

    protected sealed class StubAccessTokenService : IAccessTokenService
    {
        public Task<string?> ResolveAccessTokenAsync(ILogger logger, CancellationToken cancellationToken = default) =>
            Task.FromResult<string?>(BackendToken);
    }

    /// <summary>Takes the place of the HTTP client YARP forwards with.</summary>
    private sealed class RecordingBackend : HttpMessageHandler, IForwarderHttpClientFactory
    {
        public HttpRequestMessage? Received { get; set; }

        public HttpMessageInvoker CreateClient(ForwarderHttpClientContext context) => new(this, disposeHandler: false);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Received = request;

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                RequestMessage = request,
                Content = new StringContent("")
            });
        }
    }
}

public sealed class UdapProxyFactory : ProxyFactory<OperationMiddleware>
{
    protected override void ConfigureProxyServices(IServiceCollection services) =>
        services.Replace(ServiceDescriptor.Singleton<IAccessTokenService, StubAccessTokenService>());
}

public sealed class TefcaProxyFactory : ProxyFactory<global::Tefca.Proxy.Server.ServiceAccountCredentialCache>
{
    protected override IEnumerable<KeyValuePair<string, string?>> Settings => RouteAccessTokens.Settings;
}

public sealed class MtlsProxyFactory : ProxyFactory<global::mTLS.Proxy.Server.ServiceAccountCredentialCache>
{
    // BehindLoadBalancer: the load balancer terminates mTLS, so the proxy loads no server certificate.
    // The routes then name a policy that is not registered, so they are opened here.
    protected override IEnumerable<KeyValuePair<string, string?>> Settings =>
    [
        .. RouteAccessTokens.Settings,
        new("BehindLoadBalancer", "true"),
        new("ReverseProxy:Routes:gFhirLab-route:AuthorizationPolicy", "anonymous"),
        new("ReverseProxy:Routes:gFhirLab-route-base-secured:AuthorizationPolicy", "anonymous")
    ];
}

/// <summary>Gives the routes a configured backend token, in place of a Google service account key.</summary>
internal static class RouteAccessTokens
{
    private static readonly string[] Routes =
        ["gFhirLab-route", "gFhirLab-route-base-secured", "gFhirLab-route-base", "gFhirLab-route-metadata"];

    public static IEnumerable<KeyValuePair<string, string?>> Settings { get; } =
    [
        new("test_backend_token", "backend-token"),
        .. Routes.Select(route =>
            new KeyValuePair<string, string?>($"ReverseProxy:Routes:{route}:MetaData:AccessToken", "test_backend_token"))
    ];
}
