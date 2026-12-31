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
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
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
using Microsoft.Extensions.Options;
using Udap.Proxy.Server.IDIPatientMatch;
using Udap.Proxy.Server.Services;
using Serilog;
using Serilog.Core;
using Yarp.ReverseProxy.Forwarder;
using ILogger = Microsoft.Extensions.Logging.ILogger;
using OperationOutcome = Hl7.Fhir.Model.OperationOutcome;
using Parameters = Hl7.Fhir.Model.Parameters;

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

    /// <summary>False leaves the proxy with nothing but its own configuration to validate a token with.</summary>
    protected virtual bool TrustsTestTokens => true;

    protected virtual void ConfigureProxyServices(IServiceCollection services) { }

    /// <summary>The status and body the backend answers with.</summary>
    public (HttpStatusCode Status, string Body) BackendAnswer
    {
        get => _backend.Answer;
        set => _backend.Answer = value;
    }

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

    /// <summary>
    /// The same, and returns everything the proxy wrote to the console meanwhile, which is also where it logs.
    /// </summary>
    public async Task<(HttpResponseMessage Response, HttpRequestMessage? Received, string Output)> ExchangeAndCaptureAsync(
        HttpRequestMessage request)
    {
        // Started first: what a proxy writes while starting is not about the request.
        _ = Server;

        var console = Console.Out;
        await using var output = new StringWriter();
        Console.SetOut(TextWriter.Synchronized(output));

        try
        {
            var (response, received) = await ExchangeAsync(request);
            return (response, received, output.ToString());
        }
        finally
        {
            Console.SetOut(console);
        }
    }

    public static string CreateToken(params string[] scopes) => CreateToken(SigningKey, scopes);

    /// <summary>A token the authorization server issued for one patient.</summary>
    public static string CreatePatientToken(string patient, params string[] scopes) =>
        CreateToken(SigningKey, scopes, new Claim("patient", patient));

    /// <summary>A well-formed token the proxy has no reason to believe.</summary>
    public static string CreateForgedToken(params string[] scopes) => CreateToken(UntrustedKey, scopes);

    /// <summary>A token the authorization server did issue, no longer valid.</summary>
    public static string CreateExpiredToken(params string[] scopes) =>
        CreateToken(SigningKey, Issuer, DateTime.UtcNow.AddHours(-1), scopes);

    /// <summary>A token signed with the right key by an issuer the proxy does not know.</summary>
    public static string CreateOtherIssuersToken(params string[] scopes) =>
        CreateToken(SigningKey, "https://other-issuer.example.com", DateTime.UtcNow.AddMinutes(5), scopes);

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
            services.ConfigureHttpClientDefaults(client => client.ConfigurePrimaryHttpMessageHandler(() => _backend));

            if (TrustsTestTokens)
            {
                services.PostConfigureAll<JwtBearerOptions>(options =>
                {
                    options.Authority = null;
                    options.ConfigurationManager = null;
                    options.Configuration = new OpenIdConnectConfiguration();
                    options.TokenValidationParameters.ValidIssuer = Issuer;
                    options.TokenValidationParameters.IssuerSigningKey = SigningKey;
                });
            }

            ConfigureProxyServices(services);
        });
    }

    private static SymmetricSecurityKey Key(string value) => new(Encoding.UTF8.GetBytes(value));

    private static string CreateToken(SecurityKey key, string[] scopes, params Claim[] otherClaims) =>
        CreateToken(key, Issuer, DateTime.UtcNow.AddMinutes(5), scopes, otherClaims);

    private static string CreateToken(
        SecurityKey key, string issuer, DateTime expires, string[] scopes, params Claim[] otherClaims) =>
        new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Subject = new ClaimsIdentity([.. scopes.Select(scope => new Claim("scope", scope)), .. otherClaims]),
            NotBefore = expires.AddHours(-1),
            Expires = expires,
            SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256)
        });

    protected sealed class StubAccessTokenService : IAccessTokenService
    {
        public Task<string?> ResolveAccessTokenAsync(ILogger logger, CancellationToken cancellationToken = default) =>
            Task.FromResult<string?>(BackendToken);
    }

    /// <summary>Takes the place of the HTTP client YARP forwards with, and of every other one the proxy uses.</summary>
    private sealed class RecordingBackend : HttpMessageHandler, IForwarderHttpClientFactory
    {
        public HttpRequestMessage? Received { get; set; }

        public (HttpStatusCode Status, string Body) Answer { get; set; } = (HttpStatusCode.OK, "");

        public HttpMessageInvoker CreateClient(ForwarderHttpClientContext context) => new(this, disposeHandler: false);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Received = request;

            return Task.FromResult(new HttpResponseMessage(Answer.Status)
            {
                RequestMessage = request,
                Content = new StringContent(Answer.Body)
            });
        }
    }
}

public sealed class UdapProxyFactory : ProxyFactory<OperationMiddleware>
{
    protected override void ConfigureProxyServices(IServiceCollection services)
    {
        services.Replace(ServiceDescriptor.Singleton<IAccessTokenService, StubAccessTokenService>());

        // The operations as they are, without the FHIR packages their profile validation loads: those are not in the
        // repository. Udap.Idi.Patient.Match.Tests covers that validation.
        services.RemoveAll<IFhirOperation>();
        services.AddSingleton<IFhirOperation>(provider =>
            ActivatorUtilities.CreateInstance<OpMatch>(provider, new AnyParametersValidator()));
        services.AddSingleton<IFhirOperation>(provider =>
            ActivatorUtilities.CreateInstance<OpIdiMatch>(provider, new AnyParametersValidator()));
    }

    private sealed class AnyParametersValidator : IPatientMatchInValidator
    {
        public Task<OperationOutcome?> Validate(Parameters parameters) => Task.FromResult<OperationOutcome?>(null);
    }
}

public sealed class TefcaProxyFactory : ProxyFactory<global::Tefca.Proxy.Server.ServiceAccountCredentialCache>
{
    protected override IEnumerable<KeyValuePair<string, string?>> Settings => RouteAccessTokens.Settings;
}

public class MtlsProxyFactory : ProxyFactory<global::mTLS.Proxy.Server.ServiceAccountCredentialCache>
{
    // BehindLoadBalancer: the load balancer terminates mTLS, so the proxy loads no server certificate.
    // The client certificate, and the policy the routes name, are stood in for below.
    protected override IEnumerable<KeyValuePair<string, string?>> Settings =>
    [
        .. RouteAccessTokens.Settings,
        new("BehindLoadBalancer", "true")
    ];

    protected override void ConfigureProxyServices(IServiceCollection services)
    {
        services.AddAuthentication(ClientCertificateStub.Scheme)
            .AddScheme<AuthenticationSchemeOptions, ClientCertificateStub>(ClientCertificateStub.Scheme, null);
        services.AddAuthorizationBuilder()
            .AddPolicy("mTLS_Policy", policy => policy.RequireAuthenticatedUser());
    }

    /// <summary>Every caller has presented a client certificate the proxy accepts.</summary>
    private sealed class ClientCertificateStub(
        IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        public const string Scheme = "ClientCertificateStub";

        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var certificate = new ClaimsIdentity([new Claim(ClaimTypes.Name, "client-certificate")], Scheme);
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(certificate), Scheme)));
        }
    }
}

/// <summary>The mTLS proxy, deployed without the setting that says whose tokens to accept.</summary>
public sealed class MtlsProxyWithoutAuthorityFactory : MtlsProxyFactory
{
    protected override IEnumerable<KeyValuePair<string, string?>> Settings => [.. base.Settings, new("Jwt:Authority", "")];

    protected override bool TrustsTestTokens => false;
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
