#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Udap.Client;

namespace Udap.Common.Tests.Client;

public class HttpClientBuilderExtensionsTests
{
    [Fact]
    public void RequireTls13_RestrictsTheUdapClientsPrimaryHandler()
    {
        var services = new ServiceCollection();
        var name = services.AddUdapClient().RequireTls13().Name;

        Assert.Equal(SslProtocols.Tls13, AllowedProtocols(PrimaryHandler(services, name)));
    }

    [Fact]
    public void WithoutRequireTls13_TheSystemDefaultsApply()
    {
        var services = new ServiceCollection();
        var name = services.AddUdapClient().Name;

        Assert.Equal(SslProtocols.None, AllowedProtocols(PrimaryHandler(services, name)));
    }

    [Fact]
    public void RequireTls13_RestrictsAnHttpClientHandlerSetEarlier()
    {
        var services = new ServiceCollection();
        services.AddHttpClient("custom")
            .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false })
            .RequireTls13();

        var handler = Assert.IsType<HttpClientHandler>(PrimaryHandler(services, "custom"));
        Assert.Equal(SslProtocols.Tls13, handler.SslProtocols);
        Assert.False(handler.AllowAutoRedirect);
    }

    [Fact]
    public void RequireTls13_RefusesAPrimaryHandlerItCannotRestrict()
    {
        var services = new ServiceCollection();
        services.AddHttpClient("custom")
            .ConfigurePrimaryHttpMessageHandler(() => new UnknownHandler())
            .RequireTls13();

        var error = Assert.Throws<InvalidOperationException>(() => PrimaryHandler(services, "custom"));
        Assert.Contains("custom", error.Message);
    }

    private static HttpMessageHandler PrimaryHandler(IServiceCollection services, string name)
    {
        var factory = services.BuildServiceProvider().GetRequiredService<IHttpMessageHandlerFactory>();
        HttpMessageHandler handler = factory.CreateHandler(name);

        while (handler is DelegatingHandler delegating)
        {
            handler = delegating.InnerHandler!;
        }

        return handler;
    }

    private static SslProtocols AllowedProtocols(HttpMessageHandler handler) => handler switch
    {
        SocketsHttpHandler sockets => sockets.SslOptions.EnabledSslProtocols,
        HttpClientHandler client => client.SslProtocols,
        _ => throw new InvalidOperationException($"Unexpected primary handler {handler.GetType()}")
    };

    private sealed class UnknownHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => throw new NotSupportedException();
    }
}
