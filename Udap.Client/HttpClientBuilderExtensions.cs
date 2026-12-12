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

namespace Udap.Client;

/// <summary>
/// Transport options for the HTTP clients that carry UDAP traffic.
/// </summary>
public static class HttpClientBuilderExtensions
{
    /// <summary>
    /// Restricts the client's primary handler to TLS 1.3. A server that can't negotiate TLS 1.3 is refused.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Opt-in: without it the operating system's defaults apply. Call it after any
    /// <c>ConfigurePrimaryHttpMessageHandler(() =&gt; ...)</c> that replaces the primary handler, which would otherwise
    /// replace the restricted one. The primary handler must be a <see cref="SocketsHttpHandler"/> or an
    /// <see cref="HttpClientHandler"/>; anything else throws when the handler is built rather than silently
    /// leaving older protocols enabled.
    /// </para>
    /// <para>
    /// This sets the protocol version only. The key exchange, including a hybrid post-quantum group such as
    /// X25519MLKEM768, is chosen by the platform's TLS library (OpenSSL on Linux) and .NET has no API to require one.
    /// On Linux, restrict the groups with an OpenSSL configuration (<c>OPENSSL_CONF</c>), which needs OpenSSL 3.5 or
    /// later for ML-KEM. TLS 1.3 on Windows needs Windows 11 or Windows Server 2022.
    /// </para>
    /// </remarks>
    /// <example>
    /// <code>
    /// services.AddUdapClient().RequireTls13();
    /// </code>
    /// </example>
    /// <param name="builder">The HTTP client builder, for example the one <see cref="ServiceCollectionExtensions.AddUdapClient"/> returns.</param>
    /// <returns>The same builder, for chaining.</returns>
    public static IHttpClientBuilder RequireTls13(this IHttpClientBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        return builder.ConfigurePrimaryHttpMessageHandler((handler, _) =>
        {
            switch (handler)
            {
                case SocketsHttpHandler sockets:
                    sockets.SslOptions.EnabledSslProtocols = SslProtocols.Tls13;
                    break;
                case HttpClientHandler client:
                    client.SslProtocols = SslProtocols.Tls13;
                    break;
                default:
                    throw new InvalidOperationException(
                        $"RequireTls13 can't restrict the primary handler of HTTP client '{builder.Name}': " +
                        $"{handler.GetType().FullName} is neither a SocketsHttpHandler nor an HttpClientHandler.");
            }
        });
    }
}
