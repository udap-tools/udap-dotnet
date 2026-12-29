#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Net;
using System.Net.Mail;
using System.Threading.Channels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Udap.UI.AspNetIdentity.Accounts;

/// <summary>Sends the account emails: confirm your address, reset your password.</summary>
public interface IUdapEmailSender
{
    Task SendAsync(string to, string subject, string body, CancellationToken ct = default);
}

/// <summary>
/// Writes the email to the log and sends nothing. The default, for a developer's own machine: the link a
/// person would have received is in the log. A server that is not in development and uses it cannot confirm
/// anyone's address.
/// </summary>
public class LoggingEmailSender : IUdapEmailSender
{
    private readonly ILogger<LoggingEmailSender> _logger;

    public LoggingEmailSender(ILogger<LoggingEmailSender> logger)
    {
        _logger = logger;
    }

    public Task SendAsync(string to, string subject, string body, CancellationToken ct = default)
    {
        _logger.LogWarning("No email service is configured. Email to {To}, \"{Subject}\":\n{Body}", to, subject, body);

        return Task.CompletedTask;
    }
}

/// <summary>
/// Account emails waiting to be sent. They are sent in the background, so that how long a form takes to
/// answer does not tell whether the address has an account, and a slow mail server does not hold the page.
/// An email that cannot be sent is logged and dropped; the person asks again.
/// </summary>
public class UdapEmailOutbox : BackgroundService
{
    private readonly Channel<(string To, string Subject, string Body)> _queue =
        Channel.CreateBounded<(string, string, string)>(new BoundedChannelOptions(500) { FullMode = BoundedChannelFullMode.DropWrite });
    private readonly IServiceScopeFactory _scopes;
    private readonly ILogger<UdapEmailOutbox> _logger;

    public UdapEmailOutbox(IServiceScopeFactory scopes, ILogger<UdapEmailOutbox> logger)
    {
        _scopes = scopes;
        _logger = logger;
    }

    /// <summary>Queues an email. False when the queue is full and the email was dropped.</summary>
    public bool Post(string to, string subject, string body)
    {
        return _queue.Writer.TryWrite((to, subject, body));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var (to, subject, body) in _queue.Reader.ReadAllAsync(stoppingToken))
        {
            try
            {
                using var scope = _scopes.CreateScope();
                await scope.ServiceProvider.GetRequiredService<IUdapEmailSender>().SendAsync(to, subject, body, stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogError(ex, "Could not send the email \"{Subject}\"", subject);
            }
        }
    }
}

/// <summary>Where and as whom <see cref="SmtpEmailSender"/> sends. Any provider that offers SMTP fits.</summary>
public class UdapSmtpOptions
{
    /// <summary>Configuration section name used by the example servers.</summary>
    public const string SectionName = "Smtp";

    public string? Host { get; set; }

    /// <summary>Default 587, the submission port, with STARTTLS.</summary>
    public int Port { get; set; } = 587;

    public string? UserName { get; set; }

    public string? Password { get; set; }

    /// <summary>The address the emails come from, for example <c>no-reply@example.org</c>.</summary>
    public string? From { get; set; }

    /// <summary>The name shown beside <see cref="From"/>.</summary>
    public string? FromName { get; set; }

    /// <summary>Encrypt the connection. Default true; turn off only for a local test server.</summary>
    public bool UseTls { get; set; } = true;

    public bool IsConfigured => !string.IsNullOrWhiteSpace(Host) && !string.IsNullOrWhiteSpace(From);
}

/// <summary>Sends plain-text email through an SMTP server.</summary>
public class SmtpEmailSender : IUdapEmailSender
{
    private readonly IOptionsMonitor<UdapSmtpOptions> _options;

    public SmtpEmailSender(IOptionsMonitor<UdapSmtpOptions> options)
    {
        _options = options;
    }

    public async Task SendAsync(string to, string subject, string body, CancellationToken ct = default)
    {
        var options = _options.CurrentValue;

        if (!options.IsConfigured)
        {
            throw new InvalidOperationException("The SMTP host and the From address are not configured.");
        }

        using var client = new SmtpClient(options.Host!, options.Port) { EnableSsl = options.UseTls };

        if (!string.IsNullOrEmpty(options.UserName))
        {
            client.Credentials = new NetworkCredential(options.UserName, options.Password);
        }

        using var message = new MailMessage(
            new MailAddress(options.From!, options.FromName),
            new MailAddress(to))
        {
            Subject = subject,
            Body = body,
            IsBodyHtml = false
        };

        await client.SendMailAsync(message, ct);
    }
}
