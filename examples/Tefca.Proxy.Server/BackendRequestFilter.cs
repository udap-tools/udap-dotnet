#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Collections.Frozen;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.WebUtilities;
using Yarp.ReverseProxy.Transforms;
using Yarp.ReverseProxy.Transforms.Builder;

namespace Tefca.Proxy.Server;

/// <summary>
/// Decides what a caller may send to the backend FHIR store, which obeys headers and query parameters that have
/// nothing to do with FHIR and trusts them because they arrive with the proxy's own credential. Headers are an
/// allow-list. Query parameters are a block-list, because FHIR search parameters are open-ended.
/// <para>
/// Each example proxy has its own copy of this file: a proxy's container image is built from its project folder
/// alone. Udap.Proxy.Tests runs the same tests against every copy.
/// </para>
/// </summary>
public sealed class BackendRequestFilter : RequestTransform
{
    /// <summary>Configuration key: an array of header names to forward besides the default ones.</summary>
    public const string AlsoAllowedHeadersKey = "BackendRequest:AlsoAllowedHeaders";

    private static readonly string[] DefaultAllowedHeaders =
    [
        "Accept",
        "Accept-Charset",
        "Accept-Encoding",
        "Accept-Language",
        "Content-Encoding",
        "Content-Length",
        "Content-Type",
        "If-Match",
        "If-Modified-Since",
        "If-None-Exist",
        "If-None-Match",
        "Prefer",
        "traceparent",
        "tracestate",
        "User-Agent",
        "X-Request-Id",

        // Left for YARP, which replaces it with the backend's host unless a route says otherwise.
        "Host"
    ];

    // The caller's credentials are for the proxy. Configuration cannot allow them.
    private static readonly string[] CallerCredentialHeaders = ["Authorization", "Cookie", "DPoP"];

    // The query parameters every method of the Cloud Healthcare API accepts, from its discovery document. No FHIR R4
    // or R4B search parameter has one of these names. Google does not document whether it ignores case, so this does.
    private static readonly FrozenSet<string>.AlternateLookup<ReadOnlySpan<char>> SystemParameters =
        new[]
        {
            "access_token",
            "alt",
            "callback",
            "fields",
            "key",
            "oauth_token",
            "prettyPrint",
            "quotaUser",
            "uploadType",
            "upload_protocol"
        }.ToFrozenSet(StringComparer.OrdinalIgnoreCase).GetAlternateLookup<ReadOnlySpan<char>>();

    private readonly FrozenSet<string> _allowedHeaders;

    private BackendRequestFilter(IEnumerable<string> alsoAllowedHeaders) =>
        _allowedHeaders = DefaultAllowedHeaders
            .Concat(alsoAllowedHeaders.Select(name => name.Trim()))
            .Except(CallerCredentialHeaders, StringComparer.OrdinalIgnoreCase)
            .Where(name => !BackendAuthorizationHeaders.IsReserved(name))
            .ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Adds the filter to a route. Call it for every route, before adding a transform that sets a header.
    /// </summary>
    public static void AddTo(TransformBuilderContext route, IConfiguration configuration)
    {
        var alsoAllowed = configuration.GetSection(AlsoAllowedHeadersKey).Get<string[]>() ?? [];

        // First, so it sees only what YARP copied from the caller and leaves alone what the route's own transforms set.
        route.RequestTransforms.Insert(0, new BackendRequestFilter(alsoAllowed));

        // Again after the route's transforms: one of them may have copied a reserved header from the caller.
        route.AddRequestTransform(context =>
        {
            BackendAuthorizationHeaders.RemoveCallerSupplied(context.ProxyRequest);
            return ValueTask.CompletedTask;
        });
    }

    public override ValueTask ApplyAsync(RequestTransformContext context)
    {
        RemoveHeaders(context.ProxyRequest.Headers);

        // .NET keeps Content-* and a few others here, including ones that arrive without a body.
        if (context.ProxyRequest.Content is { } content)
        {
            RemoveHeaders(content.Headers);
        }

        RemoveSystemParameters(context);

        return ValueTask.CompletedTask;
    }

    private void RemoveHeaders(HttpHeaders headers)
    {
        List<string>? disallowed = null;

        foreach (var header in headers.NonValidated)
        {
            if (!_allowedHeaders.Contains(header.Key))
            {
                (disallowed ??= []).Add(header.Key);
            }
        }

        if (disallowed == null)
        {
            return;
        }

        foreach (var name in disallowed)
        {
            headers.Remove(name);
        }
    }

    private static void RemoveSystemParameters(RequestTransformContext context)
    {
        foreach (var parameter in new QueryStringEnumerable(context.HttpContext.Request.QueryString.Value))
        {
            // Decoded, because the store also reads %24key as $key.
            var name = parameter.DecodeName();

            if (IsSystemParameter(name.Span))
            {
                // YARP forwards the query string as it came until Collection is used, then writes it anew.
                context.Query.Collection.Remove(name.ToString());
            }
        }
    }

    // Google reserves the $ prefix for system parameters: $key, $userProject, and $httpMethod and $httpHeaders, which
    // stand in for the request's method and headers. No FHIR parameter starts with it; $operations are in the path.
    private static bool IsSystemParameter(ReadOnlySpan<char> name) =>
        name.StartsWith('$') || SystemParameters.Contains(name);
}
