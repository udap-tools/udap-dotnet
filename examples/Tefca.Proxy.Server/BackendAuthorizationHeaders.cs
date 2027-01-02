#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Udap.Util.Extensions;

namespace Tefca.Proxy.Server;

/// <summary>
/// The request headers the backend FHIR store takes authorization decisions from. The store believes them
/// because they arrive with the proxy's own credential, so only the proxy may set them.
/// <para>
/// Each example proxy has its own copy of this file: a proxy's container image is built from its project folder
/// alone. Udap.Proxy.Tests runs the same tests against every copy.
/// </para>
/// </summary>
/// <remarks>
/// https://docs.cloud.google.com/healthcare-api/docs/smart-on-fhir (X-Authorization-*) and
/// https://docs.cloud.google.com/healthcare-api/docs/fhir-consent (X-Consent-Scope).
/// </remarks>
public static class BackendAuthorizationHeaders
{
    public const string Scope = "X-Authorization-Scope";
    public const string Issuer = "X-Authorization-Issuer";
    public const string Patient = "X-Authorization-Patient";

    // Makes the store run another method than the one the proxy authorized.
    private const string MethodOverride = "X-HTTP-Method-Override";

    // Whole families, not names: a header the store learns to read later is covered too.
    private static readonly string[] ReservedPrefixes = ["X-Authorization-", "X-Consent-"];

    /// <summary>
    /// Removes every reserved header YARP copied from the caller. Run it on every route, before
    /// <see cref="Set"/>, whether or not the caller is authenticated.
    /// </summary>
    public static void RemoveCallerSupplied(HttpRequestMessage proxyRequest)
    {
        List<string>? reserved = null;

        foreach (var header in proxyRequest.Headers.NonValidated)
        {
            if (IsReserved(header.Key))
            {
                (reserved ??= []).Add(header.Key);
            }
        }

        if (reserved == null)
        {
            return;
        }

        foreach (var name in reserved)
        {
            proxyRequest.Headers.Remove(name);
        }
    }

    /// <summary>
    /// True when a scope grants access to one patient's data (SMART <c>patient/</c> scopes). The store can
    /// only honor such a scope when it is told which patient.
    /// </summary>
    public static bool NeedsPatient(IEnumerable<string> scopes) =>
        scopes.Any(scope => scope.StartsWith("patient/", StringComparison.Ordinal));

    /// <summary>
    /// True for a FHIR logical id: letters, digits, '-' and '.', 1 to 64 characters.
    /// </summary>
    public static bool IsFhirId(string? value) =>
        value is { Length: >= 1 and <= 64 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.');

    /// <summary>
    /// Passes the authorization of a validated access token to the store, for every request the proxy makes on a
    /// caller's behalf. An unauthenticated caller has none, so nothing is set.
    /// </summary>
    /// <param name="proxyRequest">The request to the store.</param>
    /// <param name="httpContext">The caller's request.</param>
    /// <param name="token">The principal of the validated token, never claims read from the raw header.</param>
    /// <returns>
    /// False when the token has a patient scope and names no patient, on a route that requires authorization. The
    /// caller has been answered 403 then, and the request must not be sent.
    /// </returns>
    public static bool TrySetFromToken(HttpRequestMessage proxyRequest, HttpContext httpContext, ClaimsPrincipal token)
    {
        if (token.Identity is not { IsAuthenticated: true })
        {
            return true;
        }

        var scopes = token.FindAll("scope").Select(c => c.Value).ToList();
        var issuer = token.FindFirst("iss")?.Value;

        // The patient comes from the validated token alone. The authorization server chose it when the user
        // signed in; a patient the caller names in a header never gets this far.
        if (TrySet(proxyRequest, scopes, issuer, token.FindFirst("patient")?.Value))
        {
            return true;
        }

        // A route anyone may call (the capability statement) is not refused over a token it never asked for.
        // It goes on with the token's scopes and no patient.
        if (httpContext.GetEndpoint()?.Metadata.GetMetadata<IAuthorizeData>() == null)
        {
            Set(proxyRequest, scopes, issuer);
            return true;
        }

        // A response set by a request transform stops YARP from forwarding the request.
        httpContext.Response.StatusCode = StatusCodes.Status403Forbidden;
        httpContext.Response.Headers.WWWAuthenticate =
            "Bearer error=\"insufficient_scope\", error_description=\"The access token has a patient scope and names no patient\"";
        return false;
    }

    /// <summary>
    /// Passes the access token's scopes and issuer to the store, the Google Cloud way, and the patient the
    /// authorization server put in the token. Only pass a patient read from a validated token.
    /// </summary>
    /// <returns>
    /// False when the scopes need a patient and the token names none, or names something that is not a FHIR id.
    /// Nothing is set then, and the request must not be forwarded.
    /// </returns>
    public static bool TrySet(HttpRequestMessage proxyRequest, IEnumerable<string> scopes, string? issuer, string? patient)
    {
        var scopeList = scopes as IReadOnlyCollection<string> ?? scopes.ToList();

        if (patient == null ? NeedsPatient(scopeList) : !IsFhirId(patient))
        {
            return false;
        }

        Set(proxyRequest, scopeList, issuer);

        if (patient != null)
        {
            proxyRequest.Headers.Add(Patient, patient);
        }

        return true;
    }

    /// <summary>
    /// Passes the access token's scopes and issuer to the store, the Google Cloud way.
    /// </summary>
    public static void Set(HttpRequestMessage proxyRequest, IEnumerable<string> scopes, string? issuer)
    {
        var spaceSeparatedScopes = scopes
            .Where(s => s != "udap") //gcp doesn't know udap  Need better filter to block unknown scopes
            .ToSpaceSeparatedString();

        proxyRequest.Headers.Add(Scope, spaceSeparatedScopes);
        proxyRequest.Headers.Add(Issuer, issuer);
    }

    internal static bool IsReserved(string headerName)
    {
        if (headerName.Equals(MethodOverride, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (var prefix in ReservedPrefixes)
        {
            if (headerName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
