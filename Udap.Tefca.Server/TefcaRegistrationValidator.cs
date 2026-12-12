#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using Microsoft.Extensions.Options;
using Udap.Model;
using Udap.Model.Registration;
using Udap.Server.Registration;
using Udap.Tefca.Model;
using Udap.Util.Extensions;

namespace Udap.Tefca.Server;

/// <summary>
/// Validates that a TEFCA community registration uses a SAN URI containing
/// a valid Exchange Purpose (XP) code from the TEFCA Exchange Purposes SOP, and
/// (see <see cref="TefcaValidationOptions.RejectUserScopes"/>) that it does not
/// request <c>user/</c> scopes. TEFCA's B2B and IAS flows carry no user-level authorization,
/// so a <c>user/</c> scope has no valid use in a TEFCA community.
/// The code is read by <see cref="ExchangePurposeSanReader"/> from the location selected by
/// <see cref="TefcaValidationOptions.ExchangePurposeLocation"/> (URI fragment by default).
/// When <see cref="TefcaValidationOptions.RequiredCertificateOrganizationalUnits"/> has an entry
/// for the community, the software statement's <c>x5c[0]</c> must also carry one of the configured
/// subject organizational units.
///
/// <a href="https://rce.sequoiaproject.org/wp-content/uploads/2026/02/SOP-Facilitated-FHIR-Implementation-2.0-Draft-508.pdf#page=14">
/// SOP v2.0 — Section 6.11 Registration #5a</a>
/// </summary>
public class TefcaRegistrationValidator : ICommunityRegistrationValidator
{
    private readonly TefcaValidationOptions _options;

    public TefcaRegistrationValidator(IOptions<TefcaValidationOptions> options)
    {
        _options = options.Value;
    }

    /// <inheritdoc />
    public bool AppliesToCommunity(string communityName)
        => _options.Communities.Contains(communityName);

    /// <inheritdoc />
    public Task<UdapDynamicClientRegistrationValidationResult?> ValidateAsync(
        UdapDynamicClientRegistrationContext context)
    {
        var requiredOrganizationalUnits = _options.GetRequiredOrganizationalUnits(context.CommunityName);

        if (requiredOrganizationalUnits != null
            && (context.ClientCertificate == null
                || !context.ClientCertificate.HasSubjectOrganizationalUnit(requiredOrganizationalUnits)))
        {
            return Task.FromResult<UdapDynamicClientRegistrationValidationResult?>(
                new UdapDynamicClientRegistrationValidationResult(
                    UdapDynamicClientRegistrationErrors.UnapprovedSoftwareStatement,
                    $"TEFCA certificate subject must include an organizational unit (OU) of: {string.Join(", ", requiredOrganizationalUnits)}"));
        }

        var issuer = context.Issuer;

        if (string.IsNullOrEmpty(issuer))
        {
            return Task.FromResult<UdapDynamicClientRegistrationValidationResult?>(
                new UdapDynamicClientRegistrationValidationResult(
                    UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                    "TEFCA registration requires a SAN URI with an exchange purpose"));
        }

        var exchangePurpose = ExchangePurposeSanReader.Read(issuer, _options);

        if (!exchangePurpose.IsValid)
        {
            return Task.FromResult<UdapDynamicClientRegistrationValidationResult?>(
                new UdapDynamicClientRegistrationValidationResult(
                    UdapDynamicClientRegistrationErrors.InvalidSoftwareStatement,
                    $"TEFCA {exchangePurpose.ErrorDescription}"));
        }

        // TEFCA's B2B and IAS flows carry no user-level authorization, so every user/ scope is
        // refused with invalid_scope. This extends SOP v2.0 Section 6.11 Registration #10, which
        // requires invalid_scope rather than silently converting a user scope to a system scope.
        if (_options.RejectUserScopes)
        {
            var userScopes = TefcaScopeRules.FindUserScopes(TefcaScopeRules.Split(GetRequestedScope(context)));

            if (userScopes.Count > 0)
            {
                return Task.FromResult<UdapDynamicClientRegistrationValidationResult?>(
                    new UdapDynamicClientRegistrationValidationResult(
                        UdapDynamicClientRegistrationErrors.InvalidScope,
                        TefcaScopeRules.Describe(userScopes)));
            }
        }

        return Task.FromResult<UdapDynamicClientRegistrationValidationResult?>(null);
    }

    /// <summary>
    /// The scope as the client sent it in the software statement. The registration validator
    /// replaces <see cref="UdapDynamicClientRegistrationDocument.Scope"/> with the scopes the
    /// server resolved, dropping unknown ones, so the original JWT claim is read first.
    /// </summary>
    private static string? GetRequestedScope(UdapDynamicClientRegistrationContext context)
    {
        if (context.JsonWebToken != null
            && context.JsonWebToken.TryGetPayloadValue<string>(UdapConstants.RegistrationDocumentValues.Scope, out var scope))
        {
            return scope;
        }

        return context.Document?.Scope;
    }
}
