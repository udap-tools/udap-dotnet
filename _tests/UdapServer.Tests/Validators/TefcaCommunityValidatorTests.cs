#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using Duende.IdentityServer.Models;
using Duende.IdentityServer.Validation;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using NSubstitute;
using Udap.Model;
using Udap.Model.Registration;
using Udap.Model.UdapAuthenticationExtensions;
using Udap.Server.Configuration;
using Udap.Server.Registration;
using Udap.Server.Storage;
using Udap.Server.Storage.Stores;
using Udap.Server.Validation;
using Udap.Server.Validation.Default;
using Udap.Tefca.Model;
using Udap.Tefca.Server;
using Xunit;

namespace UdapServer.Tests.Validators;

public class TefcaCommunityValidatorTests
{
    private static readonly IOptions<TefcaValidationOptions> DefaultOptions =
        Options.Create(new TefcaValidationOptions());

    #region AddUdapTefcaValidation DI Registration

    [Fact]
    public void AddUdapTefcaValidation_RegistersTokenValidator()
    {
        var services = new ServiceCollection();

        services.AddUdapTefcaValidation();

        var provider = services.BuildServiceProvider();
        var validator = provider.GetService<ICommunityTokenValidator>();

        Assert.NotNull(validator);
        Assert.IsType<TefcaTokenValidator>(validator);
    }

    [Fact]
    public void AddUdapTefcaValidation_RegistersRegistrationValidator()
    {
        var services = new ServiceCollection();

        services.AddUdapTefcaValidation();

        var provider = services.BuildServiceProvider();
        var validator = provider.GetService<ICommunityRegistrationValidator>();

        Assert.NotNull(validator);
        Assert.IsType<TefcaRegistrationValidator>(validator);
    }

    [Fact]
    public void AddUdapTefcaValidation_ConfiguresOptions()
    {
        var services = new ServiceCollection();

        services.AddUdapTefcaValidation(options =>
        {
            options.Communities.Add("tefca://test-community");
        });

        var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<IOptions<TefcaValidationOptions>>();

        Assert.Contains("tefca://test-community", options.Value.Communities);
    }

    [Fact]
    public void AddUdapTefcaValidation_DefaultOverload_RegistersWithDefaultCommunity()
    {
        var services = new ServiceCollection();

        services.AddUdapTefcaValidation();

        var provider = services.BuildServiceProvider();
        var validator = provider.GetService<ICommunityTokenValidator>();
        var regValidator = provider.GetService<ICommunityRegistrationValidator>();
        var options = provider.GetRequiredService<IOptions<TefcaValidationOptions>>();

        Assert.NotNull(validator);
        Assert.NotNull(regValidator);
        Assert.Contains(TefcaConstants.CommunityUri, options.Value.Communities);
    }

    #endregion

    #region TefcaRegistrationValidator

    [Theory]
    [InlineData("T-TRTMNT")]
    [InlineData("T-TREAT")]
    [InlineData("T-PYMNT")]
    [InlineData("T-HCO")]
    [InlineData("T-HCO-CC")]
    [InlineData("T-HCO-HED")]
    [InlineData("T-HCO-QAI")]
    [InlineData("T-HCO-POP")]
    [InlineData("T-HCO-PTSAFETY")]
    [InlineData("T-HCO-PERF")]
    [InlineData("T-PH")]
    [InlineData("T-PH-ECR")]
    [InlineData("T-PH-ELR")]
    [InlineData("T-IAS")]
    [InlineData("T-GOVDTRM")]
    [InlineData("T-GOVDTRM-SSD")]
    [InlineData("T-GOVDTRM-ACP")]
    public async Task Registration_ValidExchangePurpose_Succeeds(string xpCode)
    {
        var validator = new TefcaRegistrationValidator(DefaultOptions);
        var context = CreateRegistrationContext($"urn:oid:2.999#{xpCode}");

        var result = await validator.ValidateAsync(context);

        Assert.Null(result); // null = success
    }

    [Fact]
    public async Task Registration_InvalidExchangePurpose_IsRejected()
    {
        var validator = new TefcaRegistrationValidator(DefaultOptions);
        var context = CreateRegistrationContext("urn:oid:2.999#INVALID");

        var result = await validator.ValidateAsync(context);

        Assert.NotNull(result);
        Assert.True(result.IsError);
        Assert.Contains("INVALID", result.ErrorDescription);
    }

    [Fact]
    public async Task Registration_RetiredExchangePurpose_IsRejected()
    {
        // T-HCO-QM was removed in Exchange Purposes SOP v5.x (replaced by T-HCO-QAI)
        var validator = new TefcaRegistrationValidator(DefaultOptions);
        var context = CreateRegistrationContext("urn:oid:2.999#T-HCO-QM");

        var result = await validator.ValidateAsync(context);

        Assert.NotNull(result);
        Assert.True(result.IsError);
        Assert.Contains("T-HCO-QM", result.ErrorDescription);
    }

    [Fact]
    public async Task Registration_SanUriWithoutFragment_IsRejected()
    {
        var validator = new TefcaRegistrationValidator(DefaultOptions);
        var context = CreateRegistrationContext("urn:oid:2.999");

        var result = await validator.ValidateAsync(context);

        Assert.NotNull(result);
        Assert.True(result.IsError);
        Assert.Contains("exchange purpose code after '#'", result.ErrorDescription);
    }

    [Fact]
    public async Task Registration_EmptyIssuer_IsRejected()
    {
        var validator = new TefcaRegistrationValidator(DefaultOptions);
        var context = CreateRegistrationContext(null);

        var result = await validator.ValidateAsync(context);

        Assert.NotNull(result);
        Assert.True(result.IsError);
    }

    [Fact]
    public async Task Registration_TrailingHash_IsRejected()
    {
        var validator = new TefcaRegistrationValidator(DefaultOptions);
        var context = CreateRegistrationContext("urn:oid:2.999#");

        var result = await validator.ValidateAsync(context);

        Assert.NotNull(result);
        Assert.True(result.IsError);
    }

    [Fact]
    public void Registration_AppliesToTefcaCommunity()
    {
        var validator = new TefcaRegistrationValidator(DefaultOptions);

        Assert.True(validator.AppliesToCommunity(TefcaConstants.CommunityUri));
        Assert.False(validator.AppliesToCommunity("udap://fhirlabs1/"));
        Assert.False(validator.AppliesToCommunity("udap://Provider2"));
    }

    #endregion

    #region TefcaTokenValidator

    [Fact]
    public async Task Token_MatchingPurposeOfUse_Succeeds()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-TREAT",
            purposeOfUse: $"urn:oid:{TefcaConstants.ExchangePurposeCodes.Oid}#T-TREAT");

        var result = await validator.ValidateAsync(context);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Token_MatchingPurposeOfUse_BareCode_Succeeds()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-TRTMNT",
            purposeOfUse: "T-TRTMNT");

        var result = await validator.ValidateAsync(context);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Token_MismatchedPurposeOfUse_IsRejected()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-TREAT",
            purposeOfUse: $"urn:oid:{TefcaConstants.ExchangePurposeCodes.Oid}#T-PYMNT");

        var result = await validator.ValidateAsync(context);

        Assert.False(result.IsValid);
        Assert.Equal("invalid_grant", result.Error);
        Assert.Contains("T-PYMNT", result.ErrorDescription);
        Assert.Contains("T-TREAT", result.ErrorDescription);
    }

    [Fact]
    public async Task Token_NoRegisteredSanUri_IsRejected()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: null,
            purposeOfUse: "T-TREAT");

        var result = await validator.ValidateAsync(context);

        Assert.False(result.IsValid);
        Assert.Equal("invalid_grant", result.Error);
    }

    [Fact]
    public async Task Token_SanUriWithoutFragment_IsRejected()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999",
            purposeOfUse: "T-TREAT");

        var result = await validator.ValidateAsync(context);

        Assert.False(result.IsValid);
    }

    [Fact]
    public async Task Token_NoExtensions_Succeeds()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-TREAT",
            purposeOfUse: null); // no extensions at all

        var result = await validator.ValidateAsync(context);

        Assert.True(result.IsValid);
    }

    [Fact]
    public void Token_AppliesToTefcaCommunity()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);

        Assert.True(validator.AppliesToCommunity(TefcaConstants.CommunityUri));
        Assert.False(validator.AppliesToCommunity("udap://fhirlabs1/"));
    }

    [Fact]
    public void GetValidationRules_ClientCredentials_RequiresHl7B2B()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);

        var rules = validator.GetValidationRules("client_credentials");

        Assert.NotNull(rules);
        Assert.NotNull(rules.RequiredExtensions);
        Assert.Contains(UdapConstants.UdapAuthorizationExtensions.Hl7B2B, rules.RequiredExtensions);
        Assert.Equal(1, rules.MaxPurposeOfUseCount);
    }

    [Fact]
    public void GetValidationRules_AuthorizationCode_NoExtensionsRequired()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);

        var rules = validator.GetValidationRules("authorization_code");

        Assert.NotNull(rules);
        Assert.NotNull(rules.RequiredExtensions);
        Assert.Empty(rules.RequiredExtensions);
        Assert.Equal(1, rules.MaxPurposeOfUseCount);
    }

    [Fact]
    public void GetValidationRules_UnknownGrantType_ReturnsNullRequiredExtensions()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);

        var rules = validator.GetValidationRules("device_code");

        Assert.NotNull(rules);
        Assert.Null(rules.RequiredExtensions);
    }

    [Fact]
    public void GetValidationRules_NullGrantType_ReturnsNullRequiredExtensions()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);

        var rules = validator.GetValidationRules(null);

        Assert.NotNull(rules);
        Assert.Null(rules.RequiredExtensions);
    }

    [Fact]
    public void GetValidationRules_AllTefcaXpCodesPresent()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);

        var rules = validator.GetValidationRules("client_credentials");

        Assert.NotNull(rules?.AllowedPurposeOfUse);
        Assert.Equal(17, rules.AllowedPurposeOfUse.Count);
        Assert.Contains($"urn:oid:{TefcaConstants.ExchangePurposeCodes.Oid}#T-TREAT", rules.AllowedPurposeOfUse);
        Assert.Contains($"urn:oid:{TefcaConstants.ExchangePurposeCodes.Oid}#T-IAS", rules.AllowedPurposeOfUse);
        Assert.Contains($"urn:oid:{TefcaConstants.ExchangePurposeCodes.Oid}#T-HCO-QAI", rules.AllowedPurposeOfUse);
        Assert.Contains($"urn:oid:{TefcaConstants.ExchangePurposeCodes.Oid}#T-GOVDTRM-SSD", rules.AllowedPurposeOfUse);
        Assert.DoesNotContain($"urn:oid:{TefcaConstants.ExchangePurposeCodes.Oid}#T-HCO-QM", rules.AllowedPurposeOfUse);
    }

    #endregion

    #region Regression — non-TEFCA communities

    [Fact]
    public void Registration_NonTefcaCommunity_NotApplicable()
    {
        var validator = new TefcaRegistrationValidator(DefaultOptions);

        // Validator should not apply, so it would never be called
        Assert.False(validator.AppliesToCommunity("udap://fhirlabs1/"));
    }

    [Fact]
    public void Token_NonTefcaCommunity_NotApplicable()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);

        Assert.False(validator.AppliesToCommunity("udap://fhirlabs1/"));
    }

    #endregion

    #region TefcaIAS conditional requirement

    [Fact]
    public async Task Token_IAS_ClientCredentials_WithTefcaIas_Succeeds()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-IAS",
            purposeOfUse: "T-IAS",
            grantType: "client_credentials",
            includeTefcaIas: true);

        var result = await validator.ValidateAsync(context);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Token_IAS_ClientCredentials_WithoutTefcaIas_IsRejected()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-IAS",
            purposeOfUse: "T-IAS",
            grantType: "client_credentials",
            includeTefcaIas: false);

        var result = await validator.ValidateAsync(context);

        Assert.False(result.IsValid);
        Assert.Equal("invalid_grant", result.Error);
        Assert.Contains("tefca_ias", result.ErrorDescription);
    }

    [Fact]
    public async Task Token_IAS_AuthorizationCode_WithoutTefcaIas_Succeeds()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-IAS",
            purposeOfUse: "T-IAS",
            grantType: "authorization_code",
            includeTefcaIas: false);

        var result = await validator.ValidateAsync(context);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Token_NonIAS_ClientCredentials_WithoutTefcaIas_Succeeds()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-TREAT",
            purposeOfUse: "T-TREAT",
            grantType: "client_credentials",
            includeTefcaIas: false);

        var result = await validator.ValidateAsync(context);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Token_TefcaIasWithoutIdToken_IsRejected()
    {
        // id_token is Required in the tefca_ias AEO (Facilitated FHIR SOP v2.0 Table 4)
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-IAS",
            purposeOfUse: "T-IAS",
            grantType: "client_credentials",
            includeTefcaIas: true,
            includeIasIdToken: false);

        var result = await validator.ValidateAsync(context);

        Assert.False(result.IsValid);
        Assert.Equal("invalid_grant", result.Error);
        Assert.Contains("id_token", result.ErrorDescription);
    }

    /// <summary>
    /// Without a typed deserializer for tefca_ias the extension arrives as raw JSON. The
    /// id_token requirement must still apply to it.
    /// </summary>
    [Theory]
    [InlineData("""{"version":"1","id_token":"mock-oidc-id-token"}""", true)]
    [InlineData("""{"version":"1"}""", false)]
    [InlineData("""{"version":"1","id_token":null}""", false)]
    public async Task Token_TefcaIas_As_Raw_Json_Still_Requires_IdToken(string iasJson, bool expectedValid)
    {
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-IAS",
            purposeOfUse: "T-IAS",
            grantType: "client_credentials",
            includeTefcaIas: false);

        context.Extensions![TefcaConstants.UdapAuthorizationExtensions.TEFCAIAS] =
            JsonDocument.Parse(iasJson).RootElement.Clone();

        var result = await validator.ValidateAsync(context);

        Assert.Equal(expectedValid, result.IsValid);
        if (!expectedValid)
        {
            Assert.Contains("id_token", result.ErrorDescription);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Token_TefcaIas_IdTokenValidator_DecidesTheRequest(bool accept)
    {
        var iasValidator = Substitute.For<ITefcaIasIdTokenValidator>();
        iasValidator.ValidateAsync(Arg.Any<string>(), Arg.Any<UdapAuthorizationExtensionValidationContext>())
            .Returns(accept
                ? AuthorizationExtensionValidationResult.Success()
                : AuthorizationExtensionValidationResult.Failure("invalid_grant", "id_token signature is not valid"));

        var validator = new TefcaTokenValidator(DefaultOptions, iasValidator);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-IAS",
            purposeOfUse: "T-IAS",
            grantType: "client_credentials",
            includeTefcaIas: true);

        var result = await validator.ValidateAsync(context);

        Assert.Equal(accept, result.IsValid);
        if (!accept)
        {
            Assert.Equal("id_token signature is not valid", result.ErrorDescription);
        }

        await iasValidator.Received(1).ValidateAsync(Arg.Is<string>(t => !string.IsNullOrEmpty(t)), context);
    }

    [Fact]
    public async Task Token_TefcaIas_IdTokenValidator_AcceptedToken_StillChecksPurposeOfUse()
    {
        var iasValidator = Substitute.For<ITefcaIasIdTokenValidator>();
        iasValidator.ValidateAsync(Arg.Any<string>(), Arg.Any<UdapAuthorizationExtensionValidationContext>())
            .Returns(AuthorizationExtensionValidationResult.Success());

        var validator = new TefcaTokenValidator(DefaultOptions, iasValidator);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-IAS",
            purposeOfUse: "T-TREAT",
            grantType: "client_credentials",
            includeTefcaIas: true);

        var result = await validator.ValidateAsync(context);

        Assert.False(result.IsValid);
        Assert.Contains("does not match registered exchange purpose", result.ErrorDescription);
    }

    [Fact]
    public async Task Token_TefcaIas_MissingIdToken_RejectedBeforeIdTokenValidator()
    {
        var iasValidator = Substitute.For<ITefcaIasIdTokenValidator>();
        var validator = new TefcaTokenValidator(DefaultOptions, iasValidator);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-IAS",
            purposeOfUse: "T-IAS",
            grantType: "client_credentials",
            includeTefcaIas: true,
            includeIasIdToken: false);

        var result = await validator.ValidateAsync(context);

        Assert.False(result.IsValid);
        await iasValidator.DidNotReceiveWithAnyArgs().ValidateAsync(default!, default!);
    }

    [Fact]
    public async Task AddUdapTefcaValidation_UsesRegisteredIdTokenValidator()
    {
        var iasValidator = Substitute.For<ITefcaIasIdTokenValidator>();
        iasValidator.ValidateAsync(Arg.Any<string>(), Arg.Any<UdapAuthorizationExtensionValidationContext>())
            .Returns(AuthorizationExtensionValidationResult.Failure("invalid_grant", "rejected by host"));

        var services = new ServiceCollection();
        services.AddSingleton(iasValidator);
        services.AddUdapTefcaValidation();

        using var provider = services.BuildServiceProvider();
        var tokenValidator = provider.GetServices<ICommunityTokenValidator>().OfType<TefcaTokenValidator>().Single();

        var result = await tokenValidator.ValidateAsync(CreateTokenContext(
            sanUri: "urn:oid:2.999#T-IAS",
            purposeOfUse: "T-IAS",
            grantType: "client_credentials",
            includeTefcaIas: true));

        Assert.False(result.IsValid);
        Assert.Equal("rejected by host", result.ErrorDescription);
    }

    #endregion

    #region Treatment organization identifiers (Treatment XP SOP v2.0 Section 6.2)

    private static readonly IOptions<TefcaValidationOptions> TreatmentEnforcedOptions =
        Options.Create(new TefcaValidationOptions { EnforceTreatmentOrganizationIdentifiers = true });

    [Theory]
    [InlineData("T-TREAT")]
    [InlineData("T-TRTMNT")]
    public async Task Token_Treatment_Enforced_NpiInOrganizationName_Succeeds(string xpCode)
    {
        var validator = new TefcaTokenValidator(TreatmentEnforcedOptions);
        var context = CreateTokenContext(
            sanUri: $"urn:oid:2.999#{xpCode}",
            purposeOfUse: xpCode,
            organizationName: "FhirLabs Clinic | NPI 1234567890");

        var result = await validator.ValidateAsync(context);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Token_Treatment_Enforced_TinInOrganizationName_Succeeds()
    {
        var validator = new TefcaTokenValidator(TreatmentEnforcedOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-TRTMNT",
            purposeOfUse: "T-TRTMNT",
            organizationName: "FhirLabs Clinic | TIN 123456789");

        var result = await validator.ValidateAsync(context);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Token_Treatment_Enforced_NoIdentifierInOrganizationName_IsRejected()
    {
        var validator = new TefcaTokenValidator(TreatmentEnforcedOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-TRTMNT",
            purposeOfUse: "T-TRTMNT",
            organizationName: "FhirLabs Clinic");

        var result = await validator.ValidateAsync(context);

        Assert.False(result.IsValid);
        Assert.Equal("invalid_grant", result.Error);
        Assert.Contains("organization_name", result.ErrorDescription);
    }

    [Fact]
    public async Task Token_Treatment_Enforced_MissingOrganizationId_IsRejected()
    {
        var validator = new TefcaTokenValidator(TreatmentEnforcedOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-TREAT",
            purposeOfUse: "T-TREAT",
            organizationName: "FhirLabs Clinic | NPI 1234567890",
            organizationId: null);

        var result = await validator.ValidateAsync(context);

        Assert.False(result.IsValid);
        Assert.Equal("invalid_grant", result.Error);
        Assert.Contains("organization_id", result.ErrorDescription);
    }

    [Fact]
    public async Task Token_Treatment_NotEnforced_NoIdentifiers_Succeeds()
    {
        // Default options: Section 6.2 enforcement is opt-in
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-TRTMNT",
            purposeOfUse: "T-TRTMNT",
            organizationName: "FhirLabs Clinic");

        var result = await validator.ValidateAsync(context);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Token_NonTreatment_Enforced_NoIdentifiers_Succeeds()
    {
        // Enforcement only applies to the Treatment exchange purposes
        var validator = new TefcaTokenValidator(TreatmentEnforcedOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-PYMNT",
            purposeOfUse: "T-PYMNT",
            organizationName: "FhirLabs Clinic");

        var result = await validator.ValidateAsync(context);

        Assert.True(result.IsValid);
    }

    #endregion

    #region User scopes rejected (SOP v2.0 Section 6.11 Registration #10)

    [Fact]
    public void RejectUserScopes_DefaultsToTrue()
    {
        Assert.True(new TefcaValidationOptions().RejectUserScopes);
    }

    [Theory]
    [InlineData("user/Patient.read")]
    [InlineData("system/Patient.rs user/Observation.rs")]
    [InlineData("openid user/*.read")]
    public async Task Registration_UserScope_IsRejectedWithInvalidScope(string scope)
    {
        var validator = new TefcaRegistrationValidator(DefaultOptions);
        var context = CreateRegistrationContext("urn:oid:2.999#T-TREAT", scope);

        var result = await validator.ValidateAsync(context);

        Assert.NotNull(result);
        Assert.True(result.IsError);
        Assert.Equal(UdapDynamicClientRegistrationErrors.InvalidScope, result.Error);
        Assert.Contains("user/", result.ErrorDescription);
    }

    [Fact]
    public async Task Registration_UserScope_ReadFromSoftwareStatementNotResolvedDocument()
    {
        // The registration validator rewrites Document.Scope to the scopes the server
        // resolved, which can drop an unknown user/ scope. The original claim must win.
        var validator = new TefcaRegistrationValidator(DefaultOptions);
        var context = CreateRegistrationContext("urn:oid:2.999#T-TREAT", "system/Patient.rs user/Patient.rs");
        context.Document!.Scope = "system/Patient.rs";

        var result = await validator.ValidateAsync(context);

        Assert.NotNull(result);
        Assert.Equal(UdapDynamicClientRegistrationErrors.InvalidScope, result.Error);
    }

    [Fact]
    public async Task Registration_UserScope_FallsBackToDocumentScope()
    {
        var validator = new TefcaRegistrationValidator(DefaultOptions);
        var context = CreateRegistrationContext("urn:oid:2.999#T-TREAT");
        context.Document = new UdapDynamicClientRegistrationDocument { Scope = "user/Patient.rs" };

        var result = await validator.ValidateAsync(context);

        Assert.NotNull(result);
        Assert.Equal(UdapDynamicClientRegistrationErrors.InvalidScope, result.Error);
    }

    [Theory]
    [InlineData("system/Patient.rs system/Observation.rs")]
    [InlineData("openid fhirUser patient/Patient.rs")]
    [InlineData("system/*.read")]
    public async Task Registration_NoUserScope_Succeeds(string scope)
    {
        var validator = new TefcaRegistrationValidator(DefaultOptions);
        var context = CreateRegistrationContext("urn:oid:2.999#T-TREAT", scope);

        var result = await validator.ValidateAsync(context);

        Assert.Null(result);
    }

    [Fact]
    public async Task Registration_UserScope_OptionDisabled_Succeeds()
    {
        var validator = new TefcaRegistrationValidator(
            Options.Create(new TefcaValidationOptions { RejectUserScopes = false }));
        var context = CreateRegistrationContext("urn:oid:2.999#T-TREAT", "user/Patient.rs");

        var result = await validator.ValidateAsync(context);

        Assert.Null(result);
    }

    [Theory]
    [InlineData("client_credentials")]
    [InlineData("authorization_code")]
    public async Task Token_UserScope_IsRejectedWithInvalidScope(string grantType)
    {
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-TREAT",
            purposeOfUse: $"urn:oid:{TefcaConstants.ExchangePurposeCodes.Oid}#T-TREAT",
            grantType: grantType);
        context.RequestedScopes = ["system/Patient.rs", "user/Patient.rs"];

        var result = await validator.ValidateAsync(context);

        Assert.False(result.IsValid);
        Assert.Equal("invalid_scope", result.Error);
        Assert.Contains("user/Patient.rs", result.ErrorDescription);
    }

    [Fact]
    public async Task Token_NoUserScope_Succeeds()
    {
        var validator = new TefcaTokenValidator(DefaultOptions);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-TREAT",
            purposeOfUse: $"urn:oid:{TefcaConstants.ExchangePurposeCodes.Oid}#T-TREAT");
        context.RequestedScopes = ["system/Patient.rs", "system/Observation.rs"];

        var result = await validator.ValidateAsync(context);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Token_UserScope_OptionDisabled_Succeeds()
    {
        var validator = new TefcaTokenValidator(
            Options.Create(new TefcaValidationOptions { RejectUserScopes = false }));
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-TREAT",
            purposeOfUse: $"urn:oid:{TefcaConstants.ExchangePurposeCodes.Oid}#T-TREAT");
        context.RequestedScopes = ["user/Patient.rs"];

        var result = await validator.ValidateAsync(context);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task Token_UserScope_TefcaCommunity_RejectedThroughExtensionValidator()
    {
        var validator = CreateExtensionValidatorWithTefca(out var tefcaCommunityId, out _);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-TREAT",
            purposeOfUse: $"urn:oid:{TefcaConstants.ExchangePurposeCodes.Oid}#T-TREAT");
        context.CommunityId = tefcaCommunityId;
        context.CommunityName = null;
        context.RequestedScopes = ["user/Patient.rs"];

        var result = await validator.ValidateAsync(context);

        Assert.False(result.IsValid);
        Assert.Equal("invalid_scope", result.Error);
    }

    [Fact]
    public async Task Token_UserScope_OtherCommunity_Unaffected()
    {
        var validator = CreateExtensionValidatorWithTefca(out _, out var otherCommunityId);
        var context = CreateTokenContext(
            sanUri: "urn:oid:2.999#T-TREAT",
            purposeOfUse: null);
        context.CommunityId = otherCommunityId;
        context.CommunityName = null;
        context.RequestedScopes = ["user/Patient.rs"];

        var result = await validator.ValidateAsync(context);

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task CustomTokenRequestValidator_PassesRequestedScopesToCommunityValidators()
    {
        var extensionValidator = Substitute.For<IUdapAuthorizationExtensionValidator>();
        UdapAuthorizationExtensionValidationContext? captured = null;
        extensionValidator
            .ValidateAsync(Arg.Do<UdapAuthorizationExtensionValidationContext>(c => captured = c))
            .Returns(Task.FromResult(AuthorizationExtensionValidationResult.Failure(
                "invalid_scope", "TEFCA does not permit user scopes: user/Patient.rs")));

        var customValidator = new UdapCustomTokenRequestValidator(
            extensionValidator,
            Enumerable.Empty<IAuthorizationExtensionDeserializer>(),
            Substitute.For<IHttpContextAccessor>(),
            new ServerSettings(),
            Substitute.For<IUdapClientRegistrationStore>(),
            Substitute.For<ILogger<UdapCustomTokenRequestValidator>>());

        var handler = new JsonWebTokenHandler();
        var assertion = handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "test-client",
            Claims = new Dictionary<string, object> { ["sub"] = "test-client" }
        });

        var request = new ValidatedTokenRequest
        {
            ClientId = "test-client",
            GrantType = "client_credentials",
            Client = new Client
            {
                ClientId = "test-client",
                ClientSecrets =
                {
                    new Secret("urn:oid:2.999#T-TREAT") { Type = UdapServerConstants.SecretTypes.UDAP_SAN_URI_ISS_NAME },
                    new Secret("1") { Type = UdapServerConstants.SecretTypes.UDAP_COMMUNITY }
                }
            },
            Secret = new ParsedSecret { Credential = assertion },
            ValidatedResources = new ResourceValidationResult
            {
                ParsedScopes =
                {
                    new ParsedScopeValue("system/Patient.rs"),
                    new ParsedScopeValue("user/Patient.rs")
                }
            }
        };

        var context = new CustomTokenRequestValidationContext
        {
            Result = new TokenRequestValidationResult(request)
        };

        await customValidator.ValidateAsync(context, CancellationToken.None);

        Assert.NotNull(captured);
        Assert.NotNull(captured.RequestedScopes);
        Assert.Contains("user/Patient.rs", captured.RequestedScopes);
        Assert.Contains("system/Patient.rs", captured.RequestedScopes);
        Assert.True(context.Result.IsError);
        Assert.Equal("invalid_scope", context.Result.Error);
    }

    private static DefaultUdapAuthorizationExtensionValidator CreateExtensionValidatorWithTefca(
        out string tefcaCommunityId,
        out string otherCommunityId)
    {
        tefcaCommunityId = "1";
        otherCommunityId = "2";

        var clientStore = Substitute.For<IUdapClientRegistrationStore>();
        clientStore.GetCommunityName(tefcaCommunityId)
            .Returns(Task.FromResult<string?>(TefcaConstants.CommunityUri));
        clientStore.GetCommunityName(otherCommunityId)
            .Returns(Task.FromResult<string?>("udap://other-community"));

        return new DefaultUdapAuthorizationExtensionValidator(
            clientStore,
            [new TefcaTokenValidator(DefaultOptions)],
            Substitute.For<ILogger<DefaultUdapAuthorizationExtensionValidator>>());
    }

    #endregion

    #region Helpers

    private static UdapDynamicClientRegistrationContext CreateRegistrationContext(string? issuer, string? scope = null)
    {
        var context = new UdapDynamicClientRegistrationContext
        {
            Request = new UdapRegisterRequest(),
            Issuer = issuer,
            CommunityName = TefcaConstants.CommunityUri
        };

        if (scope != null)
        {
            var handler = new JsonWebTokenHandler();
            context.JsonWebToken = handler.ReadJsonWebToken(
                handler.CreateToken(new SecurityTokenDescriptor
                {
                    Issuer = issuer,
                    Claims = new Dictionary<string, object>
                    {
                        ["sub"] = issuer ?? "test-client",
                        [UdapConstants.RegistrationDocumentValues.Scope] = scope
                    }
                }));
            context.Document = new UdapDynamicClientRegistrationDocument { Scope = scope };
        }

        return context;
    }

    private static UdapAuthorizationExtensionValidationContext CreateTokenContext(
        string? sanUri,
        string? purposeOfUse,
        string grantType = "client_credentials",
        bool includeTefcaIas = false,
        bool includeIasIdToken = true,
        string? organizationName = "Test Org",
        string? organizationId = "Organization/1.2.3")
    {
        var handler = new JsonWebTokenHandler();
        var jwt = handler.ReadJsonWebToken(
            handler.CreateToken(new SecurityTokenDescriptor
            {
                Issuer = "test-client",
                Claims = new Dictionary<string, object> { ["sub"] = "test-client" }
            }));

        Dictionary<string, object>? extensions = null;

        if (purposeOfUse != null)
        {
            var b2b = new HL7B2BAuthorizationExtension
            {
                OrganizationId = organizationId,
                OrganizationName = organizationName
            };
            b2b.PurposeOfUse!.Add(purposeOfUse);

            extensions = new Dictionary<string, object>
            {
                [UdapConstants.UdapAuthorizationExtensions.Hl7B2B] = b2b
            };

            if (includeTefcaIas)
            {
                var ias = new TEFCAIASAuthorizationExtension();
                if (includeIasIdToken)
                {
                    ias.IdToken = JsonSerializer.SerializeToElement("mock-oidc-id-token");
                }
                extensions[TefcaConstants.UdapAuthorizationExtensions.TEFCAIAS] = ias;
            }
        }

        return new UdapAuthorizationExtensionValidationContext
        {
            ClientAssertionToken = jwt,
            ClientId = "test-client",
            Extensions = extensions,
            CommunityId = "1",
            CommunityName = TefcaConstants.CommunityUri,
            GrantType = grantType,
            SanUri = sanUri
        };
    }

    #endregion
}
