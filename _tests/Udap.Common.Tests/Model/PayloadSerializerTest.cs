#region (c) 2024 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
// 
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text.Json;
using Hl7.Fhir.Model;
using Hl7.Fhir.Serialization;
using Udap.Model;
using Udap.Model.UdapAuthenticationExtensions;
using Xunit.Abstractions;

namespace Udap.Common.Tests.Model;
public class PayloadSerializerTest
{
    private static readonly JsonSerializerOptions IndentedJsonOptions = new JsonSerializerOptions { WriteIndented = true };
    private readonly ITestOutputHelper _testOutputHelper;

    public PayloadSerializerTest(ITestOutputHelper testOutputHelper)
    {
        _testOutputHelper = testOutputHelper;
    }

    [Fact]
    public void TestDeserializeExtensionsDictionary()
    {
        //
        // hl7-b2b
        //
        var subjectId = "urn:oid:2.16.840.1.113883.4.6#1234567890";
        var subjectName = "FhirLabs AI calendar prep";
        var subjectRole = "http://nucc.org/provider-taxonomy#207SG0202X";
        var organizationId = new Uri("https://fhirlabs.net/fhir/r4/Organization/99").OriginalString;
        var organizationName = "FhirLabs";

        var b2bHl7 = new HL7B2BAuthorizationExtension()
        {
            SubjectId = subjectId,
            SubjectName = subjectName,
            SubjectRole = subjectRole,
            OrganizationId = organizationId,
            OrganizationName = organizationName
        };

        b2bHl7.PurposeOfUse?.Add("urn:oid:2.16.840.1.113883.5.8#TREAT");
        b2bHl7.PurposeOfUse?.Add("urn:oid:2.16.840.1.113883.5.9#TREATX");
        b2bHl7.ConsentPolicy?.Add("https://udaped.fhirlabs.net/Policy/Consent/99");
        b2bHl7.ConsentReference?.Add("https://fhirlabs.net/fhir/r4/Consent/99");

        b2bHl7.PurposeOfUse?.Remove("urn:oid:2.16.840.1.113883.5.9#TREATX");

        //
        // hl7-b2b-user
        //
        var userPersonJson = File.ReadAllText("Model/Person-FASTIDUDAPPerson-Example.json");
        var parser = new FhirJsonDeserializer();
        var personResource = parser.Deserialize<Person>(userPersonJson);
        Assert.NotNull(personResource);
        var serializer = new FhirJsonSerializer();
        var userPerson = serializer.SerializeToString(personResource);
        Assert.False(string.IsNullOrEmpty(userPerson));
        // _testOutputHelper.WriteLine(userPerson);


        JsonElement userPersonElement;
        using (var jasonDocument = JsonDocument.Parse(userPerson))
        {
            userPersonElement = jasonDocument.RootElement.Clone();
        }

        // _testOutputHelper.WriteLine(userPersonElement.GetProperty("text").GetRawText());


        var b2bHl7User = new HL7B2BUserAuthorizationExtension()
        {
            UserPerson = userPersonElement,
        };


        b2bHl7User.PurposeOfUse?.Add("1.3.6.1.2.1.1.3.0#UPTIME");
        b2bHl7User.ConsentPolicy?.Add("https://udaped.fhirlabs.net/Policy/Consent/199");
        b2bHl7User.ConsentReference?.Add("https://fhirlabs.net/fhir/r4/Consent/199");

        var extensions = new Dictionary<string, string>
        {
            { UdapConstants.UdapAuthorizationExtensions.Hl7B2B, b2bHl7.SerializeToJson() },
            { UdapConstants.UdapAuthorizationExtensions.Hl7B2BUSER, b2bHl7User.SerializeToJson() }
        };

        var extensionsResult = PayloadSerializer.Deserialize(extensions);

        _testOutputHelper.WriteLine(JsonSerializer.Serialize(extensionsResult, IndentedJsonOptions));

        var b2bHl7Result = ((HL7B2BAuthorizationExtension)extensionsResult[UdapConstants.UdapAuthorizationExtensions.Hl7B2B]);

        Assert.Equal(b2bHl7.Version, b2bHl7Result.Version, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(b2bHl7.PurposeOfUse!.ToList(), b2bHl7Result.PurposeOfUse!.ToList());
        Assert.Equal(b2bHl7.ConsentPolicy!.ToList(), b2bHl7Result.ConsentPolicy!.ToList());


        var b2bHl7UserResult = ((HL7B2BUserAuthorizationExtension)extensionsResult[UdapConstants.UdapAuthorizationExtensions.Hl7B2BUSER]);

        Assert.Equal(b2bHl7User.Version, b2bHl7UserResult.Version, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(b2bHl7User.PurposeOfUse!.ToList(), b2bHl7UserResult.PurposeOfUse!.ToList());
        Assert.Equal(b2bHl7User.ConsentPolicy!.ToList(), b2bHl7UserResult.ConsentPolicy!.ToList());
    }

    [Theory]
    [InlineData("""{"version":"1","organization_id":"https://example.org","purpose_of_use":null}""")]
    [InlineData("""{"version":"1","organization_id":"https://example.org","purpose_of_use":[]}""")]
    [InlineData("""{"version":"1","organization_id":"https://example.org"}""")]
    public void Hl7B2B_Validate_Requires_PurposeOfUse(string json)
    {
        var b2b = JsonSerializer.Deserialize<HL7B2BAuthorizationExtension>(json)!;

        Assert.Contains(
            $"Missing required {UdapConstants.HL7B2BAuthorizationExtension.PurposeOfUse}",
            b2b.Validate());
    }

    [Fact]
    public void UserIdToken_Extension_IsRead_AsItsOwnType()
    {
        var json = """{"udap-user-id-token":{"version":"1","id_token":"aaa.bbb.ccc","use_case":"patient-access"}}""";

        var extensions = PayloadSerializer.Deserialize(JsonSerializer.Deserialize<JsonElement>(json));

        var userIdToken = Assert.IsType<UdapUserIdTokenAuthorizationExtension>(
            extensions[UdapConstants.UdapAuthorizationExtensions.UdapUserIdToken]);
        Assert.Equal("1", userIdToken.Version);
        Assert.Equal("aaa.bbb.ccc", userIdToken.IdToken);
        Assert.Equal("patient-access", userIdToken.UseCase);
        Assert.Empty(userIdToken.Validate());
    }

    [Fact]
    public void UserIdToken_Extension_Reads_The_Working_Papers_Example_Shapes()
    {
        // The paper's example has version as a number, and describes id_token as a JSON object.
        var json = """{"version":1,"id_token":{"iss":"https://idp.example","sub":"user-123"},"purpose_of_use":"PATRQT","consent":{"resourceType":"Consent"}}""";

        var userIdToken = JsonSerializer.Deserialize<UdapUserIdTokenAuthorizationExtension>(json)!;

        Assert.Equal("1", userIdToken.Version);
        Assert.Equal("PATRQT", userIdToken.PurposeOfUse);
        Assert.Equal(JsonValueKind.Object, userIdToken.Consent!.Value.ValueKind);

        // Decoded claims carry no signature, so they cannot stand in for the token.
        Assert.Contains(userIdToken.Validate(), note => note.Contains("compact, signed JWT"));
    }

    [Fact]
    public void UserIdToken_Extension_Requires_An_IdToken()
    {
        var userIdToken = JsonSerializer.Deserialize<UdapUserIdTokenAuthorizationExtension>("""{"version":"1"}""")!;

        Assert.Contains($"Missing required {UdapConstants.UdapUserIdTokenAuthorizationExtension.IdToken}", userIdToken.Validate());
    }

    [Fact]
    public void UserIdToken_Extension_Writes_Only_What_Is_Set()
    {
        var json = new UdapUserIdTokenAuthorizationExtension { IdToken = "aaa.bbb.ccc" }.SerializeToJson();

        Assert.Equal("""{"version":"1","id_token":"aaa.bbb.ccc"}""", json);
    }
}
