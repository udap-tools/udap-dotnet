#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Hl7.Fhir.Model;
using Hl7.Fhir.Serialization;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;
using Xunit.Abstractions;
using fhirLabsProgram = FhirLabsApi.Program;
using Task = System.Threading.Tasks.Task;

namespace UdapMetadata.Tests.FhirLabsApi;

/// <summary>
/// FhirLabsApi with an empty temp data directory and bearer tokens signed by a test key.
/// </summary>
public class FhirStoreTestFixture : WebApplicationFactory<fhirLabsProgram>
{
    public const string TestIssuer = "https://fhirlabs-test-issuer.example.com";
    public static readonly SymmetricSecurityKey TestKey = new(Encoding.UTF8.GetBytes("fhirlabs-file-store-tests-signing-key-0123456789"));

    public string DataDirectory { get; } = Path.Combine(Path.GetTempPath(), "fhirlabs-store-tests", Guid.NewGuid().ToString("n"));

    public ITestOutputHelper? Output { get; set; }

    public FhirStoreTestFixture()
    {
        Directory.CreateDirectory(DataDirectory);

        // A resource written by the brianpos DemoFileSystemFhirServer this store replaces.
        File.WriteAllText(Path.Combine(DataDirectory, "Patient.legacy..xml"),
            """<Patient xmlns="http://hl7.org/fhir"><id value="legacy"/><meta><versionId value="3"/></meta><identifier><system value="urn:test"/><value value="L-1"/></identifier><active value="true"/></Patient>""");
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseSetting("contentRoot", ApiTestFixture.ProgramPath);
        builder.UseSetting("ServerSettings:ServerBaseDirectory", DataDirectory);

        builder.ConfigureTestServices(services =>
        {
            services.PostConfigureAll<JwtBearerOptions>(options =>
            {
                options.Authority = null;
                options.Configuration = new Microsoft.IdentityModel.Protocols.OpenIdConnect.OpenIdConnectConfiguration();
                options.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidIssuer = TestIssuer,
                    ValidateAudience = false,
                    IssuerSigningKey = TestKey
                };
            });
        });
    }

    protected override IHost CreateHost(IHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureLogging(logging =>
        {
            logging.ClearProviders();
            if (Output != null)
            {
                logging.AddXUnit(Output);
            }
        });

        return base.CreateHost(builder);
    }

    public HttpClient CreateAuthorizedClient()
    {
        var token = new JwtSecurityToken(
            issuer: TestIssuer,
            claims: [new System.Security.Claims.Claim("sub", "store-test"), new System.Security.Claims.Claim("client_id", "store-test")],
            expires: DateTime.UtcNow.AddMinutes(5),
            signingCredentials: new SigningCredentials(TestKey, SecurityAlgorithms.HmacSha256));

        var client = CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", new JwtSecurityTokenHandler().WriteToken(token));
        return client;
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        try { Directory.Delete(DataDirectory, recursive: true); } catch (IOException) { }
    }
}

public class FhirControllerTests : IClassFixture<FhirStoreTestFixture>
{
    private readonly FhirStoreTestFixture _fixture;
    private static readonly FhirJsonSerializer Serializer = new();
    private static readonly FhirJsonDeserializer Deserializer = new();

    public FhirControllerTests(FhirStoreTestFixture fixture, ITestOutputHelper output)
    {
        _fixture = fixture;
        _fixture.Output = output;
    }

    [Fact]
    public async Task Metadata_IsAnonymous_AndDescribesTheServer()
    {
        var response = await _fixture.CreateClient().GetAsync("/fhir/r4/metadata");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/fhir+json", response.Content.Headers.ContentType?.MediaType);

        var capabilityStatement = Deserializer.Deserialize<CapabilityStatement>(await response.Content.ReadAsStringAsync());
        Assert.Equal(FHIRVersion.N4_3_0, capabilityStatement.FhirVersion);
        Assert.Contains(capabilityStatement.Rest.Single().Resource, r => r.Type == "Patient");
        Assert.Equal("http://localhost/fhir/r4", capabilityStatement.Implementation.Url);
    }

    [Fact]
    public async Task Patient_RequiresAuthorization()
    {
        var response = await _fixture.CreateClient().GetAsync("/fhir/r4/Patient/legacy");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Read_LegacyBrianposFile()
    {
        var response = await _fixture.CreateAuthorizedClient().GetAsync("/fhir/r4/Patient/legacy");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var patient = Deserializer.Deserialize<Patient>(await response.Content.ReadAsStringAsync());
        Assert.Equal("legacy", patient.Id);
        Assert.Equal("W/\"3\"", response.Headers.ETag?.ToString());
    }

    [Fact]
    public async Task Create_Read_Update_VRead_Search_Delete()
    {
        var client = _fixture.CreateAuthorizedClient();
        var patient = new Patient
        {
            Identifier = [new Identifier("urn:test", "crud-1")],
            Name = [new HumanName { Family = "Candle", Given = ["Wick"] }]
        };

        var created = await client.PostAsync("/fhir/r4/Patient", FhirJson(patient));
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var stored = Deserializer.Deserialize<Patient>(await created.Content.ReadAsStringAsync());
        Assert.False(string.IsNullOrEmpty(stored.Id));
        Assert.Equal("1", stored.Meta.VersionId);
        Assert.Equal($"http://localhost/fhir/r4/Patient/{stored.Id}/_history/1", created.Headers.Location?.ToString());

        stored.Active = true;
        var updated = await client.PutAsync($"/fhir/r4/Patient/{stored.Id}", FhirJson(stored));
        Assert.Equal(HttpStatusCode.OK, updated.StatusCode);
        Assert.Equal("2", Deserializer.Deserialize<Patient>(await updated.Content.ReadAsStringAsync()).Meta.VersionId);

        var v1 = Deserializer.Deserialize<Patient>(await client.GetStringAsync($"/fhir/r4/Patient/{stored.Id}/_history/1"));
        Assert.Null(v1.Active);

        var byIdentifier = Deserializer.Deserialize<Bundle>(await client.GetStringAsync("/fhir/r4/Patient?identifier=urn:test|crud-1"));
        Assert.Equal(1, byIdentifier.Total);
        Assert.Equal(stored.Id, byIdentifier.Entry.Single().Resource.Id);

        var byId = Deserializer.Deserialize<Bundle>(await client.GetStringAsync($"/fhir/r4/Patient?_id={stored.Id},legacy"));
        Assert.Equal(2, byId.Total);

        var deleted = await client.DeleteAsync($"/fhir/r4/Patient/{stored.Id}");
        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync($"/fhir/r4/Patient/{stored.Id}")).StatusCode);
    }

    [Fact]
    public async Task Search_Count_LimitsEntries_ButNotTotal()
    {
        var client = _fixture.CreateAuthorizedClient();
        for (var i = 0; i < 3; i++)
        {
            await client.PostAsync("/fhir/r4/Observation", FhirJson(new Observation
            {
                Status = ObservationStatus.Final,
                Code = new CodeableConcept("http://loinc.org", "8867-4")
            }));
        }

        var bundle = Deserializer.Deserialize<Bundle>(await client.GetStringAsync("/fhir/r4/Observation?_count=2"));
        Assert.Equal(Bundle.BundleType.Searchset, bundle.Type);
        Assert.True(bundle.Total >= 3);
        Assert.Equal(2, bundle.Entry.Count);
    }

    [Fact]
    public async Task Xml_ByFormatParameter()
    {
        var response = await _fixture.CreateAuthorizedClient().GetAsync("/fhir/r4/Patient/legacy?_format=xml");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/fhir+xml", response.Content.Headers.ContentType?.MediaType);
        Assert.StartsWith("<Patient", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Update_IdMismatch_Returns400()
    {
        var response = await _fixture.CreateAuthorizedClient()
            .PutAsync("/fhir/r4/Patient/one", FhirJson(new Patient { Id = "two" }));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Deserializer.Deserialize<OperationOutcome>(await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Create_WrongResourceType_Returns400()
    {
        var response = await _fixture.CreateAuthorizedClient()
            .PostAsync("/fhir/r4/Patient", FhirJson(new Observation { Status = ObservationStatus.Final, Code = new CodeableConcept() }));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Theory]
    [InlineData("/fhir/r4/Patient/a.b")]
    [InlineData("/fhir/r4/Patient/..%2F..%2Fsecret")]
    public async Task Read_InvalidId_IsRejected(string path)
    {
        var response = await _fixture.CreateAuthorizedClient().GetAsync(path);
        Assert.Contains(response.StatusCode, new[] { HttpStatusCode.BadRequest, HttpStatusCode.NotFound });
    }

    [Fact]
    public async Task UnknownResourceType_FallsThroughTo404_WithoutAuthentication()
    {
        var response = await _fixture.CreateClient().GetAsync("/fhir/r4/NotAType/1");
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    private static StringContent FhirJson(Resource resource) =>
        new(Serializer.SerializeToString(resource), Encoding.UTF8, "application/fhir+json");
}
