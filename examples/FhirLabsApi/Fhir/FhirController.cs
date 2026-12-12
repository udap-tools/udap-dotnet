#region (c) 2026 Joseph Shook. All rights reserved.
// /*
//  Authors:
//     Joseph Shook   Joseph.Shook@Surescripts.com
//
//  See LICENSE in the project root for license information.
// */
#endregion

using System.Text;
using System.Text.RegularExpressions;
using Hl7.Fhir.Model;
using Hl7.Fhir.Serialization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Task = System.Threading.Tasks.Task;

namespace FhirLabsApi.Fhir;

/// <summary>
/// Minimal FHIR R4B REST API over <see cref="FileSystemFhirStore"/>: capabilities, read, vread,
/// search (<c>_id</c>, <c>identifier</c>, <c>_count</c>), create, update and delete.
/// Replaces the brianpos fhir-net-web-api controllers, which have no Firely SDK 6 build.
/// The app runs under the <c>/fhir/r4</c> path base, so routes here are relative to it.
/// Every action requires an authenticated caller except <see cref="Capabilities"/>.
/// </summary>
[ApiController]
[Authorize]
[Route("")]
public partial class FhirController : ControllerBase
{
    private const string FhirJson = "application/fhir+json";
    private const string FhirXml = "application/fhir+xml";
    private const int DefaultCount = 50;

    private static readonly FhirJsonSerializer JsonSerializer = new();
    private static readonly FhirXmlSerializer XmlSerializer = new();
    private static readonly FhirJsonDeserializer JsonDeserializer = new();
    private static readonly FhirXmlDeserializer XmlDeserializer = new();

    private readonly FileSystemFhirStore _store;
    private readonly IConfiguration _configuration;

    public FhirController(FileSystemFhirStore store, IConfiguration configuration)
    {
        _store = store;
        _configuration = configuration;
    }

    [AllowAnonymous]
    [HttpGet("metadata")]
    public IActionResult Capabilities()
    {
        var rest = new CapabilityStatement.RestComponent
        {
            Mode = CapabilityStatement.RestfulCapabilityMode.Server,
            Security = new CapabilityStatement.SecurityComponent
            {
                Service =
                [
                    new CodeableConcept("http://terminology.hl7.org/CodeSystem/restful-security-service", "SMART-on-FHIR")
                ],
                Description = "OAuth2 bearer tokens from a UDAP authorization server; see .well-known/udap and .well-known/smart-configuration."
            }
        };

        foreach (var type in _store.StoredTypes().Union(["Patient"]).Order(StringComparer.Ordinal))
        {
            rest.Resource.Add(new CapabilityStatement.ResourceComponent
            {
                Type = type,
                Versioning = CapabilityStatement.ResourceVersionPolicy.Versioned,
                ReadHistory = true,
                Interaction =
                [
                    new() { Code = CapabilityStatement.TypeRestfulInteraction.Read },
                    new() { Code = CapabilityStatement.TypeRestfulInteraction.Vread },
                    new() { Code = CapabilityStatement.TypeRestfulInteraction.SearchType },
                    new() { Code = CapabilityStatement.TypeRestfulInteraction.Create },
                    new() { Code = CapabilityStatement.TypeRestfulInteraction.Update },
                    new() { Code = CapabilityStatement.TypeRestfulInteraction.Delete }
                ],
                SearchParam =
                [
                    new() { Name = "_id", Type = SearchParamType.Token },
                    new() { Name = "identifier", Type = SearchParamType.Token }
                ]
            });
        }

        var capabilityStatement = new CapabilityStatement
        {
            Status = PublicationStatus.Active,
            Date = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd"),
            Kind = CapabilityStatementKind.Instance,
            FhirVersion = FHIRVersion.N4_3_0,
            Format = ["json", "xml"],
            Software = new CapabilityStatement.SoftwareComponent
            {
                Name = "FhirLabsApi",
                Version = typeof(FhirController).Assembly.GetName().Version?.ToString()
            },
            Implementation = new CapabilityStatement.ImplementationComponent
            {
                Description = "UDAP-secured FHIR R4B demo server (file-system store)",
                Url = BaseUrl()
            },
            Rest = [rest]
        };

        return Fhir(capabilityStatement);
    }

    [HttpGet("{type:fhirType}/{id}")]
    public IActionResult Read(string type, string id)
    {
        if (Validate(type, id) is { } invalid)
        {
            return invalid;
        }

        var resource = _store.Read(type, id);
        return resource == null ? NotFoundOutcome($"{type}/{id} is not known") : Fhir(resource, etag: resource.Meta?.VersionId);
    }

    [HttpGet("{type:fhirType}/{id}/_history/{versionId}")]
    public IActionResult VRead(string type, string id, string versionId)
    {
        if (Validate(type, id, versionId) is { } invalid)
        {
            return invalid;
        }

        var resource = _store.VRead(type, id, versionId);
        return resource == null ? NotFoundOutcome($"{type}/{id}/_history/{versionId} is not known") : Fhir(resource, etag: versionId);
    }

    [HttpGet("{type:fhirType}")]
    public IActionResult Search(string type)
    {
        return SearchCore(type, Request.Query.ToDictionary(q => q.Key, q => q.Value.ToString()));
    }

    [HttpPost("{type:fhirType}/_search")]
    public async Task<IActionResult> SearchPost(string type)
    {
        var parameters = Request.Query.ToDictionary(q => q.Key, q => q.Value.ToString());
        if (Request.HasFormContentType)
        {
            var form = await Request.ReadFormAsync(HttpContext.RequestAborted);
            foreach (var field in form)
            {
                parameters[field.Key] = field.Value.ToString();
            }
        }

        return SearchCore(type, parameters);
    }

    [HttpPost("{type:fhirType}")]
    public async Task<IActionResult> Create(string type)
    {
        if (Validate(type) is { } invalid)
        {
            return invalid;
        }

        var (resource, error) = await ReadBody(type);
        if (error != null)
        {
            return error;
        }

        resource!.Id = null;
        _store.Save(resource);
        Response.Headers.Location = $"{BaseUrl()}/{type}/{resource.Id}/_history/{resource.Meta.VersionId}";
        return Fhir(resource, StatusCodes.Status201Created, resource.Meta.VersionId);
    }

    [HttpPut("{type:fhirType}/{id}")]
    public async Task<IActionResult> Update(string type, string id)
    {
        if (Validate(type, id) is { } invalid)
        {
            return invalid;
        }

        var (resource, error) = await ReadBody(type);
        if (error != null)
        {
            return error;
        }

        if (resource!.Id != id)
        {
            return Outcome(StatusCodes.Status400BadRequest, OperationOutcome.IssueType.Invalid, "The resource id must match the id in the URL");
        }

        var created = _store.Save(resource);
        return Fhir(resource, created ? StatusCodes.Status201Created : StatusCodes.Status200OK, resource.Meta.VersionId);
    }

    [HttpDelete("{type:fhirType}/{id}")]
    public IActionResult Delete(string type, string id)
    {
        if (Validate(type, id) is { } invalid)
        {
            return invalid;
        }

        _store.Delete(type, id);
        return NoContent();
    }

    private IActionResult SearchCore(string type, Dictionary<string, string> parameters)
    {
        if (Validate(type) is { } invalid)
        {
            return invalid;
        }

        var count = parameters.TryGetValue("_count", out var c) && int.TryParse(c, out var parsed) && parsed >= 0 ? parsed : DefaultCount;
        IEnumerable<Resource> matches = _store.All(type);
        var used = new List<string>();

        if (parameters.TryGetValue("_id", out var ids) && ids.Length > 0)
        {
            var idSet = ids.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.Ordinal);
            matches = matches.Where(r => r.Id != null && idSet.Contains(r.Id));
            used.Add($"_id={Uri.EscapeDataString(ids)}");
        }

        if (parameters.TryGetValue("identifier", out var identifier) && identifier.Length > 0)
        {
            matches = matches.Where(r => MatchesIdentifier(r, identifier));
            used.Add($"identifier={Uri.EscapeDataString(identifier)}");
        }

        var all = matches.ToList();
        used.Add($"_count={count}");

        var bundle = new Bundle
        {
            Type = Bundle.BundleType.Searchset,
            Total = all.Count,
            Link = [new Bundle.LinkComponent { Relation = "self", Url = $"{BaseUrl()}/{type}?{string.Join('&', used)}" }]
        };

        foreach (var resource in all.Take(count))
        {
            bundle.Entry.Add(new Bundle.EntryComponent
            {
                FullUrl = $"{BaseUrl()}/{resource.TypeName}/{resource.Id}",
                Resource = resource,
                Search = new Bundle.SearchComponent { Mode = Bundle.SearchEntryMode.Match }
            });
        }

        return Fhir(bundle);
    }

    // identifier=[system]|[value], identifier=[value] or identifier=[system]|
    private static bool MatchesIdentifier(Resource resource, string search)
    {
        if (resource.GetType().GetProperty("Identifier")?.GetValue(resource) is not IEnumerable<Identifier> identifiers)
        {
            return false;
        }

        var bar = search.IndexOf('|');
        string? system = bar >= 0 ? search[..bar] : null;
        var value = bar >= 0 ? search[(bar + 1)..] : search;

        return identifiers.Any(i =>
            (system == null || string.Equals(i.System ?? string.Empty, system, StringComparison.Ordinal)) &&
            (value.Length == 0 || string.Equals(i.Value, value, StringComparison.Ordinal)));
    }

    private async Task<(Resource? Resource, IActionResult? Error)> ReadBody(string type)
    {
        using var reader = new StreamReader(Request.Body, Encoding.UTF8);
        var body = await reader.ReadToEndAsync(HttpContext.RequestAborted);
        Resource? resource;

        try
        {
            resource = (Request.ContentType ?? string.Empty).Contains("xml", StringComparison.OrdinalIgnoreCase)
                ? XmlDeserializer.DeserializeResource(body)
                : JsonDeserializer.DeserializeResource(body);
        }
        catch (DeserializationFailedException ex)
        {
            return (null, Outcome(StatusCodes.Status400BadRequest, OperationOutcome.IssueType.Structure, ex.Message));
        }

        if (resource?.TypeName != type)
        {
            return (null, Outcome(StatusCodes.Status400BadRequest, OperationOutcome.IssueType.Invalid, $"Expected a {type} resource"));
        }

        return (resource, null);
    }

    private IActionResult? Validate(string type, string? id = null, string? versionId = null)
    {
        if (!ModelInfo.IsKnownResource(type))
        {
            return Outcome(StatusCodes.Status404NotFound, OperationOutcome.IssueType.NotSupported, $"Unknown resource type '{type}'");
        }

        if ((id != null && !IdPattern().IsMatch(id)) || (versionId != null && !IdPattern().IsMatch(versionId)))
        {
            return Outcome(StatusCodes.Status400BadRequest, OperationOutcome.IssueType.Invalid, "Invalid id");
        }

        return null;
    }

    // FHIR id: [A-Za-z0-9\-\.]{1,64}. Dots are excluded here because they separate the parts of a store file name.
    [GeneratedRegex(@"^[A-Za-z0-9\-]{1,64}$")]
    private static partial Regex IdPattern();

    private IActionResult NotFoundOutcome(string message) =>
        Outcome(StatusCodes.Status404NotFound, OperationOutcome.IssueType.NotFound, message);

    private IActionResult Outcome(int status, OperationOutcome.IssueType code, string message)
    {
        var outcome = new OperationOutcome
        {
            Issue =
            [
                new OperationOutcome.IssueComponent
                {
                    Severity = OperationOutcome.IssueSeverity.Error,
                    Code = code,
                    Diagnostics = message
                }
            ]
        };

        return Fhir(outcome, status);
    }

    private IActionResult Fhir(Resource resource, int status = StatusCodes.Status200OK, string? etag = null)
    {
        if (etag != null)
        {
            Response.Headers.ETag = $"W/\"{etag}\"";
        }

        var pretty = string.Equals(Request.Query["_pretty"], "true", StringComparison.OrdinalIgnoreCase);

        return WantsXml()
            ? new ContentResult { StatusCode = status, ContentType = $"{FhirXml}; charset=utf-8", Content = XmlSerializer.SerializeToString(resource, pretty) }
            : new ContentResult { StatusCode = status, ContentType = $"{FhirJson}; charset=utf-8", Content = JsonSerializer.SerializeToString(resource, pretty) };
    }

    private bool WantsXml()
    {
        var format = Request.Query["_format"].ToString();
        if (format.Length > 0)
        {
            return format.Contains("xml", StringComparison.OrdinalIgnoreCase);
        }

        var accept = Request.Headers.Accept.ToString();
        return accept.Contains("xml", StringComparison.OrdinalIgnoreCase) && !accept.Contains("json", StringComparison.OrdinalIgnoreCase);
    }

    private string BaseUrl()
    {
        var front = _configuration["FhirServer:BaseUrl"];
        return !string.IsNullOrEmpty(front)
            ? front.TrimEnd('/')
            : $"{Request.Scheme}://{Request.Host}{Request.PathBase}".TrimEnd('/');
    }
}
