using System.Diagnostics.CodeAnalysis;
using Hl7.Fhir.Model;
using Hl7.Fhir.Serialization;
using T = System.Threading.Tasks;

namespace Udap.Proxy.Server.IDIPatientMatch;

public class OperationMiddleware
{
    private readonly RequestDelegate _next;
    private readonly Dictionary<string, IFhirOperation> _operations;

    public OperationMiddleware(RequestDelegate next, IEnumerable<IFhirOperation> operations)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _operations = operations.ToDictionary(op => op.Name, op => op);
    }

    public async T.Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path.Value;

        if (path != null &&
            (path.Equals("/fhir/r4/Patient/$match", StringComparison.OrdinalIgnoreCase) ||
             path.Equals("/fhir/r4/Patient/$idi-match", StringComparison.OrdinalIgnoreCase)))
        {
            var operationName = path.Split('/').Last();
            if (_operations.TryGetValue(operationName, out var operation))
            {
                await ExecuteAsync(context, operation);
                return;
            }
        }

        // Forward non-operation requests to the next middleware (YARP)
        await _next(context);
    }

    // The bodies hold patient demographics. Neither they, nor the message of an exception that may quote them, are logged.
    private static async T.Task ExecuteAsync(HttpContext context, IFhirOperation operation)
    {
        var logger = context.RequestServices.GetRequiredService<ILogger<OperationMiddleware>>();
        var requestBody = await new StreamReader(context.Request.Body).ReadToEndAsync(context.RequestAborted);

        Resource result;
        if (TryParse(requestBody, out var parameters))
        {
            var opContext = new OperationContext { HttpContext = context, Parameters = parameters };
            result = await operation.ExecuteAsync(opContext, context.RequestAborted);
        }
        else
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            result = OperationOutcome.ForMessage(
                "The request body is not a valid FHIR Parameters resource.", OperationOutcome.IssueType.Structure);
        }

        context.Response.ContentType = "application/fhir+json";
        await context.Response.WriteAsync(new FhirJsonSerializer().SerializeToString(result), context.RequestAborted);

        logger.LogInformation("{Operation} answered {StatusCode} with {EntryCount} entries",
            operation.Name, context.Response.StatusCode, (result as Bundle)?.Entry.Count ?? 0);
    }

    private static bool TryParse(string requestBody, [NotNullWhen(true)] out Parameters? parameters)
    {
        try
        {
            parameters = new FhirJsonDeserializer().Deserialize<Parameters>(requestBody);
            return true;
        }
        catch (Exception)
        {
            // Any type: the parser throws several, depending on what is wrong with the body.
            parameters = null;
            return false;
        }
    }
}
