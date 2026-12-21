using System.Text.Json;
using Carbon.Core;

try
{
    string input = Console.ReadLine() ?? throw new InvalidDataException("Missing request.");
    if (input.Length > 131072) throw new InvalidDataException("Request is too large.");
    var request = JsonSerializer.Deserialize<HelperRequest>(input) ?? throw new InvalidDataException("Invalid request.");
    var result = Injector.Inject(request.ProcessId, request.Library, request.Options, Console.Error.WriteLine);
    Console.WriteLine(JsonSerializer.Serialize(new HelperResponse(result, null, null))); return 0;
}
catch (Exception ex)
{
    Console.WriteLine(JsonSerializer.Serialize(new HelperResponse(null, ex.Message, ex.GetType().Name))); return 1;
}
