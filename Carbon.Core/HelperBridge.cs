using System.Diagnostics;
using System.Text.Json;

namespace Carbon.Core;

public sealed record HelperRequest(int ProcessId, string Library, InjectionOptions Options);
public sealed record HelperResponse(InjectionResult? Result, string? Error, string? ErrorType);

internal static class HelperBridge
{
    internal static InjectionResult Inject(int pid, string path, InjectionOptions options, Action<string> log)
    {
        string helper = Environment.GetEnvironmentVariable("CARBON_X86_HELPER") ??
            Path.Combine(AppContext.BaseDirectory, "Helpers", "Carbon.Worker.exe");
        if (!File.Exists(helper)) throw new FileNotFoundException("The x86 APC helper is missing. Keep the Helpers folder beside Carbon.Injector.exe.", helper);
        var start = new ProcessStartInfo(helper) { UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        using var worker = new Process { StartInfo = start };
        worker.ErrorDataReceived += (_, e) => { if (!string.IsNullOrEmpty(e.Data)) log(e.Data); };
        if (!worker.Start()) throw new InvalidOperationException("Could not start the x86 APC helper.");
        worker.BeginErrorReadLine();
        var output = worker.StandardOutput.ReadToEndAsync();
        worker.StandardInput.WriteLine(JsonSerializer.Serialize(new HelperRequest(pid, path, options))); worker.StandardInput.Close();
        if (!worker.WaitForExit(600000))
            throw new PendingRemoteCallException("The x86 helper exceeded ten minutes. It may still be running; no target buffers were forcibly released.");
        worker.WaitForExit();
        string json = output.GetAwaiter().GetResult();
        if (json.Length > 131072) throw new InvalidDataException("Invalid helper response size.");
        var response = JsonSerializer.Deserialize<HelperResponse>(json) ?? throw new InvalidDataException("The x86 helper returned no result.");
        if (response.Result != null && worker.ExitCode == 0) return response.Result;
        string error = response.Error ?? "The x86 helper failed.";
        throw response.ErrorType switch
        {
            nameof(PendingRemoteCallException) => new PendingRemoteCallException(error),
            nameof(MissingMethodException) => new MissingMethodException(error),
            nameof(InvalidDataException) => new InvalidDataException(error),
            _ => new InvalidOperationException(error)
        };
    }
}
