using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using Carbon.Core;

namespace Carbon.Verify;

internal static class Program
{
    [DllImport("kernel32.dll")] private static extern uint SleepEx(uint milliseconds, bool alertable);
    [DllImport("kernel32.dll")] private static extern uint GetCurrentThreadId();
    [DllImport("kernel32.dll", SetLastError = true)] private static extern nint OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool ReadProcessMemory(nint process, nint address, byte[] buffer, nuint size, out nuint read);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(nint handle);
    private static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] is "--host" or "--blocked-host")
        {
            Console.WriteLine($"READY {Environment.ProcessId} {GetCurrentThreadId()}"); Console.Out.Flush();
            bool alertable = args[0] == "--host";
            while (true) SleepEx(50, alertable);
        }
        string directory = args.Length > 0 ? Path.GetFullPath(args[0]) : Path.GetFullPath("work/verification");
        string? x86 = args.Length > 1 ? Path.GetFullPath(args[1]) : null;
        string? ui = args.Length > 2 ? Path.GetFullPath(args[2]) : null;
        if (args.Length > 3) Environment.SetEnvironmentVariable("CARBON_X86_HELPER", Path.GetFullPath(args[3]));
        Directory.CreateDirectory(directory);
        string dll64 = ProbeBuilder.Create(directory, true), dll32 = ProbeBuilder.Create(directory, false);
        var records = new List<object>(); int failures = 0;
        void Test(string name, Action action)
        {
            var timer = Stopwatch.StartNew();
            try { action(); records.Add(new { name, passed = true, milliseconds = timer.ElapsedMilliseconds }); Console.WriteLine($"PASS {name}"); }
            catch (Exception ex) { failures++; records.Add(new { name, passed = false, error = ex.ToString(), milliseconds = timer.ElapsedMilliseconds }); Console.WriteLine($"FAIL {name}: {ex.Message}"); }
        }
        Test("Inspect x64 native exports", () => { var info = Injector.Inspect(dll64); Require(info.Architecture == "x64" && info.Exports.SequenceEqual(["Initialize"]), "Wrong metadata."); });
        Test("Inspect x86 native exports", () => Require(Injector.Inspect(dll32).Architecture == "x86", "Wrong architecture."));
        Test("Reject managed assemblies", () => Throws<InvalidDataException>(() => Injector.Inspect(typeof(Injector).Assembly.Location), "managed"));
        string malformed = Path.Combine(directory, "malformed.dll"); File.WriteAllBytes(malformed, new byte[256]);
        Test("Reject malformed PE", () => Throws<InvalidDataException>(() => Injector.Inspect(malformed), ""));
        using (var host = StartHost(null, false))
        {
            int thread = ReadHost(host);
            var init = new InjectionOptions { InitExport = "Initialize", InitArgument = "Carbon verification" };
            ulong nativeBase = 0;
            Test("Reject architecture mismatch before execution", () => Throws<InvalidOperationException>(() => Injector.Inject(host.Id, dll32, init), "mismatch"));
            Test("Native x64 load and export call", () => { var r = Injector.Inject(host.Id, dll64, init); nativeBase = r.ModuleBase; Require(r.InitResult == (ulong)host.Id, "Initializer did not return target PID."); });
            Test("Manual x64 imports and relocation", () => { var r = Injector.Inject(host.Id, dll64, init with { Method = InjectionMethod.ManualMap }); Require(r.InitResult == (ulong)host.Id && r.ModuleBase != nativeBase, "Manual map/import/relocation failed."); });
            Test("Manual x64 erase PE headers", () => { var r = Injector.Inject(host.Id, dll64, init with { Method = InjectionMethod.ManualMap, EraseHeaders = true }); Require(r.InitResult == (ulong)host.Id && ReadU16(host.Id, r.ModuleBase) == 0, "PE headers were not erased."); });
            Test("Native x64 unlink PEB and erase headers", () =>
            {
                string copy = Path.Combine(directory, "probe64-unlink.dll"); File.Copy(dll64, copy, true);
                var r = Injector.Inject(host.Id, copy, init with { UnlinkModule = true, EraseHeaders = true });
                Require(r.InitResult == (ulong)host.Id && ReadU16(host.Id, r.ModuleBase) == 0, "Native unlink/erase failed.");
                host.Refresh();
                Require(!host.Modules.Cast<ProcessModule>().Any(m => (ulong)(nuint)m.BaseAddress == r.ModuleBase), "Module is still listed in target PEB.");
            });
            Test("Existing-thread APC native load", () => { var r = Injector.Inject(host.Id, dll64, init with { ExistingThread = true, ThreadId = thread }); Require(r.InitResult == (ulong)host.Id, "APC initializer failed."); });
            Test("Missing initialization export reports failure", () => Throws<MissingMethodException>(() => Injector.Inject(host.Id, dll64, init with { InitExport = "NoSuchExport" }), "not found"));
            Test("Cancellation before execution", () => { using var stop = new CancellationTokenSource(); stop.Cancel(); Throws<OperationCanceledException>(() => Injector.Inject(host.Id, dll64, init, cancellation: stop.Token), ""); });
            if (ui != null)
                Test("Published executable CLI injection", () =>
                {
                    var start = new ProcessStartInfo(ui) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
                    foreach (string value in new[] { "--pid", host.Id.ToString(), "--dll", dll64, "--init", "Initialize" }) start.ArgumentList.Add(value);
                    using var cli = Process.Start(start) ?? throw new Exception("CLI did not start.");
                    var stdout = cli.StandardOutput.ReadToEndAsync(); var stderr = cli.StandardError.ReadToEndAsync();
                    if (!cli.WaitForExit(30000)) { cli.Kill(); throw new TimeoutException("CLI timed out."); }
                    Require(cli.ExitCode == 0, stderr.GetAwaiter().GetResult());
                    var result = JsonSerializer.Deserialize<InjectionResult>(stdout.GetAwaiter().GetResult()); Require(result?.InitResult == (ulong)host.Id, "CLI JSON result was incorrect.");
                });
            host.Kill(); host.WaitForExit();
        }
        using (var blocked = StartHost(null, true))
        {
            int thread = ReadHost(blocked);
            Test("APC timeout preserves pending buffers", () => Throws<PendingRemoteCallException>(() => Injector.Inject(blocked.Id, dll64,
                new() { ExistingThread = true, ThreadId = thread, TimeoutMs = 500 }), "retained"));
            blocked.Kill(); blocked.WaitForExit();
        }
        if (x86 != null)
        {
            using var host = StartHost(x86, false); int thread = ReadHost(host); ulong nativeBase = 0;
            var options = new InjectionOptions { InitExport = "Initialize" };
            Test("Native x86 load from x64 injector", () => { var r = Injector.Inject(host.Id, dll32, options); nativeBase = r.ModuleBase; Require(r.InitResult == (ulong)host.Id, "x86 native call failed."); });
            Test("Manual x86 imports and HIGHLOW relocation", () => { var r = Injector.Inject(host.Id, dll32, options with { Method = InjectionMethod.ManualMap }); Require(r.InitResult == (ulong)host.Id && r.ModuleBase != nativeBase, "x86 relocation/import call failed."); });
            Test("Existing-thread x86 APC", () => { var r = Injector.Inject(host.Id, dll32, options with { ExistingThread = true, ThreadId = thread }); Require(r.InitResult == (ulong)host.Id, "x86 APC failed."); });
            Test("Native x86 unlink PEB and erase headers", () =>
            {
                string copy = Path.Combine(directory, "probe32-unlink.dll"); File.Copy(dll32, copy, true);
                var r = Injector.Inject(host.Id, copy, options with { UnlinkModule = true, EraseHeaders = true });
                Require(r.InitResult == (ulong)host.Id && ReadU16(host.Id, r.ModuleBase) == 0, "x86 unlink/erase failed.");
            });
            host.Kill(); host.WaitForExit();
        }
        File.WriteAllText(Path.Combine(directory, "verification.json"), JsonSerializer.Serialize(new { failures, checkedAt = DateTimeOffset.UtcNow, tests = records }, new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine($"{records.Count - failures}/{records.Count} passed"); return failures == 0 ? 0 : 1;
    }
    private static Process StartHost(string? executable, bool blocked)
    {
        string process = executable ?? Environment.ProcessPath!;
        var start = new ProcessStartInfo(process) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        if (executable == null && Path.GetFileNameWithoutExtension(process).Equals("dotnet", StringComparison.OrdinalIgnoreCase)) start.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
        start.ArgumentList.Add(blocked ? "--blocked-host" : "--host");
        return Process.Start(start) ?? throw new Exception("Test host failed to launch.");
    }
    private static int ReadHost(Process host)
    {
        var line = host.StandardOutput.ReadLineAsync();
        if (!line.Wait(15000)) { host.Kill(); throw new TimeoutException("Test host startup timed out."); }
        string[] parts = (line.Result ?? "").Split(' ');
        if (parts.Length != 3 || parts[0] != "READY") throw new Exception($"Test host startup failed: {host.StandardError.ReadToEnd()}");
        return int.Parse(parts[2]);
    }
    private static ushort ReadU16(int pid, ulong address)
    {
        nint handle = OpenProcess(0x10, false, pid);
        if (handle == 0) throw new Exception("OpenProcess failed.");
        try
        {
            byte[] buf = new byte[2];
            if (!ReadProcessMemory(handle, unchecked((nint)address), buf, 2, out nuint read) || read != 2)
                throw new Exception("ReadProcessMemory failed.");
            return BitConverter.ToUInt16(buf, 0);
        }
        finally { CloseHandle(handle); }
    }
    private static void Require(bool condition, string message) { if (!condition) throw new Exception(message); }
    private static void Throws<T>(Action action, string message) where T : Exception
    {
        try { action(); }
        catch (T ex) when (ex.Message.Contains(message, StringComparison.OrdinalIgnoreCase)) { return; }
        throw new Exception($"Expected {typeof(T).Name} containing '{message}'.");
    }
}
