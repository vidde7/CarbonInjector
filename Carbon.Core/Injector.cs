using System.Buffers.Binary;
using System.Reflection.PortableExecutable;

namespace Carbon.Core;

public static class Injector
{
    public static string ArchitectureOf(int pid) => RemoteProcess.GetArchitecture(pid);
    public static DllInformation Inspect(string path)
    {
        var image = new PeImage(path);
        return new(Path.GetFullPath(path), image.Is64 ? "x64" : "x86", false, image.Exports());
    }
    public static InjectionResult Inject(int pid, string path, InjectionOptions options, Action<string>? log = null,
        CancellationToken cancellation = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.TimeoutMs is < 500 or > 120000) throw new ArgumentOutOfRangeException(nameof(options), "Timeout must be 500–120000 ms.");
        if (options.InitExport.Length > 1024 || options.InitArgument.Length > 32767 || options.InitExport.Any(c => c > 127 || c == 0) || options.InitArgument.Contains('\0'))
            throw new ArgumentException("Initialization export or argument is invalid.");
        path = Path.GetFullPath(path); log ??= _ => { };
        var image = new PeImage(path);
        cancellation.ThrowIfCancellationRequested();
        if (Environment.Is64BitProcess && !image.Is64 && options.ExistingThread && ArchitectureOf(pid) == "x86")
            return HelperBridge.Inject(pid, path, options, log);
        using var privilege = options.DebugPrivilege ? new DebugPrivilege() : null;
        using var target = new RemoteProcess(pid, options, log);
        if (image.Is64 != target.Is64) throw new InvalidOperationException($"Architecture mismatch: DLL is {(image.Is64 ? "x64" : "x86")}, target is {target.Architecture}.");
        log($"{target.Architecture} target PID {pid}; {options.Method}: {path}");
        if (options.Method == InjectionMethod.ManualMap) return Map(target, image, path, options, log, cancellation);
        ulong module = target.LoadLibrary(path);
        log($"Windows loader returned module 0x{module:X}.");
        ulong? init = RunInitialization(target, module, options, log);
        if (options.UnlinkModule)
        {
            int unlinked = target.UnlinkModule(module);
            log($"Unlinked module from {unlinked} PEB loader lists.");
        }
        if (options.EraseHeaders)
        {
            target.EraseHeaders(module, image.Header.SizeOfHeaders);
            log($"Erased {image.Header.SizeOfHeaders} bytes of PE headers.");
        }
        return new(pid, path, target.Architecture, "Native load", module, init);
    }
    private static ulong? RunInitialization(RemoteProcess target, ulong module, InjectionOptions options, Action<string> log)
    {
        if (string.IsNullOrWhiteSpace(options.InitExport)) return null;
        ulong export = target.ExportAt(module, options.InitExport);
        using var arg = target.String(options.InitArgument, true);
        try
        {
            ulong result = target.Call(export, arg.Address);
            log($"{options.InitExport}(UTF-16 argument) returned 0x{result:X}."); return result;
        }
        catch (PendingRemoteCallException) { arg.Retain(); throw; }
    }
    private static InjectionResult Map(RemoteProcess target, PeImage image, string path, InjectionOptions options,
        Action<string> log, CancellationToken cancellation)
    {
        using var memory = target.Allocate(image.Image.Length, image.Header.ImageBase);
        var dependencies = new List<ulong>(); ulong exceptionTable = 0;
        bool attached = false, committed = false;
        try
        {
            image.Relocate(memory.Address);
            ResolveImports(target, image, dependencies, log, cancellation);
            var tls = image.Header.ThreadLocalStorageTableDirectory;
            var callbacks = new List<ulong>();
            if (tls.Size != 0 && !options.SkipTls)
            {
                int t = tls.RelativeVirtualAddress; image.Range(t, image.Is64 ? 40 : 24);
                ulong start = image.Pointer(t), end = image.Pointer(t + (image.Is64 ? 8 : 4));
                uint zeroFill = image.U32(t + (image.Is64 ? 32 : 16));
                if (start != end || zeroFill != 0)
                    throw new NotSupportedException("This DLL uses static TLS data. This manual mapper supports TLS callbacks only; use Native load for static TLS.");
                ulong callbackTable = image.Pointer(t + (image.Is64 ? 24 : 12));
                if (callbackTable != 0)
                {
                    int rva = checked((int)(callbackTable - memory.Address));
                    bool terminated = false;
                    for (int i = 0; i < 1024; i++)
                    {
                        ulong callback = image.Pointer(rva + i * (image.Is64 ? 8 : 4));
                        if (callback == 0) { terminated = true; break; }
                        if (callback < memory.Address || callback >= memory.Address + (uint)image.Image.Length) throw new InvalidDataException("TLS callback is outside the image.");
                        callbacks.Add(callback);
                    }
                    if (!terminated) throw new InvalidDataException("TLS callback array is not terminated.");
                }
            }
            cancellation.ThrowIfCancellationRequested();
            target.Write(memory.Address, image.Image);
            target.Protect(memory.Address, image.Header.SizeOfHeaders, 2);
            foreach (var section in image.Sections)
            {
                uint flags = (uint)section.SectionCharacteristics;
                bool execute = (flags & 0x20000000) != 0, read = (flags & 0x40000000) != 0, write = (flags & 0x80000000) != 0;
                uint protection = execute ? (write ? 0x40u : read ? 0x20u : 0x10u) : write ? 4u : read ? 2u : 1u;
                target.Protect(memory.Address + (uint)section.VirtualAddress, Math.Max(section.VirtualSize, section.SizeOfRawData), protection);
            }
            target.Flush(memory.Address, image.Image.Length);
            var exceptions = image.Header.ExceptionTableDirectory;
            if (target.Is64 && exceptions.Size != 0 && !options.SkipExceptions)
            {
                image.Range(exceptions.RelativeVirtualAddress, exceptions.Size);
                if (exceptions.Size % 12 != 0) throw new InvalidDataException("Malformed x64 runtime function table.");
                exceptionTable = memory.Address + (uint)exceptions.RelativeVirtualAddress;
                if (target.Call(target.Export("kernel32", "RtlAddFunctionTable"), exceptionTable, (uint)(exceptions.Size / 12), memory.Address) == 0)
                { exceptionTable = 0; throw new InvalidOperationException("RtlAddFunctionTable rejected the exception table."); }
                log("Registered x64 exception/unwind table.");
            }
            foreach (ulong callback in callbacks) target.Call(callback, memory.Address, 1, 0);
            if (image.Header.AddressOfEntryPoint != 0)
            {
                image.Range(image.Header.AddressOfEntryPoint, 1);
                if (target.Call(memory.Address + (uint)image.Header.AddressOfEntryPoint, memory.Address, 1, 0) == 0)
                    throw new InvalidOperationException("DllMain returned FALSE.");
            }
            attached = true;
            log($"Mapped {image.Image.Length:N0} bytes at 0x{memory.Address:X}; process attach completed.");
            // Once DllMain has accepted the module, initialization errors must not free live code.
            memory.Retain(); committed = true;
            ulong? init = RunInitialization(target, memory.Address, options, log);
            if (options.EraseHeaders)
            {
                target.EraseHeaders(memory.Address, image.Header.SizeOfHeaders);
                log($"Erased {image.Header.SizeOfHeaders} bytes of PE headers.");
            }
            return new(target.Pid, path, target.Architecture, "Manual map", memory.Address, init);
        }
        catch (PendingRemoteCallException)
        {
            memory.Retain(); committed = true;
            log("A target routine is still pending; mapped image and dependencies were retained."); throw;
        }
        finally
        {
            if (!committed && !attached)
            {
                if (exceptionTable != 0)
                {
                    try { target.Call(target.Export("kernel32", "RtlDeleteFunctionTable"), exceptionTable); }
                    catch (Exception ex) { memory.Retain(); log($"Unwind cleanup failed; image retained: {ex.Message}"); }
                }
                foreach (ulong dependency in dependencies.AsEnumerable().Reverse())
                    try { target.Call(target.Export("kernel32", "FreeLibrary"), dependency); }
                    catch (Exception ex) { log($"Dependency cleanup failed: {ex.Message}"); }
            }
        }
    }
    private static void ResolveImports(RemoteProcess target, PeImage image, List<ulong> loaded, Action<string> log,
        CancellationToken cancellation)
    {
        var imports = image.Header.ImportTableDirectory;
        if (imports.Size != 0)
        {
            image.Range(imports.RelativeVirtualAddress, imports.Size);
            bool terminated = false;
            for (int offset = 0; offset + 20 <= imports.Size; offset += 20)
            {
                int d = imports.RelativeVirtualAddress + offset;
                uint name = image.U32(d + 12), first = image.U32(d + 16), original = image.U32(d);
                if (name == 0 && first == 0 && original == 0) { terminated = true; break; }
                if (name == 0 || first == 0) throw new InvalidDataException("Malformed import descriptor.");
                ResolveTable(target, image, image.Ascii(image.Rva(name)), original == 0 ? first : original, first, loaded, log, cancellation);
            }
            if (!terminated) throw new InvalidDataException("Import directory has no terminator.");
        }
        var delay = image.Header.DelayImportTableDirectory;
        if (delay.Size == 0) return;
        image.Range(delay.RelativeVirtualAddress, delay.Size);
        bool delayTerminated = false;
        for (int offset = 0; offset + 32 <= delay.Size; offset += 32)
        {
            int d = delay.RelativeVirtualAddress + offset;
            uint attributes = image.U32(d), name = image.U32(d + 4);
            if (name == 0) { delayTerminated = true; break; }
            if ((attributes & 1) == 0) throw new NotSupportedException("VA-based legacy delay imports are unsupported; use Native load.");
            uint iat = image.U32(d + 12), names = image.U32(d + 16);
            ulong module = ResolveTable(target, image, image.Ascii(image.Rva(name)), names, iat, loaded, log, cancellation);
            uint moduleSlot = image.U32(d + 8); if (moduleSlot != 0) image.PutPointer(image.Rva(moduleSlot), module);
        }
        if (!delayTerminated) throw new InvalidDataException("Delay import directory has no terminator.");
    }
    private static ulong ResolveTable(RemoteProcess target, PeImage image, string name, uint names, uint iat,
        List<ulong> loaded, Action<string> log, CancellationToken cancellation)
    {
        cancellation.ThrowIfCancellationRequested();
        ulong module = target.LoadLibrary(name, false); loaded.Add(module); log($"Resolved dependency {name}.");
        int pointer = image.Is64 ? 8 : 4, source = image.Rva(names), dest = image.Rva(iat);
        ulong ordinalFlag = image.Is64 ? 0x8000000000000000 : 0x80000000;
        for (int i = 0; i < 65536; i++)
        {
            cancellation.ThrowIfCancellationRequested();
            ulong value = image.Pointer(checked(source + i * pointer)); if (value == 0) return module;
            ulong address;
            if ((value & ordinalFlag) != 0) address = target.Call(target.Export("kernel32", "GetProcAddress"), module, value & 0xFFFF);
            else address = target.GetProcAddress(module, image.Ascii(checked((int)value + 2)));
            if (address == 0) throw new MissingMethodException($"An import from {name} could not be resolved.");
            image.PutPointer(checked(dest + i * pointer), address);
        }
        throw new InvalidDataException("Import thunk table has no terminator.");
    }
}
