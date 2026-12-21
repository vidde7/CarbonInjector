using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Carbon.Core;

internal sealed record RemoteModule(string Name, string Path, ulong Base, uint Size);

internal sealed class RemoteProcess : IDisposable
{
    internal SafeProcessHandle Handle { get; }
    internal int Pid { get; }
    internal bool Is64 { get; }
    internal string Architecture => Is64 ? "x64" : "x86";
    private readonly InjectionOptions options;
    private readonly Action<string> log;
    internal RemoteProcess(int pid, InjectionOptions options, Action<string> log)
    {
        this.options = options; this.log = log; Pid = pid;
        Handle = Native.OpenProcess(0x43A, false, pid);
        if (Handle.IsInvalid) { Handle.Dispose(); throw Native.Error($"OpenProcess({pid})"); }
        try
        {
            if (!Native.IsWow64Process2(Handle, out ushort machine, out ushort nativeMachine)) throw Native.Error("IsWow64Process2");
            ushort effective = machine == 0 ? nativeMachine : machine;
            if (effective is not (0x14C or 0x8664)) throw new PlatformNotSupportedException("Only x86 and x64 targets are supported.");
            Is64 = effective == 0x8664;
            if (Is64 && !Environment.Is64BitProcess) throw new PlatformNotSupportedException("A 32-bit helper cannot target a 64-bit process.");
        }
        catch { Handle.Dispose(); throw; }
    }
    internal static string GetArchitecture(int pid)
    {
        using var handle = Native.OpenProcess(0x1000, false, pid);
        if (handle.IsInvalid || !Native.IsWow64Process2(handle, out ushort machine, out ushort nativeMachine)) return "?";
        return (machine == 0 ? nativeMachine : machine) switch { 0x8664 => "x64", 0x14C => "x86", 0xAA64 => "ARM64", _ => "?" };
    }
    internal static nint Ptr(ulong value) => unchecked((nint)value);
    internal byte[] Read(ulong address, int count)
    {
        if (count < 0 || count > 512 * 1024 * 1024) throw new InvalidDataException("Invalid remote read size.");
        byte[] data = new byte[count];
        if (!Native.ReadProcessMemory(Handle, Ptr(address), data, (nuint)count, out nuint read) || read != (nuint)count)
            throw Native.Error($"ReadProcessMemory(0x{address:X}, {count})");
        return data;
    }
    internal void Write(ulong address, byte[] bytes)
    {
        if (!Native.WriteProcessMemory(Handle, Ptr(address), bytes, (nuint)bytes.Length, out nuint written) || written != (nuint)bytes.Length)
            throw Native.Error("WriteProcessMemory");
    }
    internal void Protect(ulong address, int size, uint protection)
    {
        if (size > 0 && !Native.VirtualProtectEx(Handle, Ptr(address), (nuint)size, protection, out _)) throw Native.Error("VirtualProtectEx");
    }
    internal void Flush(ulong address, int size)
    {
        if (!Native.FlushInstructionCache(Handle, Ptr(address), (nuint)size)) throw Native.Error("FlushInstructionCache");
    }
    internal RemoteAllocation Allocate(int size, ulong preferred = 0)
    {
        if (size <= 0 || size > 512 * 1024 * 1024) throw new InvalidDataException("Allocation size is out of range.");
        nint address = Native.VirtualAllocEx(Handle, Ptr(preferred), (nuint)size, 0x3000, 4);
        if (address == 0 && preferred != 0) address = Native.VirtualAllocEx(Handle, 0, (nuint)size, 0x3000, 4);
        if (address == 0) throw Native.Error("VirtualAllocEx");
        return new RemoteAllocation(this, (ulong)(nuint)address);
    }
    internal RemoteAllocation String(string value, bool unicode = false)
    {
        byte[] bytes = unicode ? Encoding.Unicode.GetBytes(value + '\0') : Encoding.ASCII.GetBytes(value + '\0');
        var buffer = Allocate(bytes.Length);
        try { Write(buffer.Address, bytes); return buffer; }
        catch { buffer.Dispose(); throw; }
    }
    internal List<RemoteModule> Modules()
    {
        SafeWaitHandle? snapshot = null;
        for (int attempt = 0; attempt < 8; attempt++)
        {
            snapshot = Native.CreateToolhelp32Snapshot(0x18, (uint)Pid);
            if (!snapshot.IsInvalid) break;
            int error = Marshal.GetLastWin32Error(); snapshot.Dispose(); snapshot = null;
            if (error != 24) throw new Win32Exception(error, "CreateToolhelp32Snapshot");
            Thread.Sleep(10);
        }
        if (snapshot == null) throw new Win32Exception(24, "Module list kept changing.");
        using (snapshot)
        {
            var result = new List<RemoteModule>();
            var entry = new Native.ModuleEntry { Size = (uint)Marshal.SizeOf<Native.ModuleEntry>() };
            if (!Native.Module32FirstW(snapshot, ref entry)) throw Native.Error("Module32First");
            do { result.Add(new(entry.Name, entry.Path, (ulong)(nuint)entry.Base, entry.BaseSize)); }
            while (Native.Module32NextW(snapshot, ref entry));
            int error = Marshal.GetLastWin32Error();
            if (error != 18) throw new Win32Exception(error, "Module32Next");
            return result;
        }
    }
    internal string ReadAscii(ulong address, int max = 1024)
    {
        var bytes = new List<byte>();
        for (int i = 0; i < max; i++)
        {
            byte value = Read(address + (uint)i, 1)[0];
            if (value == 0) return Encoding.ASCII.GetString(bytes.ToArray());
            bytes.Add(value);
        }
        throw new InvalidDataException("Unterminated remote string.");
    }
    internal ulong Export(string module, string symbol, int depth = 0)
    {
        if (depth > 12) throw new InvalidDataException("Export forwarding chain is too deep.");
        if (!module.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) module += ".dll";
        var loaded = Modules();
        var found = loaded.FirstOrDefault(m => m.Name.Equals(module, StringComparison.OrdinalIgnoreCase));
        if (found == null && (module.StartsWith("api-", StringComparison.OrdinalIgnoreCase) || module.StartsWith("ext-", StringComparison.OrdinalIgnoreCase)))
            found = loaded.FirstOrDefault(m => m.Name.Equals("kernelbase.dll", StringComparison.OrdinalIgnoreCase));
        if (found == null) throw new InvalidOperationException($"Target module {module} is not loaded.");
        return ExportAt(found.Base, symbol, depth);
    }
    internal ulong ExportAt(ulong module, string symbol, int depth = 0)
    {
        byte[] dos = Read(module, 64);
        int offset = BinaryPrimitives.ReadInt32LittleEndian(dos.AsSpan(60));
        if (offset is < 64 or > 1024 * 1024) throw new InvalidDataException("Invalid remote PE offset.");
        byte[] nt = Read(module + (uint)offset, 264);
        if (BinaryPrimitives.ReadUInt32LittleEndian(nt) != 0x4550) throw new InvalidDataException("Invalid remote PE signature.");
        bool is64 = BinaryPrimitives.ReadUInt16LittleEndian(nt.AsSpan(24)) == 0x20B;
        int directory = is64 ? 136 : 120;
        uint rva = BinaryPrimitives.ReadUInt32LittleEndian(nt.AsSpan(directory));
        uint size = BinaryPrimitives.ReadUInt32LittleEndian(nt.AsSpan(directory + 4));
        if (rva == 0 || size < 40) throw new MissingMethodException($"No exports in module 0x{module:X}.");
        byte[] exports = Read(module + rva, 40);
        uint baseOrdinal = BinaryPrimitives.ReadUInt32LittleEndian(exports.AsSpan(16));
        uint functions = BinaryPrimitives.ReadUInt32LittleEndian(exports.AsSpan(20));
        uint names = BinaryPrimitives.ReadUInt32LittleEndian(exports.AsSpan(24));
        if (functions > 100000 || names > 100000) throw new InvalidDataException("Oversized export table.");
        uint addressTable = BinaryPrimitives.ReadUInt32LittleEndian(exports.AsSpan(28));
        uint nameTable = BinaryPrimitives.ReadUInt32LittleEndian(exports.AsSpan(32));
        uint ordinalTable = BinaryPrimitives.ReadUInt32LittleEndian(exports.AsSpan(36));
        uint index = uint.MaxValue;
        if (symbol.StartsWith('#') && uint.TryParse(symbol.AsSpan(1), out uint ordinal) && ordinal >= baseOrdinal)
            index = ordinal - baseOrdinal;
        else
        {
            byte[] nameRvas = Read(module + nameTable, checked((int)names * 4));
            byte[] ordinals = Read(module + ordinalTable, checked((int)names * 2));
            for (int i = 0; i < names; i++)
                if (ReadAscii(module + BinaryPrimitives.ReadUInt32LittleEndian(nameRvas.AsSpan(i * 4))) == symbol)
                { index = BinaryPrimitives.ReadUInt16LittleEndian(ordinals.AsSpan(i * 2)); break; }
        }
        if (index >= functions) throw new MissingMethodException($"Export {symbol} was not found.");
        uint function = BinaryPrimitives.ReadUInt32LittleEndian(Read(module + addressTable + index * 4, 4));
        if (function == 0) throw new MissingMethodException($"Export {symbol} is empty.");
        if (function >= rva && (ulong)function < (ulong)rva + size)
        {
            if (depth >= 12) throw new InvalidDataException("Export forwarding chain is too deep.");
            string forward = ReadAscii(module + function); int dot = forward.LastIndexOf('.');
            if (dot <= 0) throw new InvalidDataException("Malformed forwarded export.");
            return Export(forward[..dot], forward[(dot + 1)..], depth + 1);
        }
        return module + function;
    }
    internal ulong Call(ulong function, params ulong[] args)
    {
        if (args.Length > 4) throw new ArgumentException("At most four native arguments are supported.");
        using var output = Allocate(16);
        byte[] stub = BuildCallStub(Is64, function, args, output.Address);
        using var code = Allocate(stub.Length);
        Write(code.Address, stub); Protect(code.Address, stub.Length, 0x20); Flush(code.Address, stub.Length);
        using SafeWaitHandle thread = options.ExistingThread ? Queue(code.Address) :
            Native.CreateRemoteThread(Handle, 0, 0, Ptr(code.Address), 0, 0, out _);
        if (thread.IsInvalid) throw Native.Error("CreateRemoteThread");
        var timer = Stopwatch.StartNew();
        bool completed = false;
        try
        {
            while (timer.ElapsedMilliseconds < options.TimeoutMs)
            {
                byte[] status = Read(output.Address, 16);
                if (BinaryPrimitives.ReadUInt32LittleEndian(status.AsSpan(8)) == 1)
                {
                    // A remote thread must return past the completion store before its code can be released.
                    if (!options.ExistingThread)
                    {
                        uint wait = Native.WaitForSingleObject(thread, (uint)Math.Max(1, options.TimeoutMs - timer.ElapsedMilliseconds));
                        if (wait == 0xFFFFFFFF) throw Native.Error("WaitForSingleObject");
                        if (wait != 0) break;
                    }
                    else
                    {
                        // APC completion precedes the epilogue; keep that tiny code block until process exit.
                        code.Retain();
                    }
                    completed = true;
                    return Is64 ? BinaryPrimitives.ReadUInt64LittleEndian(status) : BinaryPrimitives.ReadUInt32LittleEndian(status);
                }
                if (!options.ExistingThread && Native.WaitForSingleObject(thread, 0) == 0)
                {
                    completed = true;
                    // The thread can finish between the earlier memory read and the wait result.
                    status = Read(output.Address, 16);
                    if (BinaryPrimitives.ReadUInt32LittleEndian(status.AsSpan(8)) == 1)
                        return Is64 ? BinaryPrimitives.ReadUInt64LittleEndian(status) : BinaryPrimitives.ReadUInt32LittleEndian(status);
                    if (!Native.GetExitCodeThread(thread, out uint exit)) throw Native.Error("GetExitCodeThread");
                    throw new InvalidOperationException($"Native routine ended without a result (thread code 0x{exit:X8}).");
                }
                Thread.Sleep(10);
            }
        }
        catch (Exception ex) when (!completed && ex is not PendingRemoteCallException)
        {
            throw new PendingRemoteCallException($"Remote call state is unknown: {ex.Message}. Its buffers were retained until the target exits.");
        }
        finally
        {
            if (!completed) { code.Retain(); output.Retain(); }
        }
        throw new PendingRemoteCallException($"Native call did not finish in {options.TimeoutMs} ms. It may still execute; its remote buffers were retained until the target exits.");
    }
    private SafeWaitHandle Queue(ulong code)
    {
        using var process = Process.GetProcessById(Pid);
        var ids = process.Threads.Cast<ProcessThread>().Select(t => t.Id).Order().ToArray();
        if (options.ThreadId > 0) ids = ids.Where(id => id == options.ThreadId).ToArray();
        foreach (int id in ids)
        {
            var handle = Native.OpenThread(0x10 | 0x40 | 0x100000, false, (uint)id);
            if (handle.IsInvalid) { handle.Dispose(); continue; }
            if (Native.QueueUserAPC(Ptr(code), handle, 0) != 0)
            { log($"Queued APC on thread {id}; waiting for an alertable wait."); return handle; }
            handle.Dispose();
        }
        throw new InvalidOperationException("Could not queue an APC on a target thread.");
    }
    internal ulong LoadLibrary(string path, bool unicode = true)
    {
        using var argument = String(path, unicode);
        try
        {
            ulong result = Call(Export("kernel32", unicode ? "LoadLibraryW" : "LoadLibraryA"), argument.Address);
            if (result == 0) throw new InvalidOperationException($"Windows could not load '{path}'. Check dependencies, DLL architecture, and DllMain.");
            return result;
        }
        catch (PendingRemoteCallException) { argument.Retain(); throw; }
    }
    internal ulong GetProcAddress(ulong module, string name)
    {
        using var arg = String(name);
        try { return Call(Export("kernel32", "GetProcAddress"), module, arg.Address); }
        catch (PendingRemoteCallException) { arg.Retain(); throw; }
    }
    internal void EraseHeaders(ulong module, int sizeOfHeaders)
    {
        if (sizeOfHeaders is <= 0 or > 1024 * 1024) throw new InvalidDataException("Invalid PE header size.");
        Protect(module, sizeOfHeaders, 0x04);
        Write(module, new byte[sizeOfHeaders]);
        Protect(module, sizeOfHeaders, 0x02);
    }
    internal int UnlinkModule(ulong module)
    {
        ulong peb = GetPebAddress();
        ulong ldr = ReadPointer(peb + (Is64 ? 0x18u : 0x0Cu));
        if (ldr == 0) throw new InvalidOperationException("Target PEB_LDR_DATA is not initialized.");
        ulong ptrSize = Is64 ? 8u : 4u;
        ulong dllBaseOffset = Is64 ? 0x30u : 0x18u;
        (ulong head, ulong linkOffset)[] lists = Is64
            ? [(ldr + 0x10, 0x00), (ldr + 0x20, 0x10), (ldr + 0x30, 0x20)]
            : [(ldr + 0x0C, 0x00), (ldr + 0x14, 0x08), (ldr + 0x1C, 0x10)];
        int unlinked = 0;
        foreach (var (head, linkOffset) in lists)
        {
            ulong curr = ReadPointer(head);
            for (int i = 0; i < 4096 && curr != 0 && curr != head; i++)
            {
                ulong next = ReadPointer(curr);
                ulong entry = curr - linkOffset;
                if (ReadPointer(entry + dllBaseOffset) == module)
                {
                    ulong prev = ReadPointer(curr + ptrSize);
                    if (next != 0 && prev != 0)
                    {
                        WritePointer(prev, next);
                        WritePointer(next + ptrSize, prev);
                        WritePointer(curr, curr);
                        WritePointer(curr + ptrSize, curr);
                        unlinked++;
                    }
                    break;
                }
                curr = next;
            }
        }
        if (unlinked == 0) throw new InvalidOperationException($"Module 0x{module:X} was not found in PEB loader lists.");
        return unlinked;
    }
    private ulong GetPebAddress()
    {
        if (!Is64 && Environment.Is64BitProcess)
        {
            byte[] wow64 = new byte[8];
            int status = Native.NtQueryInformationProcess(Handle, 26, wow64, wow64.Length, out _);
            if (status != 0) throw new InvalidOperationException($"NtQueryInformationProcess(Wow64) failed (0x{status:X8}).");
            ulong peb32 = BinaryPrimitives.ReadUInt64LittleEndian(wow64);
            if (peb32 == 0) throw new InvalidOperationException("Target WOW64 PEB address is null.");
            return peb32;
        }
        byte[] pbi = new byte[Environment.Is64BitProcess ? 48 : 24];
        int pbiStatus = Native.NtQueryInformationProcess(Handle, 0, pbi, pbi.Length, out _);
        if (pbiStatus != 0) throw new InvalidOperationException($"NtQueryInformationProcess(Basic) failed (0x{pbiStatus:X8}).");
        ulong peb = Environment.Is64BitProcess
            ? BinaryPrimitives.ReadUInt64LittleEndian(pbi.AsSpan(8))
            : BinaryPrimitives.ReadUInt32LittleEndian(pbi.AsSpan(4));
        if (peb == 0) throw new InvalidOperationException("Target PEB address is null.");
        return peb;
    }
    private ulong ReadPointer(ulong address)
    {
        byte[] data = Read(address, Is64 ? 8 : 4);
        return Is64 ? BinaryPrimitives.ReadUInt64LittleEndian(data) : BinaryPrimitives.ReadUInt32LittleEndian(data);
    }
    private void WritePointer(ulong address, ulong value)
    {
        byte[] data = new byte[Is64 ? 8 : 4];
        if (Is64) BinaryPrimitives.WriteUInt64LittleEndian(data, value);
        else BinaryPrimitives.WriteUInt32LittleEndian(data, checked((uint)value));
        Write(address, data);
    }
    internal static byte[] BuildCallStub(bool is64, ulong function, ulong[] args, ulong output)
    {
        using var memory = new MemoryStream(); using var w = new BinaryWriter(memory);
        if (is64)
        {
            w.Write(new byte[] { 0x48, 0x83, 0xEC, 0x28 });
            byte[][] moves = [[0x48, 0xB9], [0x48, 0xBA], [0x49, 0xB8], [0x49, 0xB9]];
            for (int i = 0; i < args.Length; i++) { w.Write(moves[i]); w.Write(args[i]); }
            w.Write(new byte[] { 0x48, 0xB8 }); w.Write(function); w.Write(new byte[] { 0xFF, 0xD0 });
            w.Write(new byte[] { 0x49, 0xBA }); w.Write(output);
            w.Write(new byte[] { 0x49, 0x89, 0x02, 0x41, 0xC7, 0x42, 0x08, 1, 0, 0, 0, 0x31, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3 });
        }
        else
        {
            for (int i = args.Length - 1; i >= 0; i--) { w.Write((byte)0x68); w.Write(checked((uint)args[i])); }
            w.Write((byte)0xB8); w.Write(checked((uint)function)); w.Write(new byte[] { 0xFF, 0xD0, 0xBA });
            w.Write(checked((uint)output));
            w.Write(new byte[] { 0x89, 0x02, 0xC7, 0x42, 0x08, 1, 0, 0, 0, 0x31, 0xC0, 0xC2, 0x04, 0x00 });
        }
        return memory.ToArray();
    }
    public void Dispose() => Handle.Dispose();
}

internal sealed class RemoteAllocation(RemoteProcess process, ulong address) : IDisposable
{
    internal ulong Address { get; } = address;
    private bool retained;
    internal void Retain() => retained = true;
    public void Dispose()
    {
        if (!retained && !Native.VirtualFreeEx(process.Handle, RemoteProcess.Ptr(Address), 0, 0x8000))
            System.Diagnostics.Trace.WriteLine(Native.Error("VirtualFreeEx"));
    }
}
