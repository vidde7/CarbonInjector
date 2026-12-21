using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Carbon.Core;

internal static class Native
{
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool IsWow64Process2(SafeProcessHandle process, out ushort machine, out ushort nativeMachine);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern nint VirtualAllocEx(SafeProcessHandle process, nint address, nuint size, uint type, uint protection);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool VirtualFreeEx(SafeProcessHandle process, nint address, nuint size, uint type);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool WriteProcessMemory(SafeProcessHandle process, nint address, byte[] data, nuint size, out nuint written);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool ReadProcessMemory(SafeProcessHandle process, nint address, byte[] data, nuint size, out nuint read);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool VirtualProtectEx(SafeProcessHandle process, nint address, nuint size, uint protection, out uint previous);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool FlushInstructionCache(SafeProcessHandle process, nint address, nuint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern SafeWaitHandle CreateRemoteThread(SafeProcessHandle process, nint attributes, nuint stack,
        nint entry, nint argument, uint flags, out uint threadId);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern SafeWaitHandle OpenThread(uint access, bool inherit, uint id);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern uint QueueUserAPC(nint routine, SafeWaitHandle thread, nuint argument);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern uint WaitForSingleObject(SafeWaitHandle handle, uint timeout);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool GetExitCodeThread(SafeWaitHandle handle, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool GetExitCodeProcess(SafeProcessHandle handle, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern SafeWaitHandle CreateToolhelp32Snapshot(uint flags, uint pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    internal static extern bool Module32FirstW(SafeWaitHandle snapshot, ref ModuleEntry entry);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    internal static extern bool Module32NextW(SafeWaitHandle snapshot, ref ModuleEntry entry);
    [DllImport("advapi32.dll", SetLastError = true)]
    internal static extern bool OpenProcessToken(nint process, uint access, out SafeAccessTokenHandle token);
    [DllImport("kernel32.dll")]
    internal static extern nint GetCurrentProcess();
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    internal static extern bool LookupPrivilegeValueW(string? system, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    internal static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, bool disable, ref TokenPrivileges state,
        int length, out TokenPrivileges previous, out int returnedLength);
    [DllImport("ntdll.dll")]
    internal static extern int NtQueryInformationProcess(SafeProcessHandle process, int infoClass, byte[] buffer,
        int length, out int returnLength);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct ModuleEntry
    {
        internal uint Size, ModuleId, ProcessId, GlobalUsage, ProcessUsage;
        internal nint Base;
        internal uint BaseSize;
        internal nint Module;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] internal string Name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] internal string Path;
    }
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    internal struct TokenPrivileges { internal uint Count; internal long Luid; internal uint Attributes; }
    internal static Win32Exception Error(string operation) => new(Marshal.GetLastWin32Error(), operation);
}

internal sealed class DebugPrivilege : IDisposable
{
    private readonly SafeAccessTokenHandle token;
    private Native.TokenPrivileges previous;
    public DebugPrivilege()
    {
        if (!Native.OpenProcessToken(Native.GetCurrentProcess(), 0x28, out token)) throw Native.Error("OpenProcessToken");
        try
        {
            if (!Native.LookupPrivilegeValueW(null, "SeDebugPrivilege", out long luid)) throw Native.Error("LookupPrivilegeValue");
            var value = new Native.TokenPrivileges { Count = 1, Luid = luid, Attributes = 2 };
            if (!Native.AdjustTokenPrivileges(token, false, ref value, Marshal.SizeOf<Native.TokenPrivileges>(), out previous, out _))
                throw Native.Error("AdjustTokenPrivileges");
            int error = Marshal.GetLastWin32Error();
            if (error != 0) throw new Win32Exception(error, "SeDebugPrivilege is not available in this token. Run elevated if needed.");
        }
        catch { token.Dispose(); throw; }
    }
    public void Dispose()
    {
        if (previous.Count > 0 && !Native.AdjustTokenPrivileges(token, false, ref previous, 0, out _, out _))
            System.Diagnostics.Trace.WriteLine(Native.Error("Restore debug privilege"));
        token.Dispose();
    }
}
