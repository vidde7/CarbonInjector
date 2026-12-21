namespace Carbon.Core;

public enum InjectionMethod { NativeLoad, ManualMap }
public sealed record InjectionOptions
{
    public InjectionMethod Method { get; init; }
    public bool ExistingThread { get; init; }
    public int ThreadId { get; init; }
    public bool SkipTls { get; init; }
    public bool SkipExceptions { get; init; }
    public bool UnlinkModule { get; init; }
    public bool EraseHeaders { get; init; }
    public bool DebugPrivilege { get; init; }
    public string InitExport { get; init; } = "";
    public string InitArgument { get; init; } = "";
    public int TimeoutMs { get; init; } = 15000;
}
public sealed record InjectionResult(int ProcessId, string Library, string Architecture,
    string Method, ulong ModuleBase, ulong? InitResult);
public sealed class PendingRemoteCallException(string message) : TimeoutException(message);
