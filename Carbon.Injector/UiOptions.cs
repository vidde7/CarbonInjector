using Carbon.Core;

namespace Carbon.InjectorApp;

internal sealed record UiOptions
{
    internal InjectionOptions Injection { get; init; } = new();
    internal int DelayMs { get; init; }
    internal int IntervalMs { get; init; }
    internal int SkipCount { get; init; }
    internal int WaitSeconds { get; init; } = 60;
    internal bool KeepWatching { get; init; }
    internal bool CloseAfter { get; init; }
    internal string Arguments { get; init; } = "";
}
