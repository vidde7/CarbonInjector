# Carbon Injector

A minimal Windows DLL injector written in C# (.NET 10 / WPF). It lets you load native x86 or x64 DLLs into running Windows processes from a desktop UI or the command line.

## How It Works (The Basics)

Normally, Windows loads a DLL when a program asks for it. A DLL injector forces another running process to load your DLL instead. Carbon Injector supports two ways to do this:

1. **Native Load (`LoadLibrary`)** — Tells the target process to call the standard Windows `LoadLibraryW` API.
   - **Pros:** Simple, reliable, and Windows handles everything (imports, relocations, TLS, loader lists).
   - **Cons:** The DLL shows up in the process's normal module list (`PEB`).
2. **Manual Map** — Reads the DLL from disk, allocates memory inside the target process, copies the PE sections manually, fixes relocations and imports, sets memory protections, and calls `DllMain` directly.
   - **Pros:** Bypasses `LoadLibrary` so Windows doesn't register the DLL in its loader list.
   - **Cons:** Doesn't replicate every OS loader feature (for example, static TLS or SxS activation).

### Execution Methods

Once the DLL is ready, the injector still needs a thread inside the target process to run the loader or `DllMain`:

- **New Thread (`CreateRemoteThread`)** — Spawns a fresh thread in the target. Works in most cases.
- **Existing Thread APC (`--apc`)** — Queues an Asynchronous Procedure Call onto a thread that already exists in the target. The target thread only runs it when it enters an alertable wait state.
  - Because a 64-bit process cannot directly queue a 32-bit APC routine in WoW64, `Carbon.Injector.exe` delegates x86 APC calls to a small 32-bit helper (`Helpers\Carbon.Worker.exe`).

## Building

Requires **Windows 10/11 (x64)** and the **[.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)**.

```powershell
# Publish standalone executables to .\dist\
.\build.ps1

# Publish and run the built-in 18-check verification suite
.\build.ps1 -Verify
```

This produces `dist\Carbon.Injector.exe` and `dist\Helpers\Carbon.Worker.exe`. Keep the `Helpers\` folder next to `Carbon.Injector.exe` if you plan to inject into 32-bit processes using APC.

## Quick Start

### Using the GUI
1. Run `dist\Carbon.Injector.exe` (run as Administrator if the target process is elevated).
2. Pick a target mode: **Process** (attach by list/PID), **Launch** (start an `.exe` and inject), or **Wait** (wait for a process name to appear).
3. Drag and drop your native `.dll` (x86 for 32-bit targets, x64 for 64-bit targets; managed .NET DLLs are rejected).
4. Open **Settings** if you want to switch between Native Load and Manual Map, set an `Initialize` export, or enable PEB unlinking / header erasing, then click **Inject**.

### Using the CLI
```powershell
# Standard LoadLibrary injection
.\Carbon.Injector.exe --pid 1234 --dll "C:\Path\To\MyMod.dll"

# Manual map with an optional init export: uintptr_t WINAPI Initialize(const wchar_t* arg)
.\Carbon.Injector.exe --pid 1234 --dll "C:\Path\To\MyMod.dll" --method manual --init Initialize --arg "hello"
```

Run `.\Carbon.Injector.exe --help` to see all available flags (`--apc`, `--thread`, `--timeout`, `--unlink`, `--erase-headers`, `--skip-tls`, `--skip-exceptions`, `--debug`).

## Project Layout

- `Carbon.Core` — PE parser, Win32 interop, and the native / manual-map injection engine.
- `Carbon.Injector` — WPF user interface and CLI runner.
- `Carbon.Worker` — 32-bit helper used for x86 APC injection.
- `Carbon.Verify` — Automated test suite that builds tiny synthetic native DLLs and tests injection against local disposable processes.

## Limitations

- User-mode only (no kernel driver or anti-cheat bypass).
- DLLs that depend on static TLS (`__declspec(thread)`) should use **Native Load**, as manual mapping does not allocate static TLS slots.
- Manually mapped DLLs stay in memory until the target process exits.
