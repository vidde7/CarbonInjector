# Carbon Injector

A lightweight, dark-themed Windows DLL injector written in C# (.NET 10 / WPF) with an x64 UI/CLI (`Carbon.Injector.exe`) and an x86 APC helper (`Helpers/Slate.Worker.exe`). There is no C/C++ codebase or kernel driver.

## Features

- **Injection methods**
  - **Native load** — Calls the Windows loader in the target process.
  - **Manual map** — Maps PE sections, applies x86/x64 relocations, resolves normal and delay imports, sets section protections, runs supported TLS callbacks, registers x64 unwind info, and calls `DllMain` (`DLL_PROCESS_ATTACH`).
- **x86 & x64 support** — Single x64 interface handles both x86 and x64 native DLLs; the bundled x86 worker handles APC calls into 32-bit processes.
- **Target modes** — Attach to a running process (list or PID), launch an executable, or wait for a process name (with skip count, timeout, and continuous watch).
- **Execution options** — Create remote thread or queue user APC on an existing thread (`--apc`, optional `--thread TID`), optional `SeDebugPrivilege` elevation, configurable delays/timeouts, and optional post-load initialization export (`uintptr_t WINAPI Initialize(const wchar_t* argument)`).
- **Manual-map flags** — Skip TLS callbacks, skip x64 exception registration, unlink module from PEB loader lists, or erase PE headers.

## Project Structure

- `Slate.Core` — PE parser, native Win32 interop, remote process memory/execution, native & manual-map injection engine.
- `Slate.Injector` — WPF desktop UI and CLI entry point (`Carbon.Injector.exe`).
- `Slate.Worker` — Minimal x86 helper executable (`Helpers/Slate.Worker.exe`) for 32-bit APC injection.
- `Slate.Verify` — Local integration test runner and synthetic native PE probe generator.

## Requirements

- Windows 10/11 (x64)
- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) (for building from source)

## Building

From the repository root:

```powershell
# Standard build
dotnet build Slate.slnx -c Release

# Publish self-contained binaries to .\dist\
.\build.ps1

# Publish and run the local integration test suite
.\build.ps1 -Verify
```

`.\build.ps1` outputs `dist\Carbon.Injector.exe` and `dist\Helpers\Slate.Worker.exe`. Keep the `Helpers\` directory next to `Carbon.Injector.exe` when injecting into 32-bit processes via APC.

## Usage

### GUI

Run `dist\Carbon.Injector.exe`:
1. Select **Process**, **Launch**, or **Wait** as the target mode.
2. Add or drag-and-drop native x86/x64 DLLs (must match the target process architecture; managed .NET assemblies are rejected).
3. Configure injection method, initialization export, and timing in **Settings**, then click **Inject**.

Run elevated as Administrator if the target process requires higher privileges.

### CLI

`Carbon.Injector.exe` also supports headless CLI execution (returns JSON on stdout, logs on stderr, exit code `1` on error):

```powershell
.\Carbon.Injector.exe --pid 1234 --dll "C:\Path\To\Payload.dll" --method native
.\Carbon.Injector.exe --pid 1234 --dll "C:\Path\To\Payload.dll" --method manual --init Initialize --arg "hello"
```

Options:
- `--pid PID` — Target process ID (required)
- `--dll PATH` — Path to native DLL (required)
- `--method native|manual` — Injection method (default: `native`)
- `--init EXPORT` — Optional initialization export name or `#ordinal`
- `--arg TEXT` — UTF-16 string argument passed to the initialization export
- `--apc` — Queue user APC on an existing alertable thread instead of creating a thread
- `--thread TID` — Specific thread ID for APC (`0` = first accessible thread)
- `--timeout MS` — Execution timeout in milliseconds (`500`–`120000`, default: `15000`)
- `--unlink` — Unlink module from PEB loader lists
- `--erase-headers` — Erase PE headers after mapping
- `--skip-tls` — Skip TLS callbacks during manual mapping
- `--skip-exceptions` — Skip x64 unwind/exception table registration during manual mapping
- `--debug` — Request `SeDebugPrivilege` on the current process token
- `--help` — Print CLI usage

## Compatibility & Limitations

- User-mode only; does not include a kernel driver or anti-cheat bypass.
- Manual mapping does not allocate Windows static TLS data or replicate full SxS/CFG loader registration; DLLs relying on static TLS must use `native`.
- Manually mapped modules remain in target memory until the target exits.
