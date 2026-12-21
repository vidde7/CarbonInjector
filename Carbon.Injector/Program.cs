using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Windows;
using Carbon.Core;

namespace Carbon.InjectorApp;

internal static class Program
{
    [DllImport("kernel32.dll")] private static extern bool AttachConsole(uint id);

    [STAThread]
    private static int Main(string[] args)
    {
        if (args is ["--preview", var file])
        {
            var app = CreateApp();
            var win = new MainWindow();
            win.RenderPreview(Path.GetFullPath(file));
            app.Shutdown();
            return 0;
        }
        if (args is ["--preview-settings", var settingsFile])
        {
            var app = CreateApp();
            var win = new SettingsWindow(new UiOptions(), ["Initialize"]);
            win.RenderPreview(Path.GetFullPath(settingsFile));
            app.Shutdown();
            return 0;
        }
        if (args is ["--preview-settings", var settingsPageFile, var pageText] && int.TryParse(pageText, out int page) && page is >= 0 and <= 2)
        {
            var app = CreateApp();
            var win = new SettingsWindow(new UiOptions(), ["Initialize"]);
            win.RenderPreview(Path.GetFullPath(settingsPageFile), page);
            app.Shutdown();
            return 0;
        }
        if (args.Length != 0)
        {
            AttachConsole(uint.MaxValue);
            return RunCli(args);
        }
        var uiApp = CreateApp();
        return uiApp.Run(new MainWindow());
    }

    private static Application CreateApp()
    {
        var app = new Application();
        app.Resources.MergedDictionaries.Add(new ResourceDictionary
        {
            Source = new Uri("/Carbon.Injector;component/Theme.xaml", UriKind.Relative)
        });
        return app;
    }

    private static int RunCli(string[] args)
    {
        try
        {
            if (args is ["--help"])
            {
                Console.WriteLine("Carbon.Injector --pid PID --dll PATH [--method native|manual] [--init EXPORT] [--arg TEXT] [--apc] [--thread TID] [--timeout MS] [--unlink] [--erase-headers] [--skip-tls] [--skip-exceptions] [--debug]");
                return 0;
            }
            var values = new Dictionary<string, string>(StringComparer.Ordinal);
            var flags = new HashSet<string>(StringComparer.Ordinal);
            string[] switches = ["--apc", "--unlink", "--erase-headers", "--skip-tls", "--skip-exceptions", "--debug"];
            string[] valued = ["--pid", "--dll", "--method", "--init", "--arg", "--thread", "--timeout"];
            for (int i = 0; i < args.Length; i++)
            {
                if (switches.Contains(args[i])) { if (!flags.Add(args[i])) throw new ArgumentException("Duplicate option."); }
                else if (valued.Contains(args[i]) && i + 1 < args.Length)
                { string name = args[i++]; if (!values.TryAdd(name, args[i])) throw new ArgumentException("Duplicate option."); }
                else throw new ArgumentException($"Unknown or incomplete option: {args[i]}");
            }
            if (!values.TryGetValue("--pid", out string? pidText) || !int.TryParse(pidText, out int pid) || pid <= 0 || !values.TryGetValue("--dll", out string? path))
                throw new ArgumentException("--pid PID and --dll PATH are required. Use --help for options.");
            string method = values.GetValueOrDefault("--method", "native");
            if (method is not ("native" or "manual")) throw new ArgumentException("Method must be native or manual.");
            var options = new InjectionOptions
            {
                Method = method == "manual" ? InjectionMethod.ManualMap : InjectionMethod.NativeLoad,
                ExistingThread = flags.Contains("--apc"), ThreadId = int.Parse(values.GetValueOrDefault("--thread", "0")),
                TimeoutMs = int.Parse(values.GetValueOrDefault("--timeout", "15000")),
                SkipTls = flags.Contains("--skip-tls"), SkipExceptions = flags.Contains("--skip-exceptions"),
                UnlinkModule = flags.Contains("--unlink"), EraseHeaders = flags.Contains("--erase-headers"),
                DebugPrivilege = flags.Contains("--debug"),
                InitExport = values.GetValueOrDefault("--init", ""), InitArgument = values.GetValueOrDefault("--arg", "")
            };
            var result = Injector.Inject(pid, path, options, Console.Error.WriteLine);
            Console.WriteLine(JsonSerializer.Serialize(result)); return 0;
        }
        catch (Exception ex) { Console.Error.WriteLine(ex.Message); return 1; }
    }
}
