using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Microsoft.Win32;
using Carbon.Core;

namespace Carbon.InjectorApp;

internal sealed record ProcessItem(int Pid, string ProcessName, string Architecture, bool HasWindow)
{
    public string Meta => $"{Pid} · {Architecture}";
    public override string ToString() => $"{ProcessName} · {Pid} · {Architecture}";
}

internal sealed record LibraryItem(string Name, string Architecture, string Path, DllInformation Info);

public partial class MainWindow : Window
{
    private readonly ObservableCollection<LibraryItem> libraries = [];
    private readonly List<ProcessItem> processItems = [];
    private UiOptions options = new();
    private CancellationTokenSource? active;
    private int selectedPid;
    private bool closeRequested;

    public MainWindow()
    {
        InitializeComponent();
        LibrariesList.ItemsSource = libraries;
        TargetModeBox.SelectedIndex = 0;
        Loaded += (_, _) => RefreshProcesses();
        Closing += OnWindowClosing;
        Log("Select a process or drop native DLLs into the library list.");
    }

    private void OnMinimizeClick(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();

    private void OnTargetModeChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded && ProcessBox == null) return;
        int mode = TargetModeBox.SelectedIndex;
        ProcessBox.Visibility = mode == 0 ? Visibility.Visible : Visibility.Collapsed;
        ExecutableBox.Visibility = mode == 1 ? Visibility.Visible : Visibility.Collapsed;
        WaitNameBox.Visibility = mode == 2 ? Visibility.Visible : Visibility.Collapsed;
        ActionBrowseButton.Content = mode == 1 ? "…" : "↻";
    }

    private void OnProcessSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ProcessBox.SelectedItem is ProcessItem p) selectedPid = p.Pid;
    }

    private void OnRefreshOrBrowseClick(object sender, RoutedEventArgs e)
    {
        if (TargetModeBox.SelectedIndex != 1) { RefreshProcesses(); return; }
        var dialog = new OpenFileDialog { Filter = "Programs (*.exe)|*.exe", CheckFileExists = true };
        if (dialog.ShowDialog(this) == true) ExecutableBox.Text = dialog.FileName;
    }

    private void RefreshProcesses()
    {
        int previous = selectedPid;
        processItems.Clear();
        int skipped = 0;
        foreach (Process process in Process.GetProcesses())
        {
            using (process)
            {
                try
                {
                    if (process.Id == Environment.ProcessId || process.Id == 0) continue;
                    processItems.Add(new(process.Id, process.ProcessName, Injector.ArchitectureOf(process.Id), !string.IsNullOrWhiteSpace(process.MainWindowTitle)));
                }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException) { skipped++; }
            }
        }
        processItems.Sort((a, b) =>
        {
            int win = b.HasWindow.CompareTo(a.HasWindow);
            if (win != 0) return win;
            int name = StringComparer.OrdinalIgnoreCase.Compare(a.ProcessName, b.ProcessName);
            return name != 0 ? name : a.Pid.CompareTo(b.Pid);
        });
        ProcessBox.ItemsSource = null;
        ProcessBox.ItemsSource = processItems;
        var match = processItems.FirstOrDefault(p => p.Pid == previous);
        if (match != null) ProcessBox.SelectedItem = match;
        else if (processItems.Count > 0) ProcessBox.SelectedIndex = 0;
        StatusText.Text = $"{processItems.Count} processes{(skipped > 0 ? $"; {skipped} inaccessible" : "")}";
    }

    private void OnAddClick(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Filter = "Native libraries (*.dll)|*.dll|All files (*.*)|*.*", Multiselect = true };
        if (dialog.ShowDialog(this) == true) AddLibraries(dialog.FileNames);
    }

    private void OnRemoveClick(object sender, RoutedEventArgs e)
    {
        foreach (var item in LibrariesList.SelectedItems.Cast<LibraryItem>().ToList())
            libraries.Remove(item);
    }

    private void OnLibrariesSizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (LibrariesList.ActualWidth > 160)
            PathColumn.Width = Math.Max(110, LibrariesList.ActualWidth - 105 - 42 - 6);
    }

    private void OnLibrariesDragEnter(object sender, DragEventArgs e)
    {
        e.Effects = active == null && e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private void OnLibrariesDrop(object sender, DragEventArgs e)
    {
        if (e.Data.GetData(DataFormats.FileDrop) is string[] files) AddLibraries(files);
    }

    private void AddLibraries(IEnumerable<string> paths)
    {
        if (active != null) return;
        foreach (string path in paths)
        {
            try
            {
                var info = Injector.Inspect(path);
                if (libraries.Any(item => string.Equals(item.Path, info.Path, StringComparison.OrdinalIgnoreCase))) continue;
                libraries.Add(new(Path.GetFileName(info.Path), info.Architecture, info.Path, info));
                Log($"Added {Path.GetFileName(info.Path)} ({info.Architecture}; {info.Exports.Length} named exports).");
            }
            catch (Exception ex) { Log($"Cannot add {Path.GetFileName(path)}: {ex.Message}"); }
        }
    }

    private void OnSettingsClick(object sender, RoutedEventArgs e)
    {
        string[] exports = libraries.Count > 0 ? libraries[0].Info.Exports : [];
        var dialog = new SettingsWindow(options, exports) { Owner = this };
        if (dialog.ShowDialog() == true)
        {
            options = dialog.Result;
            SummaryText.Text = BuildSummary(options.Injection);
        }
    }

    private static string BuildSummary(InjectionOptions opt)
    {
        var parts = new List<string>
        {
            opt.Method == InjectionMethod.NativeLoad ? "Native load" : "Manual map",
            opt.ExistingThread ? "Existing thread / APC" : "New remote thread"
        };
        if (opt.Method == InjectionMethod.NativeLoad && opt.UnlinkModule) parts.Add("Unlink PEB");
        if (opt.EraseHeaders) parts.Add("Erase headers");
        return string.Join("  ·  ", parts);
    }

    private async void OnInjectClick(object sender, RoutedEventArgs e) => await RunAsync();

    private void OnStopClick(object sender, RoutedEventArgs e)
    {
        active?.Cancel();
        StatusText.Text = "Stopping after the current native call…";
    }

    private void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        if (active != null)
        {
            e.Cancel = true;
            closeRequested = true;
            active.Cancel();
            StatusText.Text = "Stopping before closing…";
        }
    }

    private async Task RunAsync()
    {
        if (active != null) return;
        string[] paths = libraries.Select(item => item.Path).ToArray();
        if (paths.Length == 0) { Log("Add at least one native DLL first."); return; }

        int mode = TargetModeBox.SelectedIndex;
        int targetPid = ProcessBox.SelectedItem is ProcessItem selected ? selected.Pid : selectedPid;
        string exe = ExecutableBox.Text.Trim();
        string name = Path.GetFileNameWithoutExtension(WaitNameBox.Text.Trim());

        if (mode == 0 && targetPid <= 0) { Log("Select a target process first."); return; }
        if (mode == 1 && (!File.Exists(exe) || !exe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))) { Log("Choose an existing .exe file."); return; }
        if (mode == 2 && (string.IsNullOrWhiteSpace(name) || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)) { Log("Enter a process name, for example MyApp.exe."); return; }

        using var cts = new CancellationTokenSource();
        active = cts;
        SetBusy(true);
        bool success = false;
        try
        {
            if (mode == 1)
            {
                using var launched = Process.Start(new ProcessStartInfo(exe)
                {
                    UseShellExecute = false,
                    Arguments = options.Arguments,
                    WorkingDirectory = Path.GetDirectoryName(Path.GetFullPath(exe))!
                }) ?? throw new InvalidOperationException("Process did not start.");
                targetPid = launched.Id;
                Log($"Launched {Path.GetFileName(exe)} as PID {targetPid}.");
                await Task.Delay(150, cts.Token);
            }

            if (mode == 2)
            {
                var seen = new HashSet<string>(StringComparer.Ordinal);
                int remaining = options.SkipCount;
                var timer = Stopwatch.StartNew();
                Log($"Waiting for {name}; skip {remaining}; {(options.KeepWatching ? "continuous" : $"timeout {options.WaitSeconds}s")}.");
                do
                {
                    cts.Token.ThrowIfCancellationRequested();
                    bool found = false;
                    foreach (Process match in Process.GetProcessesByName(name).OrderBy(p => p.Id))
                    {
                        using (match)
                        {
                            string key;
                            try { key = $"{match.Id}:{match.StartTime.Ticks}"; }
                            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException) { Log($"Match could not be inspected: {ex.Message}"); continue; }
                            if (!seen.Add(key)) continue;
                            if (remaining > 0) { remaining--; Log($"Skipped PID {match.Id}."); continue; }
                            found = true;
                            success = await InjectLibraries(match.Id, paths, cts.Token) || success;
                            if (!options.KeepWatching) break;
                        }
                    }
                    if (found && !options.KeepWatching) break;
                    if (!options.KeepWatching && timer.Elapsed.TotalSeconds >= options.WaitSeconds) throw new TimeoutException("Process wait timed out.");
                    await Task.Delay(350, cts.Token);
                } while (true);
            }
            else
            {
                success = await InjectLibraries(targetPid, paths, cts.Token);
            }

            StatusText.Text = success ? "Injection completed" : "Injection failed; see log";
        }
        catch (OperationCanceledException) { Log("Stopped."); StatusText.Text = "Stopped"; }
        catch (Exception ex) { Log($"ERROR: {ex.Message}"); StatusText.Text = "Operation failed; see log"; }
        finally
        {
            active = null;
            SetBusy(false);
            if (closeRequested || (success && options.CloseAfter && !options.KeepWatching)) Close();
        }
    }

    private async Task<bool> InjectLibraries(int targetPid, string[] paths, CancellationToken token)
    {
        if (options.DelayMs > 0) { Log($"Waiting {options.DelayMs} ms before PID {targetPid}."); await Task.Delay(options.DelayMs, token); }
        bool success = true;
        for (int i = 0; i < paths.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            if (i > 0 && options.IntervalMs > 0) await Task.Delay(options.IntervalMs, token);
            try
            {
                var result = await Task.Run(() => Injector.Inject(targetPid, paths[i], options.Injection, Log, token), token);
                Log($"SUCCESS: {Path.GetFileName(paths[i])} at 0x{result.ModuleBase:X} ({result.Architecture}).");
            }
            catch (OperationCanceledException) { throw; }
            catch (PendingRemoteCallException ex) { Log($"PENDING: {ex.Message}"); return false; }
            catch (Exception ex) { Log($"FAILED: {Path.GetFileName(paths[i])}: {ex.Message}"); success = false; }
        }
        return success;
    }

    private void SetBusy(bool busy)
    {
        InjectButton.IsEnabled = SettingsButton.IsEnabled = TargetModeBox.IsEnabled = ProcessBox.IsEnabled =
            ExecutableBox.IsEnabled = WaitNameBox.IsEnabled = AddButton.IsEnabled = RemoveButton.IsEnabled =
            ActionBrowseButton.IsEnabled = !busy;
        StopButton.IsEnabled = busy;
        if (busy) StatusText.Text = "Working…";
    }

    private void Log(string message)
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(() => Log(message)); return; }
        if (LogBox.Text.Length > 200000) LogBox.Text = LogBox.Text[^100000..];
        LogBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {message}{Environment.NewLine}");
        LogBox.ScrollToEnd();
    }

    private void OnCopyLogClick(object sender, RoutedEventArgs e)
    {
        if (LogBox.Text.Length > 0) Clipboard.SetText(LogBox.Text);
    }

    private void OnClearLogClick(object sender, RoutedEventArgs e) => LogBox.Clear();

    internal void RenderPreview(string path) => RenderControlToPng(this, (int)Width, (int)Height, path);

    internal static void RenderControlToPng(Window window, int width, int height, string path)
    {
        window.ShowInTaskbar = false;
        window.WindowState = WindowState.Normal;
        window.Left = -32000;
        window.Top = -32000;
        window.Show();
        window.UpdateLayout();
        var rtb = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
        rtb.Render((Visual)window.Content);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(rtb));
        using var fs = File.Create(path);
        encoder.Save(fs);
        window.Hide();
    }
}
