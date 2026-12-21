using System.Windows;
using System.Windows.Controls;
using Carbon.Core;

namespace Carbon.InjectorApp;

public partial class SettingsWindow : Window
{
    internal UiOptions Result { get; private set; }

    internal SettingsWindow(UiOptions current, string[] exports)
    {
        InitializeComponent();
        Result = current;

        MethodBox.SelectedIndex = (int)current.Injection.Method;
        ApcCheck.IsChecked = current.Injection.ExistingThread;
        ThreadBox.Text = current.Injection.ThreadId.ToString();
        DebugCheck.IsChecked = current.Injection.DebugPrivilege;
        UnlinkCheck.IsChecked = current.Injection.UnlinkModule;
        EraseHeadersCheck.IsChecked = current.Injection.EraseHeaders;
        SkipTlsCheck.IsChecked = current.Injection.SkipTls;
        SkipExceptionsCheck.IsChecked = current.Injection.SkipExceptions;

        ProgramArgsBox.Text = current.Arguments;
        foreach (string export in exports) InitExportBox.Items.Add(export);
        InitExportBox.Text = current.Injection.InitExport;
        InitArgBox.Text = current.Injection.InitArgument;

        DelayBox.Text = current.DelayMs.ToString();
        IntervalBox.Text = current.IntervalMs.ToString();
        TimeoutBox.Text = current.Injection.TimeoutMs.ToString();
        SkipBox.Text = current.SkipCount.ToString();
        WaitBox.Text = current.WaitSeconds.ToString();
        WatchCheck.IsChecked = current.KeepWatching;
        CloseCheck.IsChecked = current.CloseAfter;

        UpdateModeState();
        SelectPage(0);
    }

    private void OnTabClick(object sender, RoutedEventArgs e)
    {
        if (sender == TabLoading) SelectPage(0);
        else if (sender == TabInit) SelectPage(1);
        else SelectPage(2);
    }

    internal void SelectPage(int index)
    {
        PageLoading.Visibility = index == 0 ? Visibility.Visible : Visibility.Collapsed;
        PageInit.Visibility = index == 1 ? Visibility.Visible : Visibility.Collapsed;
        PageTiming.Visibility = index == 2 ? Visibility.Visible : Visibility.Collapsed;

        TabLoading.Style = (Style)FindResource(index == 0 ? "PrimaryButton" : "CarbonButton");
        TabInit.Style = (Style)FindResource(index == 1 ? "PrimaryButton" : "CarbonButton");
        TabTiming.Style = (Style)FindResource(index == 2 ? "PrimaryButton" : "CarbonButton");
    }

    private void OnModeChanged(object sender, SelectionChangedEventArgs e) => UpdateModeState();
    private void OnApcChanged(object sender, RoutedEventArgs e) => UpdateModeState();

    private void UpdateModeState()
    {
        if (ThreadBox == null) return;
        ThreadBox.IsEnabled = ApcCheck.IsChecked == true;
        bool manual = MethodBox.SelectedIndex == (int)InjectionMethod.ManualMap;
        UnlinkCheck.IsEnabled = !manual;
        SkipTlsCheck.IsEnabled = manual;
        SkipExceptionsCheck.IsEnabled = manual;
    }

    private static int ParseBounded(string text, int min, int max, int fallback) =>
        int.TryParse(text.Trim(), out int value) ? Math.Clamp(value, min, max) : fallback;

    private void OnApplyClick(object sender, RoutedEventArgs e)
    {
        Result = new UiOptions
        {
            Injection = new()
            {
                Method = (InjectionMethod)Math.Clamp(MethodBox.SelectedIndex, 0, 1),
                ExistingThread = ApcCheck.IsChecked == true,
                ThreadId = ParseBounded(ThreadBox.Text, 0, int.MaxValue, 0),
                SkipTls = SkipTlsCheck.IsChecked == true,
                SkipExceptions = SkipExceptionsCheck.IsChecked == true,
                UnlinkModule = UnlinkCheck.IsChecked == true,
                EraseHeaders = EraseHeadersCheck.IsChecked == true,
                DebugPrivilege = DebugCheck.IsChecked == true,
                InitExport = InitExportBox.Text.Trim(),
                InitArgument = InitArgBox.Text,
                TimeoutMs = ParseBounded(TimeoutBox.Text, 500, 120000, 15000)
            },
            DelayMs = ParseBounded(DelayBox.Text, 0, 600000, 0),
            IntervalMs = ParseBounded(IntervalBox.Text, 0, 600000, 0),
            SkipCount = ParseBounded(SkipBox.Text, 0, 10000, 0),
            WaitSeconds = ParseBounded(WaitBox.Text, 1, 86400, 60),
            KeepWatching = WatchCheck.IsChecked == true,
            CloseAfter = CloseCheck.IsChecked == true,
            Arguments = ProgramArgsBox.Text
        };
        DialogResult = true;
        Close();
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    internal void RenderPreview(string path, int page = 0)
    {
        SelectPage(page);
        MainWindow.RenderControlToPng(this, (int)Width, (int)Height, path);
    }
}
