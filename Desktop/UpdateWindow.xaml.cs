using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;

namespace SignPdfGost.Desktop;

public partial class UpdateWindow : Window
{
    private ReleaseInfo? available;
    private string? preparedApp;

    public UpdateWindow()
    {
        InitializeComponent();
        if (!File.Exists(PdfToolchain.UpdateConfig))
        {
            Message.Text = "Для этой сборки издатель ещё не настроил подписанный канал обновлений.";
            Check.IsEnabled = Rollback.IsEnabled = Channel.IsEnabled = false;
        }
    }

    private string ChannelName => Channel.SelectedIndex == 1 ? "beta" : "stable";

    private void ChangeChannel(object sender, SelectionChangedEventArgs args)
    {
        available = null;
        if (Install is not null)
            Install.IsEnabled = false;
    }

    private async void CheckUpdates(object sender, RoutedEventArgs args)
    {
        available = null;
        await RunAsync("check", "Проверяются выпуски на GitHub…", null);
    }

    private async void InstallUpdate(object sender, RoutedEventArgs args)
    {
        if (available is { } release)
            await RunAsync("install", $"Загружается и проверяется версия {release.Version}…", release.Version);
    }

    private async void RollbackUpdate(object sender, RoutedEventArgs args)
    {
        if (MessageBox.Show(this, "Подготовить к запуску предыдущую версию? Открытая программа продолжит работу.",
                Title, MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
            await RunAsync("rollback", "Проверяется предыдущая версия…", null);
    }

    private void LaunchVersion(object sender, RoutedEventArgs args)
    {
        if (preparedApp is null || !File.Exists(preparedApp))
            return;
        try
        {
            var start = new ProcessStartInfo(preparedApp)
            {
                UseShellExecute = false,
                WorkingDirectory = Path.GetDirectoryName(preparedApp)!
            };
            Process.Start(start)?.Dispose();
        }
        catch (Exception error)
        {
            Message.Text = $"Не удалось запустить версию. {error.Message}";
        }
    }
    private async Task RunAsync(string command, string pending, string? version)
    {
        Check.IsEnabled = Install.IsEnabled = Rollback.IsEnabled = Channel.IsEnabled = false;
        preparedApp = null;
        StartVersion.IsEnabled = false;
        VersionPath.Visibility = Visibility.Collapsed;
        Message.Text = pending;
        try
        {
            var result = await PdfToolchain.Discover().UpdateAsync(command, ChannelName, version);
            if (command == "check")
            {
                available = result;
                Message.Text = result is null ? "Более новая версия для этого канала не найдена."
                    : $"Доступна подписанная версия {result.Version}.";
            }
            else
            {
                available = null;
                Message.Text = result is null ? "Версия недоступна."
                    : $"Версия {result.Version} готова. Запустите её после работы с открытыми документами.";
                preparedApp = result?.Application;
                StartVersion.IsEnabled = preparedApp is not null;
                VersionPath.Text = preparedApp ?? "";
                VersionPath.Visibility = VersionPath.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
            }
        }
        catch (Exception error)
        {
            Message.Text = $"Операция не выполнена. {error.Message}";
        }
        finally
        {
            Check.IsEnabled = Rollback.IsEnabled = Channel.IsEnabled = true;
            Install.IsEnabled = available is not null;
        }
    }
}
