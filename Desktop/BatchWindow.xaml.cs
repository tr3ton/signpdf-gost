using System.ComponentModel;
using System.IO;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Windows.Data.Pdf;
using Windows.Storage;
using Microsoft.Win32;

namespace SignPdfGost.Desktop;

public partial class BatchWindow : Window
{
    private readonly PdfToolchain toolchain;
    private readonly StampProfile profile;
    private readonly DirectoryInfo work = Directory.CreateTempSubdirectory("signpdf-batch-");
    private readonly HashSet<string> inputs = new(StringComparer.OrdinalIgnoreCase);
    private string? destination;
    private JsonObject? manifest;
    private BatchItem[] items = [];
    private bool busy;
    private bool signing;
    private bool cancellationRequested;
    private static readonly Rect DefaultPlacement = new(0.10, 0.78, 0.55, 0.12);
    private string ManifestPath => Path.Combine(work.FullName, "queue.json");
    private string ReviewedPath => Path.Combine(work.FullName, "reviewed.json");
    private string CancelPath => Path.Combine(work.FullName, "stop");

    internal BatchWindow(PdfToolchain toolchain, StampProfile profile)
    {
        this.toolchain = toolchain;
        this.profile = profile;
        InitializeComponent();
    }

    private void AddFiles(object sender, RoutedEventArgs args)
    {
        var picker = new OpenFileDialog { Filter = "Документы PDF (*.pdf)|*.pdf", Multiselect = true };
        if (picker.ShowDialog(this) is not true)
            return;
        inputs.UnionWith(picker.FileNames);
        ResetReview();
    }

    private void AddFolder(object sender, RoutedEventArgs args)
    {
        var picker = new OpenFolderDialog { Title = "Папка с PDF" };
        if (picker.ShowDialog(this) is not true)
            return;
        inputs.Add(picker.FolderName);
        ResetReview();
    }

    private void ClearSources(object sender, RoutedEventArgs args)
    {
        inputs.Clear();
        ResetReview();
    }

    private void ChooseDestination(object sender, RoutedEventArgs args)
    {
        var picker = new OpenFolderDialog { Title = "Папка для подписанных копий и отчёта" };
        if (picker.ShowDialog(this) is not true)
            return;
        destination = picker.FolderName;
        ResetReview();
    }

    private void InvalidatePlan(object sender, RoutedEventArgs args) => ResetReview();

    private void ResetReview()
    {
        manifest = null;
        items = [];
        QueueGrid.ItemsSource = null;
        SourceSummary.Text = inputs.Count == 0 ? "Источники не выбраны." : string.Join(" · ", inputs);
        SourceSummary.ToolTip = inputs.Count == 0 ? null : string.Join(Environment.NewLine, inputs);
        DestinationSummary.Text = destination ?? "Папка результата не выбрана.";
        StatusText.Text = "";
        UpdateButtons();
    }

    private void UpdateButtons()
    {
        SourceControls.IsEnabled = DestinationButton.IsEnabled = !busy;
        PlanButton.IsEnabled = !busy && destination is not null && inputs.Count != 0;
        RunButton.IsEnabled = !busy && manifest is not null;
        ShowPreviewButton.IsEnabled = !busy && QueueGrid.SelectedItem is BatchItem { Eligible: true };
        CancelButton.IsEnabled = signing && !cancellationRequested;
        QueueGrid.IsReadOnly = busy || manifest is null;
        QueueGrid.IsEnabled = !busy;
    }

    private async void PrepareQueue(object sender, RoutedEventArgs args) => await PrepareAsync();

    private async Task<bool> PrepareAsync()
    {
        if (busy || destination is null || inputs.Count == 0)
            return false;
        ResetReview();
        busy = true;
        UpdateButtons();
        try
        {
            StatusText.Text = "Подготавливается список файлов…";
            File.Delete(ManifestPath);
            await toolchain.PlanBatchAsync(inputs, destination, ManifestPath, Recursive.IsChecked is true, profile);
            manifest = JsonNode.Parse(await File.ReadAllTextAsync(ManifestPath))?.AsObject()
                ?? throw new InvalidDataException("Список файлов пуст.");
            var rows = manifest["documents"]!.AsArray();
            items = rows.Select(row => new BatchItem(row!.AsObject())).ToArray();
            QueueGrid.ItemsSource = items;
            StatusText.Text = $"Файлов в списке: {items.Length}. Проверьте выбор перед подписанием.";
            return true;
        }
        catch (Exception error)
        {
            manifest = null;
            StatusText.Text = $"Не удалось подготовить список. {error.Message}";
            return false;
        }
        finally
        {
            busy = false;
            UpdateButtons();
        }
    }

    private void SelectionChanged(object sender, SelectionChangedEventArgs args) => UpdateButtons();

    private async void PreviewSelected(object sender, RoutedEventArgs args)
    {
        if (busy || QueueGrid.SelectedItem is not BatchItem { Eligible: true } item)
            return;
        QueueGrid.CommitEdit(DataGridEditingUnit.Row, true);
        if (!int.TryParse(item.Page, out int page) || page <= 0)
        {
            StatusText.Text = "Укажите номер страницы больше нуля.";
            return;
        }
        busy = true;
        UpdateButtons();
        try
        {
            var pdf = await PdfDocument.LoadFromFileAsync(await StorageFile.GetFileFromPathAsync(item.Input));
            if (page > pdf.PageCount)
                throw new InvalidDataException("В документе нет такой страницы.");
            var rendered = await WorkspaceWindow.RenderPageAsync(pdf, (uint)page - 1);
            byte[] png = await toolchain.PreviewAsync(item.Input, item.SourceHash, (uint)page, DefaultPlacement, profile, null);
            using var pngStream = new MemoryStream(png, writable: false);
            var decoder = new PngBitmapDecoder(pngStream, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);

            double scale = Math.Min(740 / rendered.Size.Width, 690 / rendered.Size.Height);
            double width = rendered.Size.Width * scale, height = rendered.Size.Height * scale;
            var canvas = new Canvas { Width = width, Height = height, Background = Brushes.White };
            var sheet = new Image { Width = width, Height = height, Source = rendered.Bitmap, Stretch = Stretch.Fill };
            var mark = new Image
            {
                Width = width * DefaultPlacement.Width,
                Height = height * DefaultPlacement.Height,
                Source = decoder.Frames[0],
                Stretch = Stretch.Fill
            };
            canvas.Children.Add(sheet);
            canvas.Children.Add(mark);
            Canvas.SetLeft(mark, width * DefaultPlacement.X);
            Canvas.SetTop(mark, height * DefaultPlacement.Y);
            new Window
            {
                Owner = this, Title = $"{Path.GetFileName(item.Input)} · страница {page}",
                Background = Brushes.White, Content = canvas, SizeToContent = SizeToContent.WidthAndHeight,
                WindowStartupLocation = WindowStartupLocation.CenterOwner
            }.ShowDialog();
        }
        catch (Exception error)
        {
            StatusText.Text = $"Предпросмотр недоступен. {error.Message}";
        }
        finally
        {
            busy = false;
            UpdateButtons();
        }
    }
    private async void RunQueue(object sender, RoutedEventArgs args) => await RunReviewedAsync();

    private async Task<string?> RunReviewedAsync()
    {
        if (busy || manifest is null || destination is null)
            return null;
        QueueGrid.CommitEdit(DataGridEditingUnit.Row, true);
        var rows = manifest["documents"]!.AsArray();
        if (!items.Any(item => item.Selected))
        {
            StatusText.Text = "Отметьте хотя бы один PDF в списке.";
            return null;
        }
        for (int index = 0; index < items.Length; index++)
        {
            var item = items[index];
            rows[index]!["selected"] = item.Selected;
            if (!item.Selected)
                continue;
            if (!int.TryParse(item.Page, out int page) || page <= 0)
            {
                StatusText.Text = $"Укажите номер страницы для {Path.GetFileName(item.Input)}.";
                return null;
            }
            rows[index]!["settings"] = new JsonObject { ["page"] = page };
        }
        busy = signing = true;
        cancellationRequested = false;
        UpdateButtons();
        string report = Path.Combine(destination, $"signpdf-report-{Guid.NewGuid():N}.json");
        try
        {
            File.Delete(CancelPath);
            await File.WriteAllTextAsync(ReviewedPath, manifest.ToJsonString());
            StatusText.Text = "Идёт тестовое подписание. Можно остановить очередь после текущего файла.";
            await toolchain.RunBatchAsync(ReviewedPath, report, CancelPath);
            var results = JsonNode.Parse(await File.ReadAllTextAsync(report))!.AsObject();
            var statuses = results["documents"]!.AsArray();
            for (int index = 0; index < items.Length; index++)
                items[index].SetResult(statuses[index]!.AsObject());
            QueueGrid.Items.Refresh();
            string termination = results["state"]!.GetValue<string>() == "cancelled" ? "Очередь остановлена." : "Обработка завершена.";
            StatusText.Text = $"{termination} Отчёт: {report}";
            return report;
        }
        catch (Exception error)
        {
            StatusText.Text = $"Очередь прервана. {error.Message}";
            if (File.Exists(report))
                StatusText.Text += $" Частичный отчёт: {report}";
            return null;
        }
        finally
        {
            manifest = null;
            busy = signing = false;
            UpdateButtons();
        }
    }

    private void CancelQueue(object sender, RoutedEventArgs args) => RequestCancellation();

    private void RequestCancellation()
    {
        if (!signing || cancellationRequested)
            return;
        try
        {
            using (File.Create(CancelPath)) { }
            cancellationRequested = true;
            StatusText.Text = "Очередь остановится после текущего PDF.";
            UpdateButtons();
        }
        catch (Exception error)
        {
            StatusText.Text = $"Не удалось остановить очередь. {error.Message}";
        }
    }

    protected override void OnClosing(CancelEventArgs args)
    {
        if (busy)
        {
            RequestCancellation();
            args.Cancel = true;
        }
        base.OnClosing(args);
    }

    protected override void OnClosed(EventArgs args)
    {
        try
        {
            foreach (string path in new[] { ManifestPath, ReviewedPath, CancelPath })
                File.Delete(path);
            work.Delete();
        }
        catch (IOException)
        {
            // A temporary log may remain if another process still has a handle open.
        }
        base.OnClosed(args);
    }

    internal async Task CheckBatchAsync(string input, string outputDirectory)
    {
        inputs.Add(input);
        destination = outputDirectory;
        if (!await PrepareAsync() || items.Length != 1 || !items[0].Selected)
            throw new InvalidOperationException(StatusText.Text);
        var pdf = await PdfDocument.LoadFromFileAsync(await StorageFile.GetFileFromPathAsync(items[0].Input));
        uint page = Math.Min(2u, pdf.PageCount);
        items[0].Page = page.ToString(System.Globalization.CultureInfo.InvariantCulture);
        byte[] preview = await toolchain.PreviewAsync(items[0].Input, items[0].SourceHash, page, DefaultPlacement, profile, null);
        if (!preview.AsSpan().StartsWith(new byte[] { 137, 80, 78, 71 }))
            throw new InvalidOperationException("The selected batch page preview is not a PNG image.");
        string? reportPath = await RunReviewedAsync();
        if (reportPath is null || items[0].DisplayStatus != "Подписан" || !File.Exists(reportPath))
            throw new InvalidOperationException(StatusText.Text);
    }

    private sealed class BatchItem(JsonObject row)
    {
        public string Input { get; } = row["input"]!.GetValue<string>();
        public string Output { get; } = row["output"]!.GetValue<string>();
        public string Page { get; set; } = "1";
        internal string SourceHash { get; } = row["sha256"]?.GetValue<string>() ?? "";
        public bool Eligible { get; private set; } = row["selected"]!.GetValue<bool>();
        public bool Selected { get; set; } = row["selected"]!.GetValue<bool>();
        public string DisplayStatus { get; private set; } = row["issue"]?.GetValue<string>() switch
        {
            "output_exists_or_collides" => "Имя занято",
            "input_unreadable" => "Исходник недоступен",
            null => "Готов к подтверждению",
            _ => "Пропущен"
        };

        internal void SetResult(JsonObject result)
        {
            Eligible = false;
            DisplayStatus = result["status"]!.GetValue<string>() switch
            {
                "signed" => "Подписан",
                "cancelled" => "Отменён",
                "failed" => $"Ошибка: {result["reason"]?.GetValue<string>()}",
                "interrupted" => "Прерван",
                _ => "Пропущен"
            };
        }
    }
}
