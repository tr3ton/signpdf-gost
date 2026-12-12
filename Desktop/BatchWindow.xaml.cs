using System.ComponentModel;
using System.IO;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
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
    private readonly string? testThumbprint;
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

    internal BatchWindow(PdfToolchain toolchain, StampProfile profile, string? testThumbprint = null)
    {
        this.toolchain = toolchain;
        this.profile = profile;
        this.testThumbprint = testThumbprint;
        InitializeComponent();
        SignatureMode.Text = testThumbprint is null
            ? "Тестовое подписание временным ключом RSA."
            : $"Тестовое подписание ГОСТ. Отпечаток выбранного сертификата: {testThumbprint}";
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
            double scale = Math.Min(740 / rendered.Size.Width, 690 / rendered.Size.Height);
            double width = rendered.Size.Width * scale, height = rendered.Size.Height * scale;
            const string keyboardHelp = "Стрелки перемещают отметку. Shift со стрелками меняет её размер.";
            var canvas = new Canvas { Width = width, Height = height, Background = Brushes.White, Focusable = true };
            AutomationProperties.SetName(canvas, "Размещение отметки");
            AutomationProperties.SetHelpText(canvas, keyboardHelp);
            var sheet = new Image { Width = width, Height = height, Source = rendered.Bitmap, Stretch = Stretch.Fill };
            var mark = new Image { Stretch = Stretch.Fill };
            var move = new Thumb { Opacity = 0, Cursor = Cursors.SizeAll, ToolTip = "Перетащить отметку" };
            var resize = new Thumb
            {
                Width = 15, Height = 15, Cursor = Cursors.SizeNWSE,
                Background = Brushes.SteelBlue, ToolTip = "Изменить размер отметки"
            };
            canvas.Children.Add(sheet);
            canvas.Children.Add(mark);
            canvas.Children.Add(move);
            canvas.Children.Add(resize);
            var placement = item.GetPlacement(page);
            var save = new Button { Content = "Применить", IsDefault = true, MinWidth = 94, Margin = new Thickness(4) };
            var cancel = new Button { Content = "Отмена", IsCancel = true, MinWidth = 76, Margin = new Thickness(4) };
            var message = new TextBlock
            {
                VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(8, 0, 4, 0),
                TextWrapping = TextWrapping.Wrap
            };
            var footer = new DockPanel();
            DockPanel.SetDock(cancel, Dock.Right);
            DockPanel.SetDock(save, Dock.Right);
            footer.Children.Add(cancel);
            footer.Children.Add(save);
            footer.Children.Add(message);
            var layout = new DockPanel();
            DockPanel.SetDock(footer, Dock.Bottom);
            layout.Children.Add(footer);
            var shortcuts = new TextBlock
            {
                Text = keyboardHelp, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(8, 4, 8, 4)
            };
            DockPanel.SetDock(shortcuts, Dock.Top);
            layout.Children.Add(shortcuts);
            layout.Children.Add(new ScrollViewer { Content = canvas });
            var editor = new Window
            {
                Owner = this, Title = $"{Path.GetFileName(item.Input)} · страница {page}",
                Background = Brushes.White, Content = layout, SizeToContent = SizeToContent.WidthAndHeight,
                MaxWidth = SystemParameters.WorkArea.Width, MaxHeight = SystemParameters.WorkArea.Height,
                ResizeMode = ResizeMode.NoResize, WindowStartupLocation = WindowStartupLocation.CenterOwner
            };
            void DrawPlacement()
            {
                mark.Width = move.Width = width * placement.Width;
                mark.Height = move.Height = height * placement.Height;
                Canvas.SetLeft(mark, width * placement.X);
                Canvas.SetTop(mark, height * placement.Y);
                Canvas.SetLeft(move, width * placement.X);
                Canvas.SetTop(move, height * placement.Y);
                Canvas.SetLeft(resize, width * placement.Right - resize.Width);
                Canvas.SetTop(resize, height * placement.Bottom - resize.Height);
            }
            async Task RefreshMarkAsync()
            {
                save.IsEnabled = move.IsEnabled = resize.IsEnabled = false;
                try
                {
                    byte[] png = await toolchain.PreviewAsync(item.Input, item.SourceHash, (uint)page, placement, profile,
                        testThumbprint);
                    using var stream = new MemoryStream(png, writable: false);
                    var decoder = new PngBitmapDecoder(stream, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);
                    mark.Source = decoder.Frames[0];
                    message.Text = "Перетащите отметку или её нижний правый угол.";
                    save.IsEnabled = true;
                }
                catch (Exception error)
                {
                    message.Text = $"Предпросмотр недоступен. {error.Message}";
                }
                finally
                {
                    move.IsEnabled = resize.IsEnabled = true;
                }
            }
            void AdjustPlacement(double dx, double dy, bool changeSize)
            {
                if (changeSize)
                {
                    placement.Width = Math.Clamp(placement.Width + dx, 0.16, Math.Max(0.16, 1 - placement.X));
                    placement.Height = Math.Clamp(placement.Height + dy, 0.06, Math.Max(0.06, 1 - placement.Y));
                }
                else
                {
                    placement.X = Math.Clamp(placement.X + dx, 0, Math.Max(0, 1 - placement.Width));
                    placement.Y = Math.Clamp(placement.Y + dy, 0, Math.Max(0, 1 - placement.Height));
                }
                DrawPlacement();
            }
            move.DragDelta += (_, drag) => AdjustPlacement(drag.HorizontalChange / width, drag.VerticalChange / height, false);
            resize.DragDelta += (_, drag) => AdjustPlacement(drag.HorizontalChange / width, drag.VerticalChange / height, true);
            canvas.PreviewKeyDown += async (_, key) =>
            {
                var (dx, dy) = key.Key switch
                {
                    Key.Left => (-0.01, 0.0),
                    Key.Right => (0.01, 0.0),
                    Key.Up => (0.0, -0.01),
                    Key.Down => (0.0, 0.01),
                    _ => (0.0, 0.0)
                };
                if (dx == 0 && dy == 0)
                    return;
                key.Handled = true;
                if (!move.IsEnabled)
                    return;
                AdjustPlacement(dx, dy, Keyboard.Modifiers.HasFlag(ModifierKeys.Shift));
                await RefreshMarkAsync();
            };
            editor.ContentRendered += (_, _) => canvas.Focus();
            move.DragCompleted += async (_, _) => await RefreshMarkAsync();
            resize.DragCompleted += async (_, _) => await RefreshMarkAsync();
            save.Click += (_, _) => editor.DialogResult = true;
            DrawPlacement();
            await RefreshMarkAsync();
            if (editor.ShowDialog() == true)
                item.SetPlacement(page, placement);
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
        int selectedCount = items.Count(item => item.Selected && item.Eligible);
        if (selectedCount == 0)
        {
            StatusText.Text = "Отметьте хотя бы один PDF в списке.";
            return null;
        }
        for (int index = 0; index < items.Length; index++)
        {
            var item = items[index];
            bool selected = item.Selected && item.Eligible;
            rows[index]!["selected"] = selected;
            if (!selected)
                continue;
            if (!int.TryParse(item.Page, out int page) || page <= 0)
            {
                StatusText.Text = $"Укажите номер страницы для {Path.GetFileName(item.Input)}.";
                return null;
            }
            Rect placement = item.GetPlacement(page);
            rows[index]!["settings"] = new JsonObject
            {
                ["page"] = page,
                ["viewport_box"] = new JsonArray(placement.X, placement.Y, placement.Width, placement.Height)
            };
        }
        if (testThumbprint is not null && MessageBox.Show(this,
                $"Выбрано PDF: {selectedCount}. Подтвердите разрешение на использование этого тестового ключа ГОСТ " +
                $"для каждого выбранного файла.\n\nОтпечаток сертификата: {testThumbprint}",
                "Пакетное тестовое подписание ГОСТ", MessageBoxButton.YesNo, MessageBoxImage.Question,
                MessageBoxResult.No) != MessageBoxResult.Yes)
            return null;
        busy = signing = true;
        cancellationRequested = false;
        UpdateButtons();
        string report = Path.Combine(destination, $"signpdf-report-{Guid.NewGuid():N}.json");
        try
        {
            File.Delete(CancelPath);
            await File.WriteAllTextAsync(ReviewedPath, manifest.ToJsonString());
            StatusText.Text = "Идёт тестовое подписание. Можно остановить очередь после текущего файла.";
            await toolchain.RunBatchAsync(ReviewedPath, report, CancelPath, testThumbprint);
            var results = JsonNode.Parse(await File.ReadAllTextAsync(report))!.AsObject();
            var statuses = results["documents"]!.AsArray();
            for (int index = 0; index < items.Length; index++)
                items[index].SetResult(statuses[index]!.AsObject());
            QueueGrid.Items.Refresh();
            string termination = results["state"]!.GetValue<string>() switch
            {
                "cancelled" => "Очередь остановлена.",
                "authentication_failed" => "Очередь остановлена из-за ошибки PIN.",
                _ => "Обработка завершена."
            };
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
        var placement = new Rect(0.25, 0.33, 0.42, 0.18);
        items[0].SetPlacement((int)page, placement);
        byte[] preview = await toolchain.PreviewAsync(items[0].Input, items[0].SourceHash, page, placement, profile, null);
        if (!preview.AsSpan().StartsWith(new byte[] { 137, 80, 78, 71 }))
            throw new InvalidOperationException("The selected batch page preview is not a PNG image.");
        string? reportPath = await RunReviewedAsync();
        if (reportPath is null || items[0].DisplayStatus != "Подписан" || !File.Exists(reportPath))
            throw new InvalidOperationException(StatusText.Text);
        var settings = JsonNode.Parse(await File.ReadAllTextAsync(ReviewedPath))!["documents"]![0]!["settings"]!;
        var coordinates = settings["viewport_box"]!.AsArray().Select(value => value!.GetValue<double>());
        if (settings["page"]!.GetValue<uint>() != page ||
            !coordinates.SequenceEqual(new[] { placement.X, placement.Y, placement.Width, placement.Height }))
            throw new InvalidOperationException("The selected page and placement were not sent to batch signing.");
    }

    private sealed class BatchItem(JsonObject row)
    {
        private readonly Dictionary<int, Rect> placements = [];
        public string Input { get; } = row["input"]!.GetValue<string>();
        public string Output { get; } = row["output"]!.GetValue<string>();
        public string Page { get; set; } = "1";
        internal Rect GetPlacement(int page) => placements.GetValueOrDefault(page, DefaultPlacement);
        internal void SetPlacement(int page, Rect placement) => placements[page] = placement;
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
