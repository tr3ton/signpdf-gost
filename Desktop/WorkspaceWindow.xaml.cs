using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Win32;
using Windows.Data.Pdf;
using Windows.Storage;
using Windows.Storage.Streams;

namespace SignPdfGost.Desktop;

public partial class WorkspaceWindow : Window
{
    private PdfDocument? document;
    private string? sourcePath;
    private string? sourceHash;
    private uint pageIndex;
    private bool busy;
    private readonly SemaphoreSlim thumbnailSlots = new(2);
    private double zoom = 0.65;
    private readonly DispatcherTimer stampTimer = new() { Interval = TimeSpan.FromMilliseconds(225) };
    private StampProfile profile = new();
    private readonly StampProfileLibrary stampProfiles = StampProfileLibrary.ForCurrentUser();
    private PreviewRequest? pendingPreview;
    private bool stampControlsReady;
    private Size naturalSize;
    private PlacementAnalysis? placementAnalysis;
    private readonly ObservableCollection<OpenDocument> openDocuments = [];
    private OpenDocument? activeDocument;
    private Dictionary<uint, Rect> placements = [];
    private static readonly Rect DefaultPlacement = new(0.10, 0.78, 0.43, 0.10);

    public WorkspaceWindow()
    {
        InitializeComponent();
        OpenDocuments.ItemsSource = openDocuments;
        StampFontFamily.ItemsSource = new[] { "Arial", "Segoe UI", "Calibri", "Times New Roman" };
        stampTimer.Tick += RenderStamp;
        ApplyProfile(profile);
        stampControlsReady = true;
        try { OrganizationProfiles.ItemsSource = stampProfiles.ReadAll(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            StampError.Text = error.Message;
        }
        UpdateControls();
        if (File.Exists(PdfToolchain.UpdateConfig))
            Loaded += CheckUpdatesOnStartup;
    }

    private async void CheckUpdatesOnStartup(object sender, RoutedEventArgs args)
    {
        Loaded -= CheckUpdatesOnStartup;
        try
        {
            if (await PdfToolchain.Discover().UpdateAsync("check", "stable") is { } release)
            {
                UpdateButton.Content = "Доступно обновление";
                UpdateButton.ToolTip = $"Подписанная версия {release.Version}";
            }
        }
        catch (Exception)
        {
            UpdateButton.ToolTip = "Проверка обновлений недоступна. Можно повторить её вручную.";
        }
    }

    private void OpenUpdates(object sender, RoutedEventArgs args) =>
        new UpdateWindow { Owner = this }.ShowDialog();

    private void OpenBatch(object sender, RoutedEventArgs args)
    {
        if (!HasTestSelection)
        {
            Status.Text = "Для пакетного теста ГОСТ выберите разрешённый сертификат.";
            return;
        }
        try
        {
            new BatchWindow(PdfToolchain.Discover(), profile, SelectedThumbprint) { Owner = this }.ShowDialog();
        }
        catch (Exception error)
        {
            Status.Text = $"Пакетная обработка недоступна. {error.Message}";
        }
    }
    private async void OpenPdf(object sender, RoutedEventArgs args)
    {
        var picker = new OpenFileDialog { Filter = "Документы PDF (*.pdf)|*.pdf", CheckFileExists = true };
        if (picker.ShowDialog(this) is true)
            await OpenPathAsync(picker.FileName);
    }

    internal async Task<bool> OpenPathAsync(string path)
    {
        if (busy)
            return false;
        SetBusy(true);
        try
        {
            path = Path.GetFullPath(path);
            await using var opened = File.OpenRead(path);
            string hash = Convert.ToHexString(await SHA256.HashDataAsync(opened));
            var file = await StorageFile.GetFileFromPathAsync(path);
            var candidate = await PdfDocument.LoadFromFileAsync(file);
            if (candidate.PageCount == 0)
                throw new InvalidDataException("В документе нет страниц.");
            var rendered = await RenderPageAsync(candidate, 0);
            StoreActiveDocument();
            var previous = openDocuments.FirstOrDefault(item =>
                string.Equals(item.Path, path, StringComparison.OrdinalIgnoreCase));
            var item = new OpenDocument(path, file.Name, hash, candidate);
            if (previous is null)
                openDocuments.Add(item);
            else
                openDocuments[openDocuments.IndexOf(previous)] = item;
            SetActiveDocument(item);
            ShowPage(rendered);
            if (previous is null)
                FitPage(this, new RoutedEventArgs());
            Status.Text = "Документ открыт.";
            return true;
        }
        catch (Exception error)
        {
            Status.Text = $"Не удалось открыть PDF. Код 0x{error.HResult:X8}.";
            return false;
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async Task ChangePageAsync(uint index)
    {
        if (busy || document is null || index >= document.PageCount || index == pageIndex)
            return;
        SetBusy(true);
        try
        {
            var rendered = await RenderPageAsync(document, index);
            pageIndex = index;
            ShowPage(rendered);
            Status.Text = "Страница открыта.";
        }
        catch (Exception error)
        {
            Status.Text = $"Не удалось отобразить страницу. Код 0x{error.HResult:X8}.";
        }
        finally
        {
            SetBusy(false);
        }
    }

    internal static async Task<(BitmapImage Bitmap, Size Size)> RenderPageAsync(PdfDocument pdf, uint index, int limit = 2400)
    {
        using var page = pdf.GetPage(index);
        var size = new Size(page.Size.Width, page.Size.Height);
        if (!double.IsFinite(size.Width) || !double.IsFinite(size.Height) || size.Width <= 0 || size.Height <= 0)
            throw new InvalidDataException("Некорректный размер листа.");
        double scale = Math.Min(2, limit / Math.Max(size.Width, size.Height));
        using var stream = new InMemoryRandomAccessStream();
        await page.RenderToStreamAsync(stream, new PdfPageRenderOptions
        {
            DestinationWidth = (uint)Math.Max(1, Math.Round(size.Width * scale)),
            DestinationHeight = (uint)Math.Max(1, Math.Round(size.Height * scale))
        });
        stream.Seek(0);
        using var reader = new DataReader(stream.GetInputStreamAt(0));
        uint length = checked((uint)stream.Size);
        if (await reader.LoadAsync(length) != length)
            throw new EndOfStreamException();
        var bytes = new byte[checked((int)length)];
        reader.ReadBytes(bytes);
        using var memory = new MemoryStream(bytes, writable: false);
        var bitmap = new BitmapImage();
        bitmap.BeginInit();
        bitmap.CacheOption = BitmapCacheOption.OnLoad;
        bitmap.StreamSource = memory;
        bitmap.EndInit();
        bitmap.Freeze();
        return (bitmap, size);
    }

    private void ShowPage((BitmapImage Bitmap, Size Size) rendered)
    {
        PageImage.Source = rendered.Bitmap;
        placementAnalysis = new PlacementAnalysis(rendered.Bitmap);
        PageList.SelectedIndex = checked((int)pageIndex);
        PageList.ScrollIntoView(PageList.SelectedItem);
        if (PageList.SelectedItem is Thumbnail selected && selected.Bitmap is null)
        {
            double ratio = Math.Min(1, 160.0 / Math.Max(rendered.Bitmap.PixelWidth, rendered.Bitmap.PixelHeight));
            var scaled = new TransformedBitmap(rendered.Bitmap, new ScaleTransform(ratio, ratio));
            scaled.Freeze();
            selected.Bitmap = scaled;
        }
        naturalSize = rendered.Size;
        Paper.Visibility = Visibility.Visible;
        UpdateLayoutScale();
        Viewport.ScrollToTop();
        Viewport.ScrollToLeftEnd();
    }

    private void SetBusy(bool value)
    {
        busy = value;
        UpdateControls();
    }

    private void UpdateControls()
    {
        OpenButton.IsEnabled = !busy;
        BatchButton.IsEnabled = !busy;
        OpenDocuments.IsEnabled = !busy;
        CloseTab.IsEnabled = !busy && activeDocument is not null;
        PageList.IsEnabled = !busy && document is not null;
        VerifyButton.IsEnabled = ArchiveButton.IsEnabled = MchdButton.IsEnabled = PageList.IsEnabled;
        DocumentTools.IsEnabled = !busy && document is not null;
        ShowMarker.IsEnabled = DocumentTools.IsEnabled;
        StampControls.IsEnabled = DocumentTools.IsEnabled;
        TestGost.IsEnabled = DocumentTools.IsEnabled;
        TestPades.IsEnabled = DocumentTools.IsEnabled;
        TestThumbprint.IsEnabled = TokenSelection.IsEnabled = DocumentTools.IsEnabled;
        SignButton.IsEnabled = !busy && document is not null && ShowMarker.IsChecked == true && HasTestSelection;
        SignExistingButton.IsEnabled = !busy && document is not null && HasTestSelection;
        Previous.IsEnabled = pageIndex > 0;
        Next.IsEnabled = document is not null && pageIndex + 1 < document.PageCount;
        PageLabel.Text = document is null ? "—" : $"{pageIndex + 1} / {document.PageCount}";
        ZoomLabel.Text = $"{zoom:P0}";
    }

    private void StoreActiveDocument()
    {
        if (activeDocument is null)
            return;
        activeDocument.Page = pageIndex;
        activeDocument.Zoom = zoom;
        activeDocument.Report = SignatureReport.Text;
    }

    private void SetActiveDocument(OpenDocument item)
    {
        activeDocument = item;
        document = item.Pdf;
        sourcePath = item.Path;
        sourceHash = item.Hash;
        pageIndex = item.Page;
        zoom = item.Zoom;
        placements = item.Placements;
        DocumentName.Text = item.Name;
        SignatureReport.Text = item.Report;
        PageList.ItemsSource = item.Thumbnails;
        OpenDocuments.SelectedItem = item;
    }

    private async void SelectDocument(object sender, SelectionChangedEventArgs args)
    {
        if (!busy && OpenDocuments.SelectedItem is OpenDocument selection && selection != activeDocument)
        {
            if (!await SwitchDocumentAsync(selection))
                OpenDocuments.SelectedItem = activeDocument;
        }
    }

    private async Task<bool> SwitchDocumentAsync(OpenDocument item)
    {
        SetBusy(true);
        try
        {
            var rendered = await RenderPageAsync(item.Pdf, item.Page);
            StoreActiveDocument();
            SetActiveDocument(item);
            ShowPage(rendered);
            Status.Text = "Документ открыт.";
            return true;
        }
        catch (Exception error)
        {
            Status.Text = $"Не удалось показать документ. Код 0x{error.HResult:X8}.";
            return false;
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async void CloseDocument(object sender, RoutedEventArgs args) => await CloseCurrentAsync();

    private async Task CloseCurrentAsync()
    {
        if (activeDocument is not { } closing || busy)
            return;
        var next = openDocuments.Where(item => item != closing).LastOrDefault();
        if (next is not null)
        {
            if (!await SwitchDocumentAsync(next))
                return;
        }
        else
        {
            activeDocument = null;
            document = null;
            sourcePath = sourceHash = null;
            pageIndex = 0;
            placements = [];
            PageImage.Source = null;
            PageList.ItemsSource = null;
            Paper.Visibility = Visibility.Collapsed;
            DocumentName.Text = "Документ не открыт";
            SignatureReport.Text = "";
            Status.Text = "Откройте локальный PDF для просмотра.";
            DrawMarker();
            UpdateControls();
        }
        openDocuments.Remove(closing);
    }
    private async void SelectPage(object sender, SelectionChangedEventArgs args)
    {
        if (PageList.SelectedItem is Thumbnail item)
        {
            await ChangePageAsync(item.Index);
            if (pageIndex != item.Index)
                PageList.SelectedIndex = checked((int)pageIndex);
        }
    }

    private async void ThumbnailLoaded(object sender, RoutedEventArgs args)
    {
        if (sender is FrameworkElement { DataContext: Thumbnail thumbnail })
            await LoadThumbnailAsync(thumbnail);
    }

    private async void ThumbnailChanged(object sender, DependencyPropertyChangedEventArgs args)
    {
        if (args.NewValue is Thumbnail thumbnail)
            await LoadThumbnailAsync(thumbnail);
    }

    private async Task LoadThumbnailAsync(Thumbnail thumbnail)
    {
        if (thumbnail.LoadStarted || thumbnail.Bitmap is not null)
            return;
        thumbnail.LoadStarted = true;
        await thumbnailSlots.WaitAsync();
        try
        {
            if (ReferenceEquals(thumbnail.Document, document))
                thumbnail.Bitmap = (await RenderPageAsync(thumbnail.Document, thumbnail.Index, 160)).Bitmap;
        }
        catch (Exception)
        {
            // The main page view reports errors when the user opens a failed thumbnail's page.
        }
        finally
        {
            thumbnailSlots.Release();
        }
    }

    private async void ExportMchd(object sender, RoutedEventArgs args)
    {
        if (sourcePath is not { } pdf || sourceHash is not { } hash || busy)
            return;
        string? Pick(string title, string filter)
        {
            var picker = new OpenFileDialog { Title = title, Filter = filter, CheckFileExists = true };
            return picker.ShowDialog(this) is true ? picker.FileName : null;
        }
        string? xml = Pick("Выберите МЧД формата 003 или 5.03", "МЧД (*.xml)|*.xml");
        if (xml is null) return;
        string? signature = Pick("Выберите отсоединённую подпись МЧД", "Подпись (*.sig;*.p7s;*.sgn)|*.sig;*.p7s;*.sgn");
        if (signature is null) return;
        string? schema = Pick("Выберите официальную XSD-схему МЧД формата 003 или 5.03", "Схема (*.xsd)|*.xsd");
        if (schema is null) return;
        var output = new SaveFileDialog { Filter = "Комплект ZIP (*.zip)|*.zip", FileName = "SignPDF-МЧД.zip" };
        if (output.ShowDialog(this) is not true)
            return;
        SetBusy(true);
        try
        {
            string json = await PdfToolchain.Discover().ExportMchdAsync(pdf, hash, xml, signature, schema, output.FileName, "", "");
            using var report = JsonDocument.Parse(json);
            var manifest = report.RootElement;
            string id = manifest.GetProperty("mchd_registration_id").GetString() ?? "—";
            string? parentId = manifest.GetProperty("mchd_parent_registration_id").GetString();
            string? originalId = manifest.GetProperty("mchd_original_registration_id").GetString();
            var lines = new List<string> { $"Комплект сохранён. Номер МЧД: {id}." };
            if (parentId is not null)
                lines.Add($"Предыдущая МЧД: {parentId}.");
            if (originalId is not null)
                lines.Add($"Первоначальная МЧД: {originalId}.");
            lines.Add("Структура и целостность проверены. Полномочия и статус в реестре не установлены.");
            SignatureReport.Text = string.Join("\n", lines);
            Status.Text = output.FileName;
        }
        catch (Exception error)
        {
            SignatureReport.Text = $"Экспорт не выполнен. {error.Message}";
        }
        finally
        {
            SetBusy(false);
        }
    }
    private async void VerifyPdf(object sender, RoutedEventArgs args)
    {
        await VerifyCurrentAsync();
    }

    private async void VerifyArchive(object sender, RoutedEventArgs args)
    {
        if (sourcePath is not { } pdf || sourceHash is not { } hash || busy)
            return;
        var picker = new OpenFileDialog
        {
            Title = "Выберите доверенные корневые сертификаты",
            Filter = "Сертификаты (*.cer;*.crt;*.pem;*.der)|*.cer;*.crt;*.pem;*.der|Все файлы|*.*",
            Multiselect = true,
            CheckFileExists = true
        };
        if (picker.ShowDialog(this) is not true)
            return;
        await VerifyArchiveAsync(pdf, hash, picker.FileNames);
    }

    internal async Task CheckArchiveAsync(string pdf, string rootCertificate)
    {
        await OpenPathAsync(pdf);
        if (sourcePath is null || sourceHash is null || !ArchiveButton.IsEnabled)
            throw new InvalidOperationException("The archive check is unavailable after opening the fixture.");
        await VerifyArchiveAsync(sourcePath, sourceHash, [rootCertificate]);
        if (!SignatureReport.Text.Contains("Архивные сведения подтверждены", StringComparison.Ordinal)
            || !SignatureReport.Text.Contains("На дату метки подписи", StringComparison.Ordinal)
            || !SignatureReport.Text.Contains("На дату метки документа", StringComparison.Ordinal))
            throw new InvalidOperationException(SignatureReport.Text);
    }

    private async Task VerifyArchiveAsync(string pdf, string hash, string[] roots)
    {
        SetBusy(true);
        try
        {
            SignatureReport.Text = "Выполняется архивная проверка…";
            string json = await PdfToolchain.Discover().InspectArchiveAsync(pdf, hash, roots);
            using var report = JsonDocument.Parse(json);
            SignatureReport.Text = report.RootElement.GetArrayLength() == 0
                ? "Встроенные подписи не найдены."
                : string.Join("\n\n", report.RootElement.EnumerateArray().Select(DescribeArchive));
        }
        catch (Exception error)
        {
            SignatureReport.Text = $"Архивная проверка недоступна. {error.Message}";
        }
        finally
        {
            SetBusy(false);
        }
    }

    private static string DescribeArchive(JsonElement entry)
    {
        string? profile = entry.GetProperty("result").GetString();
        string result = profile switch
        {
            "OK" => "Проверка PAdES LTA пройдена.",
            "insufficient_embedded_evidence" => "Недостаточно встроенных сведений для проверки PAdES LTA.",
            "algorithm_not_supported_for_lta" => "Полная проверка PAdES LTA для этого алгоритма недоступна.",
            _ => $"Результат проверки профиля — {profile}."
        };
        if (entry.TryGetProperty("archival_evidence", out var evidence))
        {
            string archival = evidence.GetString() switch
            {
                "verified_with_selected_roots" => "Архивные сведения подтверждены по выбранным корням.",
                "signer_revoked" => "Сертификат подписанта отозван к дате метки документа.",
                _ => "Архивные сведения не подтверждены."
            };
            result = $"{archival}\n{result}";
            result += DescribeHistoricalSigner(entry, "signer_at_trusted_signature_timestamp", "На дату метки подписи");
            result += DescribeHistoricalSigner(entry, "signer_at_trusted_document_timestamp", "На дату метки документа");
        }
        return $"{entry.GetProperty("field").GetString()}\n{result}";
    }

    private static string DescribeHistoricalSigner(JsonElement entry, string property, string label)
    {
        if (!entry.TryGetProperty(property, out var signer) ||
            !signer.TryGetProperty("time", out var encodedTime) || !encodedTime.TryGetDateTimeOffset(out var time))
            return "";
        var date = time.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", System.Globalization.CultureInfo.InvariantCulture);
        if (signer.GetProperty("result").GetString() != "checked")
            return $"\n\n{label} ({date})\nПроверка сертификата недоступна.";
        string validity = signer.GetProperty("within_certificate_validity").ValueKind switch
        {
            JsonValueKind.True => "Дата входит в срок действия сертификата.",
            JsonValueKind.False => "Дата вне срока действия сертификата.",
            _ => "Срок действия сертификата не подтверждён."
        };
        string chain = signer.GetProperty("chain_trusted").ValueKind == JsonValueKind.True
            ? "Цепочка подтверждена по выбранным корням."
            : "Доверие к цепочке не подтверждено.";
        string revocation = signer.GetProperty("revocation_using_embedded_evidence").GetString() switch
        {
            "good_at_timestamp" => "Архивные данные подтверждают отсутствие отзыва на эту дату.",
            "revoked" => "Архивные данные подтверждают отзыв к этой дате.",
            _ => "Статус отзыва по архивным данным не подтверждён."
        };
        return $"\n\n{label} ({date})\n{validity}\n{chain}\n{revocation}";
    }

    private async Task<SignatureInfo[]?> VerifyCurrentAsync()
    {
        if (sourcePath is null || sourceHash is null || busy)
            return null;
        SetBusy(true);
        try
        {
            SignatureReport.Text = "Выполняется проверка…";
            var signatures = await PdfToolchain.Discover().InspectAsync(sourcePath, sourceHash);
            SignatureReport.Text = signatures.Length == 0
                ? "Встроенные подписи не найдены."
                : string.Join("\n\n", signatures.Select(DescribeSignature))
                    + "\n\nЦепочка и отзыв проверяются по локальным данным Windows.";
            return signatures;
        }
        catch (Exception error)
        {
            SignatureReport.Text = $"Проверка недоступна. {error.Message}";
            return null;
        }
        finally
        {
            SetBusy(false);
        }
    }

    private static string DescribeSignature(SignatureInfo signature)
    {
        string integrity = (signature.Intact, signature.Valid) switch
        {
            (true, true) => "Целостность подтверждена",
            (false, _) or (_, false) => "Целостность не подтверждена",
            _ => "Криптографическая проверка недоступна"
        };
        string coverage = signature.Coverage switch
        {
            "ENTIRE_FILE" => "весь файл",
            "ENTIRE_REVISION" => "подписанная ревизия",
            _ => "не установлено"
        };
        if (signature.DocumentTimestamp is { } timestamp)
        {
            string verification = timestamp.Signature switch
            {
                "verified" => "Подпись метки и привязка к данным подтверждены.",
                "unverified" or "malformed" => "Криптографическая проверка метки не пройдена.",
                "future" => "В метке указано будущее время.",
                _ => "Криптографическая проверка метки недоступна."
            };
            string trust = timestamp.ChainTrusted is true && timestamp.Revocation == "good_cached"
                ? "Доверие к метке подтверждено по локальным данным."
                : "Доверие к метке не подтверждено по локальным данным.";
            string time = timestamp.Time is { } value ? $"\nВремя в метке: {value.ToLocalTime():g}." : "";
            return $"{signature.Field}\nМетка времени документа. Ревизия {signature.Revision}, покрытие: {coverage}." +
                   $"{time}\n{verification}\n{trust}";
        }
        string changes = signature.PermittedChanges switch
        {
            true => "Анализ изменений пройден.",
            false => "Обнаружены изменения, требующие проверки.",
            _ => "Анализ изменений недоступен."
        };
        string certificates = signature.Certificates is { Length: > 0 }
            ? string.Join("\n\n", signature.Certificates.Select(DescribeCertificate))
            : "Проверка сертификата недоступна.";
        return $"{signature.Field}\n{integrity}\nРевизия {signature.Revision}, покрытие: {coverage}.\n{changes}\n{certificates}";
    }

    private static string DescribeCertificate(SignerCertificate certificate)
    {
        if (certificate.Subject is null)
            return "Сертификат подписанта отсутствует.";
        string validity = certificate.CurrentlyValid switch
        {
            true => "срок действия не истёк",
            false => "вне срока действия",
            _ => "срок действия не проверен"
        };
        string chain = certificate.ChainTrusted switch
        {
            true => "доверенная цепочка",
            false => "доверенная цепочка не построена",
            _ => "проверка цепочки недоступна"
        };
        string revocation = certificate.Revocation switch
        {
            "revoked" => "сертификат отозван",
            "good_cached" => "отзыв не обнаружен по локальным данным",
            _ => "нет достаточных данных об отзыве"
        };
        string timestamp = certificate.Timestamps.Any(item => item.Signature == "verified"
                && item.ChainTrusted is true && item.Revocation == "good_cached")
            ? "Метка времени подтверждена по локальным данным."
            : certificate.Timestamps.Length > 0
                ? "Метка времени найдена. Доверие не подтверждено."
                : "Метка времени не найдена.";
        return $"{certificate.Subject}\nИздатель: {certificate.Issuer}\nСертификат: {validity}, {chain}.\nОтзыв: {revocation}.\n{timestamp}";
    }
    private async void PreviousPage(object sender, RoutedEventArgs args)
    {
        if (pageIndex > 0)
            await ChangePageAsync(pageIndex - 1);
    }

    private async void NextPage(object sender, RoutedEventArgs args) => await ChangePageAsync(pageIndex + 1);
    private void ZoomOut(object sender, RoutedEventArgs args) => SetZoom(zoom / 1.2);
    private void ZoomIn(object sender, RoutedEventArgs args) => SetZoom(zoom * 1.2);

    private void FitPage(object sender, RoutedEventArgs args)
    {
        if (document is not null)
        {
            double width = Math.Max(1, Viewport.ActualWidth - 44);
            double height = Math.Max(1, Viewport.ActualHeight - 44);
            SetZoom(Math.Min(width / naturalSize.Width, height / naturalSize.Height));
        }
    }

    private void ViewportMouseWheel(object sender, MouseWheelEventArgs args)
    {
        if (document is null || busy || (Keyboard.Modifiers & ModifierKeys.Control) == 0)
            return;
        args.Handled = true;
        SetZoom(zoom * (args.Delta > 0 ? 1.2 : 1 / 1.2));
    }

    private void SetZoom(double value)
    {
        zoom = Math.Clamp(value, 0.15, 2.5);
        UpdateLayoutScale();
    }

    private void UpdateLayoutScale()
    {
        Paper.Width = naturalSize.Width * zoom;
        Paper.Height = naturalSize.Height * zoom;
        UpdateControls();
        DrawMarker();
    }

    private Rect Placement => placements.GetValueOrDefault(pageIndex, DefaultPlacement);
    private void ToggleMarker(object sender, RoutedEventArgs args) => DrawMarker();

    private void DrawMarker()
    {
        bool visible = document is not null && ShowMarker.IsChecked == true;
        Marker.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
        SignButton.IsEnabled = visible && !busy && HasTestSelection;
        SignExistingButton.IsEnabled = !busy && document is not null && HasTestSelection;
        SuggestPlacementButton.IsEnabled = visible && !busy;
        PlacementHint.Text = "";
        QueueStampPreview(visible);
        MarkerPosition.Text = "";
        if (!visible)
            return;
        Rect box = Placement;
        if (placementAnalysis?.Coverage(box) >= 0.004)
            PlacementHint.Text = "Рамка может перекрывать содержимое. Проверьте место на странице.";
        Canvas.SetLeft(Marker, box.X * Paper.Width);
        Canvas.SetTop(Marker, box.Y * Paper.Height);
        Marker.Width = box.Width * Paper.Width;
        Marker.Height = box.Height * Paper.Height;
        MarkerPosition.Text = $"Отступ слева {box.X:P0}, сверху {box.Y:P0}\nШирина {box.Width:P0}, высота {box.Height:P0}";
    }

    private void StampChanged(object sender, TextChangedEventArgs args) => ReadStampControls();
    private void StampFontChanged(object sender, SelectionChangedEventArgs args) => ReadStampControls();
    private void StampValueChanged(object sender, RoutedPropertyChangedEventArgs<double> args) => ReadStampControls();

    private void ApplyProfile(StampProfile value)
    {
        stampControlsReady = false;
        profile = value;
        Organization.Text = value.Organization;
        StampFontFamily.SelectedItem = value.FontFamily;
        FontPoints.Value = value.FontSize;
        FillOpacity.Value = value.BackgroundOpacity;
        FillColor.Text = value.Background;
        BorderColor.Text = value.Border;
        InkColor.Text = value.TextColor;
        RemoveLogoButton.IsEnabled = value.Logo is not null;
        stampControlsReady = true;
        DrawMarker();
    }

    private void ReadStampControls()
    {
        if (!stampControlsReady)
            return;
        profile = profile with
        {
            Organization = Organization.Text,
            FontFamily = StampFontFamily.SelectedItem as string ?? "Arial",
            FontSize = (int)FontPoints.Value,
            Background = FillColor.Text,
            Border = BorderColor.Text,
            TextColor = InkColor.Text,
            BackgroundOpacity = (int)FillOpacity.Value
        };
        DrawMarker();
    }

    private void ChooseLogo(object sender, RoutedEventArgs args)
    {
        var picker = new OpenFileDialog { Filter = "Логотип PNG, JPEG или SVG (*.png;*.jpg;*.jpeg;*.svg)|*.png;*.jpg;*.jpeg;*.svg" };
        if (picker.ShowDialog(this) is not true)
            return;
        try
        {
            using var file = File.OpenRead(picker.FileName);
            if (file.Length > 2 * 1024 * 1024)
                throw new InvalidDataException("Размер логотипа превышает 2 МБ.");
            using var data = new MemoryStream();
            file.CopyTo(data);
            ApplyProfile(profile with { Logo = Convert.ToBase64String(data.ToArray()) });
        }
        catch (Exception error)
        {
            StampError.Text = error.Message;
        }
    }

    private void RemoveLogo(object sender, RoutedEventArgs args) => ApplyProfile(profile with { Logo = null });

    private void ApplyOrganizationProfile(object sender, RoutedEventArgs args)
    {
        if (OrganizationProfiles.SelectedItem is not StampProfile saved)
            return;
        try { ApplyProfile(ValidateProfile(saved)); }
        catch (InvalidDataException error) { StampError.Text = error.Message; }
    }

    private void SaveOrganizationProfile(object sender, RoutedEventArgs args)
    {
        try
        {
            var saved = ValidateProfile(profile with { Organization = profile.Organization.Trim() });
            bool overwrite = stampProfiles.Contains(saved.Organization);
            if (overwrite && MessageBox.Show(this, $"Заменить настройки профиля «{saved.Organization}»?",
                    "Профили организаций", MessageBoxButton.YesNo, MessageBoxImage.Question,
                    MessageBoxResult.No) != MessageBoxResult.Yes)
                return;
            stampProfiles.Save(saved, overwrite);
            var profiles = stampProfiles.ReadAll();
            OrganizationProfiles.ItemsSource = profiles;
            OrganizationProfiles.SelectedItem = profiles.FirstOrDefault(entry => entry.Organization == saved.Organization);
            StampError.Text = "";
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or InvalidDataException)
        {
            StampError.Text = error.Message;
        }
    }

    private StampProfile ValidateProfile(StampProfile value)
    {
        if (value.Organization is null || value.Background is null || value.Border is null || value.TextColor is null
            || !StampFontFamily.Items.Contains(value.FontFamily) || value.FontSize is < 8 or > 22 || value.BackgroundOpacity is < 0 or > 100)
            throw new InvalidDataException("Проверьте параметры шаблона.");
        return value;
    }

    private void LoadProfile(object sender, RoutedEventArgs args)
    {
        var picker = new OpenFileDialog { Filter = "Шаблон отметки (*.json)|*.json" };
        if (picker.ShowDialog(this) is not true)
            return;
        try
        {
            ApplyProfile(ValidateProfile(StampProfileLibrary.Read(picker.FileName)));
        }
        catch (Exception error)
        {
            StampError.Text = error.Message;
        }
    }

    private void SaveProfile(object sender, RoutedEventArgs args)
    {
        var picker = new SaveFileDialog { Filter = "Шаблон отметки (*.json)|*.json", FileName = "signpdf-stamp.json" };
        if (picker.ShowDialog(this) is not true)
            return;
        try
        {
            using var file = File.Open(picker.FileName, FileMode.CreateNew);
            JsonSerializer.Serialize(file, profile);
            StampError.Text = "";
        }
        catch (Exception error)
        {
            StampError.Text = error.Message;
        }
    }

    private void QueueStampPreview(bool visible)
    {
        if (!stampControlsReady)
            return;
        PreviewRequest? request = visible && sourcePath is not null && sourceHash is not null
            && HasTestSelection ? new PreviewRequest(sourcePath, sourceHash, pageIndex + 1, Placement, profile, SelectedThumbprint)
            : null;
        if (request == pendingPreview)
            return;
        pendingPreview = request;
        stampTimer.Stop();
        if (request is not null)
        {
            stampTimer.Start();
        }
        else
        {
            StampImage.Source = null;
            StampError.Text = "";
        }
    }

    private async void RenderStamp(object? sender, EventArgs args)
    {
        stampTimer.Stop();
        if (pendingPreview is { } request)
            await RefreshStampAsync(request);
    }

    private async Task RefreshStampAsync(PreviewRequest request)
    {
        try
        {
            byte[] png = await PdfToolchain.Discover().PreviewAsync(
                request.Path, request.Hash, request.Page, request.Placement, request.Profile, request.Thumbprint);
            if (pendingPreview != request)
                return;
            using var stream = new MemoryStream(png, writable: false);
            var decoder = new PngBitmapDecoder(stream, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);
            StampImage.Source = decoder.Frames[0];
            StampError.Text = "";
        }
        catch (Exception error)
        {
            if (pendingPreview != request)
                return;
            StampImage.Source = null;
            StampError.Text = error.Message;
        }
    }

    private sealed record PreviewRequest(string Path, string Hash, uint Page, Rect Placement, StampProfile Profile, string? Thumbprint);
    private void SuggestPlacement(object sender, RoutedEventArgs args)
    {
        if (placementAnalysis is null || busy || ShowMarker.IsChecked != true)
            return;
        placements[pageIndex] = placementAnalysis.Suggest(Placement);
        DrawMarker();
    }
    private void MoveMarker(object sender, DragDeltaEventArgs args)
    {
        Rect box = Placement;
        box.X = Math.Clamp(box.X + args.HorizontalChange / Paper.Width, 0, 1 - box.Width);
        box.Y = Math.Clamp(box.Y + args.VerticalChange / Paper.Height, 0, 1 - box.Height);
        placements[pageIndex] = box;
        DrawMarker();
    }

    private void ResizeMarker(object sender, DragDeltaEventArgs args)
    {
        Rect box = Placement;
        box.Width = Math.Clamp(box.Width + args.HorizontalChange / Paper.Width, 0.16, 1 - box.X);
        box.Height = Math.Clamp(box.Height + args.VerticalChange / Paper.Height, 0.06, 1 - box.Y);
        placements[pageIndex] = box;
        DrawMarker();
    }

    private string? SelectedThumbprint => TestGost.IsChecked == true ? TestThumbprint.Text : null;
    private bool HasTestSelection => SelectedThumbprint is null
        || SelectedThumbprint is { Length: 40 } value && value.All(Uri.IsHexDigit);

    private void GostModeChanged(object sender, RoutedEventArgs args)
    {
        if (!stampControlsReady)
            return;
        bool gost = TestGost.IsChecked == true;
        TestThumbprint.Visibility = TokenSelection.Visibility = gost ? Visibility.Visible : Visibility.Collapsed;
        TestModeHint.Text = gost
            ? "Введите 40 символов отпечатка разрешённого тестового сертификата из личного хранилища Windows."
            : "Копия подписывается временным сертификатом RSA.";
        DrawMarker();
    }

    private void GostThumbprintChanged(object sender, TextChangedEventArgs args)
    {
        if (stampControlsReady)
            DrawMarker();
    }
    private async void FindTokens(object sender, RoutedEventArgs args)
    {
        if (busy)
            return;
        SetBusy(true);
        try
        {
            var certificates = await PdfToolchain.Discover().ListTokensAsync();
            TokenList.ItemsSource = certificates;
            TokenList.Visibility = certificates.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
            Status.Text = certificates.Length > 0
                ? $"Сертификатов на токене: {certificates.Length}. Выберите разрешённый для теста."
                : "Сертификаты ГОСТ 2012 на поддерживаемом токене не найдены.";
        }
        catch (Exception error)
        {
            Status.Text = $"Не удалось прочитать сертификаты токена. {error.Message}";
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void SelectToken(object sender, SelectionChangedEventArgs args)
    {
        if (TokenList.SelectedItem is TokenCertificate certificate)
            TestThumbprint.Text = certificate.Thumbprint;
    }
    private async void SaveExistingField(object sender, RoutedEventArgs args)
    {
        if (sourcePath is null || sourceHash is null || busy || !HasTestSelection)
            return;
        string[] fields;
        SetBusy(true);
        try { fields = await PdfToolchain.Discover().ListEmptyFieldsAsync(sourcePath, sourceHash); }
        catch (Exception error)
        {
            Status.Text = $"Не удалось прочитать поля подписи. {error.Message}";
            return;
        }
        finally { SetBusy(false); }
        if (fields.Length == 0)
        {
            Status.Text = "В PDF нет незаполненных полей подписи.";
            return;
        }
        var choices = new ComboBox { ItemsSource = fields, SelectedIndex = 0, Margin = new Thickness(12) };
        System.Windows.Automation.AutomationProperties.SetName(choices, "Пустое поле подписи");
        var confirm = new Button { Content = "Выбрать поле", IsDefault = true, Margin = new Thickness(12, 0, 12, 12) };
        var panel = new StackPanel();
        panel.Children.Add(choices);
        panel.Children.Add(confirm);
        var picker = new Window
        {
            Owner = this, Title = "Пустое поле подписи", Content = panel,
            Width = 380, SizeToContent = SizeToContent.Height, ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterOwner
        };
        confirm.Click += (_, _) => picker.DialogResult = true;
        if (picker.ShowDialog() == true && choices.SelectedItem is string field)
            await ChooseTestCopyAsync(field);
    }

    private async void SaveTestCopy(object sender, RoutedEventArgs args) => await ChooseTestCopyAsync();

    private async Task ChooseTestCopyAsync(string? existingField = null)
    {
        if (sourcePath is null || sourceHash is null || busy || !HasTestSelection
            || (existingField is null && ShowMarker.IsChecked != true))
            return;
        string? thumbprint = SelectedThumbprint;
        if (thumbprint is not null && MessageBox.Show(this,
                "Подтвердите, что выбран разрешённый тестовый сертификат и его ключ можно использовать для этой копии.",
                "Тестовое подписание ГОСТ", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
            return;
        var picker = new SaveFileDialog
        {
            Filter = "Документы PDF (*.pdf)|*.pdf",
            FileName = Path.GetFileNameWithoutExtension(sourcePath) + "-test-signed.pdf",
            AddExtension = true
        };
        if (picker.ShowDialog(this) is not true)
            return;
        await SaveTestCopyAsync(picker.FileName, thumbprint, TestPades.IsChecked == true, existingField);
    }

    private async Task<bool> SaveTestCopyAsync(string output, string? thumbprint = null, bool pades = false,
        string? existingField = null)
    {
        if (sourcePath is null || sourceHash is null || busy)
            return false;
        SetBusy(true);
        Marker.IsEnabled = false;
        try
        {
            Status.Text = thumbprint is null ? "Создаётся тестовая подпись RSA…" : "Создаётся тестовая подпись ГОСТ…";
            await PdfToolchain.Discover().SignTestCopyAsync(sourcePath, output, sourceHash, pageIndex + 1, Placement,
                profile, thumbprint, pades, existingField);
            Status.Text = $"Тестовая копия сохранена: {output}";
            return true;
        }
        catch (OperationCanceledException error)
        {
            Status.Text = error.Message;
            return false;
        }
        catch (Exception error)
        {
            Status.Text = $"Не удалось сохранить тестовую копию. {error.Message}";
            return false;
        }
        finally
        {
            Marker.IsEnabled = true;
            SetBusy(false);
        }
    }

    internal async Task CheckTabsAsync(string first, string second)
    {
        if (!await OpenPathAsync(first) || document!.PageCount < 2)
            throw new InvalidOperationException("The tab check requires a two-page first document.");
        var firstTab = activeDocument!;
        await ChangePageAsync(1);
        SetZoom(0.82);
        ShowMarker.IsChecked = true;
        MoveMarker(this, new DragDeltaEventArgs(18, 19));
        Rect savedPlacement = Placement;
        if (!await OpenPathAsync(second) || openDocuments.Count != 2 || pageIndex != 0)
            throw new InvalidOperationException("Second tab was not opened independently.");
        if (!await SwitchDocumentAsync(firstTab) || pageIndex != 1 || zoom != 0.82 || Placement != savedPlacement)
            throw new InvalidOperationException("First tab lost its page, zoom or placement.");
        await CloseCurrentAsync();
        if (openDocuments.Count != 1 || activeDocument == firstTab)
            throw new InvalidOperationException("Closing a tab did not restore the other document.");
        await CloseCurrentAsync();
        if (openDocuments.Count != 0 || document is not null || Paper.Visibility != Visibility.Collapsed)
            throw new InvalidOperationException("Closing the last tab did not clear the viewer.");
    }
    internal async Task CheckSigningAsync(string input, string output, bool pades, bool useExistingField)
    {
        if (!await OpenPathAsync(input))
            throw new InvalidOperationException(Status.Text);
        string? existingField = null;
        if (useExistingField)
        {
            existingField = (await PdfToolchain.Discover().ListEmptyFieldsAsync(sourcePath!, sourceHash!)).Single();
        }
        else
        {
            if (document!.PageCount > 1)
                await ChangePageAsync(1);
            ShowMarker.IsChecked = true;
        }
        if (!await SaveTestCopyAsync(output, pades: pades, existingField: existingField))
            throw new InvalidOperationException(Status.Text);
    }
    internal async Task CheckPreviewAsync(string input)
    {
        if (!await OpenPathAsync(input) || PageImage.Source is null)
            throw new InvalidOperationException(Status.Text);
        ShowMarker.IsChecked = true;
        if (Marker.Visibility != Visibility.Visible)
            throw new InvalidOperationException("Preview overlay failed.");
        Rect before = Placement;
        var beforeWidth = Paper.Width;
        SetZoom(zoom * 1.2);
        if (Paper.Width <= beforeWidth || Placement != before)
            throw new InvalidOperationException("Zoom changed the relative marker placement.");
        MoveMarker(this, new DragDeltaEventArgs(-5000, 20));
        ResizeMarker(this, new DragDeltaEventArgs(15, 15));
        if (Placement.X != 0 || Placement.Width <= before.Width)
            throw new InvalidOperationException("Marker bounds failed.");
        if (PageList.Items.Count != document!.PageCount || PageList.SelectedIndex != 0
            || PageList.SelectedItem is not Thumbnail { Bitmap: not null })
            throw new InvalidOperationException("Thumbnail navigation is not synchronised.");
        if (document.PageCount > 1)
        {
            await ChangePageAsync(1);
            if (pageIndex != 1 || PageList.SelectedIndex != 1 || Placement != DefaultPlacement)
                throw new InvalidOperationException("Page navigation or independent placement failed.");
            await ChangePageAsync(0);
            if (pageIndex != 0 || Placement == DefaultPlacement)
                throw new InvalidOperationException("Page placement was lost.");
        }
        placements.Clear();
        FitPage(this, new RoutedEventArgs());
        var pixels = new byte[120 * 120];
        for (int y = 0; y < 120; y++)
        for (int x = 0; x < 120; x++)
            pixels[y * 120 + x] = y > 70 ? (byte)0 : (byte)255;
        var synthetic = BitmapSource.Create(120, 120, 96, 96, PixelFormats.Gray8, null, pixels, 120);
        var analysis = new PlacementAnalysis(synthetic);
        if (analysis.Coverage(DefaultPlacement) < 0.9 || analysis.Coverage(analysis.Suggest(DefaultPlacement)) > 0.001)
            throw new InvalidOperationException("Placement search did not avoid marked content.");
        if (pendingPreview is not { } preview)
            throw new InvalidOperationException("No stamp preview was scheduled.");
        stampTimer.Stop();
        await RefreshStampAsync(preview);
        if (StampImage.Source is null)
            throw new InvalidOperationException(StampError.Text);
        if (await VerifyCurrentAsync() is null)
            throw new InvalidOperationException(SignatureReport.Text);
        InspectorTabs.SelectedItem = VerifyTab;
    }
    private sealed class OpenDocument(string path, string name, string hash, PdfDocument pdf)
    {
        public string Path { get; } = path;
        public string Name { get; } = name;
        internal string Hash { get; } = hash;
        internal PdfDocument Pdf { get; } = pdf;
        internal uint Page { get; set; }
        internal double Zoom { get; set; } = 0.65;
        internal string Report { get; set; } = "";
        internal Dictionary<uint, Rect> Placements { get; } = [];
        internal Thumbnail[] Thumbnails { get; } = Enumerable.Range(0, checked((int)pdf.PageCount))
            .Select(index => new Thumbnail(pdf, (uint)index)).ToArray();
    }
    private sealed class Thumbnail(PdfDocument document, uint index) : INotifyPropertyChanged
    {
        internal PdfDocument Document { get; } = document;
        internal uint Index { get; } = index;
        internal bool LoadStarted { get; set; }
        public uint Number => Index + 1;
        public BitmapSource? Bitmap
        {
            get;
            internal set
            {
                field = value;
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Bitmap)));
            }
        }

        public event PropertyChangedEventHandler? PropertyChanged;
    }
}
