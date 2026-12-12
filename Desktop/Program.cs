using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace SignPdfGost.Desktop;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        var app = new Application();
        var window = new WorkspaceWindow();
        if (args is ["--archive-smoke", var archivePdf, var rootCertificate])
        {
            window.ShowActivated = false;
            window.ShowInTaskbar = false;
            window.Opacity = 0;
            window.Loaded += async (_, _) =>
            {
                try
                {
                    await window.CheckArchiveAsync(archivePdf, rootCertificate);
                    app.Shutdown(0);
                }
                catch (Exception error)
                {
                    Console.Error.WriteLine(error);
                    app.Shutdown(1);
                }
            };
            return app.Run(window);
        }
        if (args is [var mode, var input, var outputPath] && mode is "--smoke" or "--sign-smoke" or "--pades-smoke" or "--existing-field-smoke" or "--tabs-smoke" or "--batch-smoke")
        {
            window.ShowActivated = false;
            window.ShowInTaskbar = false;
            window.WindowStartupLocation = WindowStartupLocation.Manual;
            window.Left = -20000;
            window.Top = -20000;
            window.Loaded += async (_, _) =>
            {
                try
                {
                    if (mode == "--batch-smoke")
                    {
                        var batch = new BatchWindow(PdfToolchain.Discover(), new StampProfile());
                        try
                        {
                            await batch.CheckBatchAsync(input, outputPath);
                        }
                        finally
                        {
                            batch.Close();
                        }
                        app.Shutdown(0);
                        return;
                    }
                    if (mode == "--tabs-smoke")
                    {
                        await window.CheckTabsAsync(input, outputPath);
                        app.Shutdown(0);
                        return;
                    }
                    if (mode is "--sign-smoke" or "--pades-smoke" or "--existing-field-smoke")
                    {
                        await window.CheckSigningAsync(input, outputPath, mode == "--pades-smoke",
                            mode == "--existing-field-smoke");
                        app.Shutdown(0);
                        return;
                    }
                    await window.CheckPreviewAsync(input);
                    window.UpdateLayout();
                    var workspace = (FrameworkElement)window.Content;
                    int width = (int)Math.Ceiling(workspace.ActualWidth);
                    int height = (int)Math.Ceiling(workspace.ActualHeight);
                    var preview = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
                    preview.Render(workspace);
                    var encoder = new PngBitmapEncoder();
                    encoder.Frames.Add(BitmapFrame.Create(preview));
                    using var output = File.Open(outputPath, FileMode.CreateNew);
                    encoder.Save(output);
                    app.Shutdown(0);
                }
                catch (Exception error)
                {
                    Console.Error.WriteLine(error);
                    app.Shutdown(1);
                }
            };
        }
        else if (args is [var path])
        {
            window.Loaded += async (_, _) => await window.OpenPathAsync(path);
        }
        return app.Run(window);
    }
}
