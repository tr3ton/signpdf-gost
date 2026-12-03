using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace SignPdfGost.Desktop;

internal sealed class PlacementAnalysis
{
    private readonly int width;
    private readonly int height;
    private readonly int[,] contrast;

    internal PlacementAnalysis(BitmapSource page)
    {
        double scale = 216.0 / Math.Max(page.PixelWidth, page.PixelHeight);
        double xScale = Math.Max(scale, 1.0 / page.PixelWidth);
        double yScale = Math.Max(scale, 1.0 / page.PixelHeight);
        var reduced = new TransformedBitmap(page, new ScaleTransform(xScale, yScale));
        var gray = new FormatConvertedBitmap(reduced, PixelFormats.Gray8, null, 0);
        width = gray.PixelWidth;
        height = gray.PixelHeight;
        byte[] pixels = new byte[width * height];
        gray.CopyPixels(pixels, width, 0);
        contrast = new int[width + 1, height + 1];
        for (int y = 0; y < height; y++)
        {
            int row = 0;
            for (int x = 0; x < width; x++)
            {
                if (pixels[y * width + x] < 210)
                    row++;
                contrast[x + 1, y + 1] = contrast[x + 1, y] + row;
            }
        }
    }

    internal double Coverage(Rect box)
    {
        int x0 = Math.Clamp((int)(box.Left * width), 0, width - 1);
        int y0 = Math.Clamp((int)(box.Top * height), 0, height - 1);
        int x1 = Math.Clamp((int)Math.Ceiling(box.Right * width), x0 + 1, width);
        int y1 = Math.Clamp((int)Math.Ceiling(box.Bottom * height), y0 + 1, height);
        int dark = contrast[x1, y1] - contrast[x0, y1] - contrast[x1, y0] + contrast[x0, y0];
        return dark / (double)((x1 - x0) * (y1 - y0));
    }

    internal Rect Suggest(Rect placement)
    {
        Rect best = placement;
        double bestScore = Score(best, placement);
        for (int row = 0; row <= 24; row++)
        for (int column = 0; column <= 24; column++)
        {
            var candidate = new Rect(
                column * (1 - placement.Width) / 24,
                row * (1 - placement.Height) / 24,
                placement.Width, placement.Height);
            double score = Score(candidate, placement);
            if (score < bestScore)
            {
                best = candidate;
                bestScore = score;
            }
        }
        return best;
    }

    private double Score(Rect candidate, Rect start)
    {
        double distance = Math.Abs(candidate.X - start.X) + Math.Abs(candidate.Y - start.Y);
        return Coverage(candidate) * 4 + distance * 0.02;
    }
}
