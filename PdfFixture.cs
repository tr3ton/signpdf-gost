using System.Globalization;
using System.Text;

internal static class PdfFixture
{
    internal const int CmsCapacity = 32 * 1024;

    private static void Write(Stream stream, string value) =>
        stream.Write(Encoding.ASCII.GetBytes(value));

    internal static byte[] Create()
    {
        using var pdf = new MemoryStream();
        Write(pdf, "%PDF-1.7\n");
        long catalog = pdf.Position;
        Write(pdf, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
        long pages = pdf.Position;
        Write(pdf, "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
        long page = pdf.Position;
        Write(pdf, "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> /Contents 6 0 R /Annots [] >>\nendobj\n");
        const string pageContent = "BT /F1 24 Tf 60 750 Td (SignPDF GOST - Test document) Tj 0 -35 Td /F1 12 Tf (Signature details are available in a compatible PDF viewer.) Tj ET\n";
        long content = pdf.Position;
        Write(pdf, FormattableString.Invariant($"6 0 obj\n<< /Length {pageContent.Length} >>\nstream\n{pageContent}endstream\nendobj\n"));
        long xref = pdf.Position;
        Write(pdf, "xref\n0 4\n0000000000 65535 f \n");
        foreach (long offset in new[] { catalog, pages, page })
            Write(pdf, FormattableString.Invariant($"{offset:0000000000} 00000 n \n"));
        Write(pdf, FormattableString.Invariant($"6 1\n{content:0000000000} 00000 n \ntrailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"));
        return pdf.ToArray();
    }

    internal static PreparedPdf Prepare()
    {
        byte[] source = Create();
        string original = Encoding.ASCII.GetString(source);
        int start = original.IndexOf("xref\n", StringComparison.Ordinal);

        using var pdf = new MemoryStream();
        pdf.Write(source);
        long[] offsets = new long[5];
        void Object(int number, string body)
        {
            offsets[number - 1] = pdf.Position;
            Write(pdf, FormattableString.Invariant($"{number} 0 obj\n{body}\nendobj\n"));
        }

        Object(1, "<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [4 0 R] /SigFlags 3 >> >>");
        Object(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> /Contents 6 0 R /Annots [4 0 R] >>");
        Object(4, "<< /Type /Annot /Subtype /Widget /FT /Sig /T (SignPDF-GOST) /Rect [0 0 0 0] /P 3 0 R /V 5 0 R >>");
        offsets[4] = pdf.Position;
        Write(pdf, "5 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached\n/ByteRange [");
        int rangeOffset = (int)pdf.Position;
        Write(pdf, "0000000000 0000000000 0000000000 0000000000]\n/Contents ");
        int gapStart = (int)pdf.Position;
        Write(pdf, "<" + new string('0', CmsCapacity * 2) + ">");
        int gapEnd = (int)pdf.Position;
        Write(pdf, " >>\nendobj\n");
        long xref = pdf.Position;
        Write(pdf, "xref\n1 1\n");
        Write(pdf, FormattableString.Invariant($"{offsets[0]:0000000000} 00000 n \n3 3\n"));
        foreach (long offset in offsets.AsSpan(2))
            Write(pdf, FormattableString.Invariant($"{offset:0000000000} 00000 n \n"));
        Write(pdf, FormattableString.Invariant($"trailer\n<< /Size 7 /Root 1 0 R /Prev {start} >>\nstartxref\n{xref}\n%%EOF\n"));

        byte[] bytes = pdf.ToArray();
        string range = string.Create(CultureInfo.InvariantCulture,
            $"0000000000 {gapStart:0000000000} {gapEnd:0000000000} {bytes.Length - gapEnd:0000000000}");
        Encoding.ASCII.GetBytes(range, bytes.AsSpan(rangeOffset));
        return new PreparedPdf(bytes, gapStart, gapEnd);
    }
}

internal sealed record PreparedPdf(byte[] Bytes, int GapStart, int GapEnd)
{
    internal byte[] SignedBytes() => [.. Bytes.AsSpan(0, GapStart), .. Bytes.AsSpan(GapEnd)];

    internal void Embed(byte[] cms)
    {
        if (cms.Length is 0 or > PdfFixture.CmsCapacity)
            throw new InvalidOperationException("CMS does not fit the PDF signature field.");
        Encoding.ASCII.GetBytes(Convert.ToHexString(cms), Bytes.AsSpan(GapStart + 1));
    }
}
