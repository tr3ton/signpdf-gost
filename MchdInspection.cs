using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using System.Xml.Schema;

internal static class MchdInspection
{
    private static readonly XNamespace Common = "urn://x-artefacts/EMCHD_1";
    private const string SchemaHash = "C8B9A4547074AE9D2C43AD24C81BD1FF7FE82AFA419D3F7DE951EC9D702C8780";

    internal static string Inspect(string documentPath, string signaturePath, string schemaPath, string[] options)
    {
        string? representativePath = null;
        string? powerCode = null;
        for (int index = 0; index < options.Length; index += 2)
        {
            if (index + 1 == options.Length)
                throw new ArgumentException("Expected a value for the MChD check option.");
            switch (options[index])
            {
                case "--representative-cert" when representativePath is null:
                    representativePath = options[index + 1];
                    break;
                case "--power" when powerCode is null:
                    powerCode = options[index + 1];
                    break;
                default:
                    throw new ArgumentException("Unknown or repeated MChD check option.");
            }
        }

        byte[] source = ReadBounded(documentPath, 8 * 1024 * 1024);
        byte[] signature = ReadBounded(signaturePath, 4 * 1024 * 1024);
        byte[] schema = ReadBounded(schemaPath, 8 * 1024 * 1024);
        if (Convert.ToHexString(SHA256.HashData(schema)) != SchemaHash)
            throw new InvalidDataException("Expected the pinned official EMCHD_1 schema.");

        XDocument document;
        using (var reader = SafeXml(source))
            document = XDocument.Load(reader);
        var validation = new XmlSchemaSet { XmlResolver = null };
        using (var reader = SafeXml(schema))
            validation.Add(Common.NamespaceName, reader);

        bool conforms = true;
        document.Validate(validation, (_, _) => conforms = false);
        var current = conforms ? document.Root?.Element(Common + "Документ")?.Elements().SingleOrDefault() : null;
        bool isDelegated = current?.Name == Common + "Передов";
        var details = current?.Element(Common + (isDelegated ? "СвПереДовер" : "СвДов"));
        var power = current?.Element(Common + "СвПолн");
        var codes = power?.Elements(Common + "МашПолн").Select(item => new
        {
            code = (string?)item.Attribute("КодПолн"),
            name = (string?)item.Attribute("НаимПолн"),
            restricted = item.Elements(Common + "ОгрСвПолн").Any()
        }).ToArray();

        string signatureIntegrity;
        string? signatureError = null;
        JsonElement? certificates = null;
        try
        {
            WindowsCrypto.Verify(source, signature);
            signatureIntegrity = "verified";

        }
        catch (CryptographicException error)
        {
            signatureError = error.Message;
            signatureIntegrity = error.Message.Contains("0x80091007", StringComparison.OrdinalIgnoreCase)
                || error.Message.Contains("0x80096010", StringComparison.OrdinalIgnoreCase)
                || error.Message.Contains("0x80090006", StringComparison.OrdinalIgnoreCase)
                ? "invalid" : "unavailable";
        }
        catch (AsnContentException error)
        {
            signatureError = error.Message;
            signatureIntegrity = "unavailable";
        }

        if (signatureIntegrity == "verified")
        {
            try
            {
                certificates = JsonSerializer.Deserialize<JsonElement>(CertificateInspection.InspectCms(signature));
            }
            catch (CryptographicException error)
            {
                signatureError = $"Certificate inspection unavailable: 0x{error.HResult:X8}.";
            }
        }
        string? begin = (string?)details?.Attribute("ДатаВыдДовер");
        string? end = (string?)details?.Attribute("СрокДейст");
        string duration = "unavailable";
        if (DateOnly.TryParseExact(begin, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var from)
            && DateOnly.TryParseExact(end, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var to))
        {
            var today = DateOnly.FromDateTime(DateTime.Today);
            duration = from > to ? "inconsistent"
                : today < from ? "not_yet_effective"
                : today > to ? "expired" : "in_effect_by_dates";
        }

        string requestedPower = powerCode is null ? "not_requested"
            : codes?.Any(entry => entry.code == powerCode && entry.restricted) == true ? "declared_with_restrictions"
            : codes?.Any(entry => entry.code == powerCode) == true ? "declared" : "not_found_in_codes";
        string representativeMatch = representativePath is null ? "not_requested"
            : CompareRepresentative(current, isDelegated, representativePath);
        return JsonSerializer.Serialize(new
        {
            format = "EMCHD_1",
            schema_valid = conforms,
            registration_id = (string?)details?.Attribute("НомДовер"),
            issued = begin,
            expires = end,
            duration,
            document_type = isDelegated ? "delegation" : "power_of_attorney",
            registry_hint = (string?)details?.Element(Common + "СведСист"),
            signature_integrity = signatureIntegrity,
            signature_error = signatureError,
            certificates,
            representative_match = representativeMatch,
            requested_power = requestedPower,
            powers = codes,
            power_text = (string?)power?.Element(Common + "ТекстПолн"),
            registry_status = "not_checked",
            issuer_authority = "not_checked",
            delegation_chain = isDelegated ? "not_checked" : "not_applicable",
            authority_status = "not_established"
        });
    }

    private static string CompareRepresentative(XElement? document, bool delegated, string certificatePath)
    {
        using var certificate = X509CertificateLoader.LoadCertificate(ReadBounded(certificatePath, 1024 * 1024));
        string? inn = SubjectIdentifier(certificate, "1.2.643.3.131.1.1", 12);
        string? snils = SubjectIdentifier(certificate, "1.2.643.100.3", 11);
        if (inn is null && snils is null)
            return "certificate_identifiers_missing";

        var holders = document?.Elements(Common + (delegated ? "СвПолучПолн" : "СвУпПред"))
            .Select(item => item.Element(Common + "Пред")?.Element(Common + "СведФизЛ")).OfType<XElement>().ToArray();
        if (holders is not { Length: > 0 })
            return "unsupported_representative";
        foreach (var holder in holders)
        {
            string? otherInn = NormalizeDigits((string?)holder.Attribute("ИННФЛ"), 12);
            string? otherSnils = NormalizeDigits((string?)holder.Attribute("СНИЛС"), 11);
            bool anyMatch = (inn is not null && inn == otherInn) || (snils is not null && snils == otherSnils);
            bool contradiction = (inn is not null && otherInn is not null && inn != otherInn)
                || (snils is not null && otherSnils is not null && snils != otherSnils);
            if (anyMatch && !contradiction)
                return "identifier_matches";
        }
        return "no_matching_identifier";
    }

    private static string? SubjectIdentifier(X509Certificate2 certificate, string oid, int length)
    {
        var subject = new AsnReader(certificate.SubjectName.RawData, AsnEncodingRules.DER).ReadSequence();
        var values = new List<string?>();
        while (subject.HasData)
        {
            var group = subject.ReadSetOf();
            while (group.HasData)
            {
                var field = group.ReadSequence();
                if (field.ReadObjectIdentifier() != oid)
                    continue;
                if (field.PeekTag().TagClass != TagClass.Universal)
                    continue;
                var type = (UniversalTagNumber)field.PeekTag().TagValue;
                if (type is UniversalTagNumber.UTF8String or UniversalTagNumber.PrintableString or
                    UniversalTagNumber.NumericString or UniversalTagNumber.IA5String or UniversalTagNumber.BMPString)
                    values.Add(NormalizeDigits(field.ReadCharacterString(type), length));
            }
        }
        return values.Count == 1 ? values[0] : null;
    }

    private static string? NormalizeDigits(string? display, int length)
    {
        if (display is null || display.Any(character => !char.IsAsciiDigit(character) && character != ' ' && character != '-'))
            return null;
        string value = string.Concat(display.Where(char.IsAsciiDigit));
        return value.Length == length ? value : null;
    }

    private static XmlReader SafeXml(byte[] bytes) => XmlReader.Create(new MemoryStream(bytes, writable: false),
        new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 8 * 1024 * 1024,
            CloseInput = true
        });

    private static byte[] ReadBounded(string path, int limit)
    {
        using var stream = File.OpenRead(path);
        if (stream.Length is <= 0 || stream.Length > limit)
            throw new InvalidDataException("MChD input length is outside supported bounds.");
        var buffer = new byte[checked((int)stream.Length)];
        stream.ReadExactly(buffer);
        return buffer;
    }
}
