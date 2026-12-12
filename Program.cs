using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Text.Json;

try
{
    if (!OperatingSystem.IsWindows())
        throw new PlatformNotSupportedException("Windows is required.");
    switch (args)
    {
        case ["probe"]:
            WindowsCrypto.Probe();
            foreach (StoreLocation location in Enum.GetValues<StoreLocation>())
            {
                using var store = new X509Store(StoreName.My, location);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                int count = 0;
                int withKey = 0;
                foreach (var cert in store.Certificates)
                {
                    using (cert)
                    {
                        if (WindowsCrypto.GostHashOid(cert.PublicKey.Oid.Value) is null)
                            continue;
                        count++;
                        if (cert.HasPrivateKey)
                            withKey++;
                    }
                }
                Console.WriteLine($"{location}/My: GOST 2012 certificates {count}, with key association {withKey}.");
            }
            break;
        case ["self-test"]:
        case ["self-test", _]:
            RunSelfTest(args.ElementAtOrDefault(1));
            break;
        case ["sign-test-fixture", var thumbprint, var output, "--confirm-test-key"]:
        {
            var pdf = PdfFixture.Prepare();
            var cms = SignWithTestGostKey(pdf.SignedBytes(), thumbprint, output);
            EnsureEmbeddedSignature(pdf, cms);
            SaveNew(output, pdf.Bytes);
            Console.WriteLine("GOST CMS embedded. Windows verified signature integrity.");
            break;
        }
        case ["gost-hash-public", var hashInput, var hashOid]:
            Console.WriteLine(Convert.ToHexString(WindowsCrypto.GostHashData(File.ReadAllBytes(hashInput), hashOid)));
            break;
        case ["sign-detached-test-pades-gost", var input, var thumbprint, var output, "--confirm-test-key"]:
            SaveNew(output, SignWithTestGostKey(File.ReadAllBytes(input), thumbprint, output, protectCertificate: true));
            Console.WriteLine("GOST CMS with a protected signer certificate created. Windows verified signature integrity.");
            break;
        case ["sign-detached-test-gost", var input, var thumbprint, var output, "--confirm-test-key"]:
        {
            byte[] data = File.ReadAllBytes(input);
            SaveNew(output, SignWithTestGostKey(data, thumbprint, output));
            Console.WriteLine("GOST detached CMS created. Windows verified signature integrity.");
            break;
        }
        case ["sign-detached-test-pades-rsa", var input, var output]:
            SaveNew(output, CreateSyntheticCms(File.ReadAllBytes(input), protectCertificate: true));
            Console.WriteLine("Synthetic RSA CMS with signing certificate reference created.");
            break;
        case ["sign-detached-test-rsa", var input, var output]:
            SaveNew(output, CreateSyntheticCms(File.ReadAllBytes(input)));
            Console.WriteLine("Synthetic RSA detached CMS created.");
            break;
        case ["list-token-certificates"]:
        {
            var certificates = TokenCertificates.PublicCertificates().Select(certificate =>
            {
                using (certificate)
                    return new
                    {
                        thumbprint = certificate.Thumbprint,
                        expires = certificate.NotAfter.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
                        oid = certificate.GetKeyAlgorithm()
                    };
            }).ToArray();
            Console.WriteLine(JsonSerializer.Serialize(certificates));
            break;
        }
        case ["describe-test-gost", var testThumbprint]:
            Console.WriteLine(WithTestGostCertificate(testThumbprint, certificate => JsonSerializer.Serialize(new
            {
                name = certificate.GetNameInfo(X509NameType.SimpleName, false),
                serial = certificate.SerialNumber,
                start = certificate.NotBefore.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
                end = certificate.NotAfter.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture)
            })));
            break;
        case ["inspect-mchd", var xmlPath, var sigPath, var schemaPath, .. var checks]:
            Console.WriteLine(MchdInspection.Inspect(xmlPath, sigPath, schemaPath, checks));
            break;
        case ["inspect-cms-certificates", var cmsPath]:
            Console.WriteLine(CertificateInspection.InspectCms(File.ReadAllBytes(cmsPath)));
            break;
        case ["inspect-cms-certificates-at", var cmsPath, var verificationTime, .. var certificatePaths]:
        {
            var instant = DateTimeOffset.Parse(verificationTime, CultureInfo.InvariantCulture);
            int separator = Array.IndexOf(certificatePaths, "--intermediates");
            string[] trustRoots = separator < 0 ? certificatePaths : certificatePaths[..separator];
            string[] intermediates = separator < 0 ? [] : certificatePaths[(separator + 1)..];
            Console.WriteLine(CertificateInspection.InspectCmsAt(File.ReadAllBytes(cmsPath), instant, trustRoots, intermediates));
            break;
        }
        case ["inspect-document-timestamp", var stampedData, var tokenPath]:
            Console.WriteLine(CertificateInspection.InspectDocumentTimestamp(
                File.ReadAllBytes(stampedData), File.ReadAllBytes(tokenPath)));
            break;
        case ["verify-detached", var input, var signature]:
            WindowsCrypto.Verify(File.ReadAllBytes(input), File.ReadAllBytes(signature));
            Console.WriteLine("Windows verified detached CMS integrity.");
            break;
        case ["verify-signed-der", var der, var publicKey]:
            WindowsCrypto.VerifySignedDer(File.ReadAllBytes(der), File.ReadAllBytes(publicKey));
            break;
        default:
            Console.Error.WriteLine("Usage: probe | self-test [output.pdf] | sign-test-fixture THUMBPRINT output.pdf --confirm-test-key | sign-detached-test-gost INPUT THUMBPRINT OUTPUT --confirm-test-key | sign-detached-test-rsa INPUT OUTPUT | list-token-certificates | describe-test-gost THUMBPRINT | verify-detached INPUT SIGNATURE | inspect-cms-certificates SIGNATURE | inspect-mchd XML SIGNATURE SCHEMA [--representative-cert CER] [--power CODE]");
            return 2;
    }
    return 0;
}
catch (OperationCanceledException error)
{
    Console.Error.WriteLine(error.Message);
    return 3;
}
catch (SigningAuthenticationException error)
{
    Console.Error.WriteLine(error.Message);
    return 4;
}
catch (Exception error)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}

static void RunSelfTest(string? output)
{
    var fixture = PdfFixture.Prepare();
    if (!fixture.Bytes.AsSpan().StartsWith(PdfFixture.Create()))
        throw new InvalidOperationException("The original PDF revision was changed.");
    var cms = CreateSyntheticCms(fixture.SignedBytes());
    EnsureEmbeddedSignature(fixture, cms);
    fixture.Bytes[7] = (byte)'6';
    try
    {
        WindowsCrypto.Verify(fixture.SignedBytes(), cms);
        throw new InvalidOperationException("A modified signed byte was accepted.");
    }
    catch (CryptographicException)
    {
        fixture.Bytes[7] = (byte)'7';
    }
    if (output is not null)
        SaveNew(output, fixture.Bytes);
    Console.WriteLine("PASS: original revision preserved, embedded RSA CMS verified, altered content rejected.");
}

static byte[] CreateSyntheticCms(byte[] data, bool protectCertificate = false)
{
    using var rsa = RSA.Create(2048);
    var request = new CertificateRequest("CN=SignPDF Synthetic Test", rsa,
        HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
    var cms = new SignedCms(new ContentInfo(data), detached: true);
    var signer = new CmsSigner(cert) { IncludeOption = X509IncludeOption.EndCertOnly, DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1") };
    if (protectCertificate)
    {
        signer.SignedAttributes.Add(new AsnEncodedData(new Oid(WindowsCrypto.SigningCertificateV2Oid),
            WindowsCrypto.CertificateReference(cert.RawData)));
    }
    cms.ComputeSignature(signer);
    return cms.Encode();
}

static byte[] SignWithTestGostKey(byte[] data, string thumbprint, string output, bool protectCertificate = false)
{
    if (File.Exists(output))
        throw new IOException("Output file already exists.");
    return WithTestGostCertificate(thumbprint, certificate =>
    {
        if (DateTime.Now < certificate.NotBefore || DateTime.Now > certificate.NotAfter)
            throw new CryptographicException("The selected GOST certificate is outside its validity dates.");
        byte[] cms = WindowsCrypto.Sign(data, certificate, protectCertificate);
        WindowsCrypto.Verify(data, cms);
        return cms;
    });
}

static T WithTestGostCertificate<T>(string thumbprint, Func<X509Certificate2, T> action)
{
    using var certificate = TokenCertificates.Find(thumbprint);
    if (WindowsCrypto.GostHashOid(certificate.GetKeyAlgorithm()) is null)
        throw new CryptographicException("Expected a GOST 2012 certificate.");
    return action(certificate);
}
static void EnsureEmbeddedSignature(PreparedPdf fixture, byte[] cms)
{
    fixture.Embed(cms);
    var contents = Convert.FromHexString(
        Encoding.ASCII.GetString(fixture.Bytes.AsSpan(fixture.GapStart + 1, fixture.GapEnd - fixture.GapStart - 2)));
    var reader = new AsnReader(contents, AsnEncodingRules.BER);
    var embedded = reader.ReadEncodedValue().ToArray();
    if (!embedded.AsSpan().SequenceEqual(cms) || reader.HasData && contents.AsSpan(embedded.Length).ContainsAnyExcept((byte)0))
        throw new CryptographicException("Embedded CMS differs from generated CMS.");
    var ranges = Regex.Match(Encoding.ASCII.GetString(fixture.Bytes), @"/ByteRange \[(\d+) (\d+) (\d+) (\d+)\]");
    if (!ranges.Success || int.Parse(ranges.Groups[1].Value) != 0
        || int.Parse(ranges.Groups[2].Value) != fixture.GapStart
        || int.Parse(ranges.Groups[3].Value) != fixture.GapEnd
        || int.Parse(ranges.Groups[4].Value) != fixture.Bytes.Length - fixture.GapEnd)
        throw new CryptographicException("Invalid PDF ByteRange.");
    WindowsCrypto.Verify(fixture.SignedBytes(), embedded);
}

static void SaveNew(string output, byte[] bytes)
{
    using var file = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
    file.Write(bytes);
}
