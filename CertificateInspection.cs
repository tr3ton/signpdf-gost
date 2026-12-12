using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

internal static class CertificateInspection
{
    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptVerifyTimeStampSignature(byte[] token, uint tokenSize,
        byte[] data, uint dataSize, nint additionalStore, out nint context, out nint signer, nint store);

    [DllImport("crypt32.dll")]
    private static extern void CryptMemFree(nint memory);

    [DllImport("crypt32.dll")]
    private static extern bool CertFreeCertificateContext(nint certificate);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower
    };

    internal static string InspectCms(byte[] encoded)
    {
        var cms = new SignedCms();
        cms.Decode(encoded);
        using var rootStore = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        rootStore.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var roots = rootStore.Certificates;
        var extra = cms.Certificates;
        try
        {
            var now = DateTimeOffset.UtcNow;
            return SerializeSigners(cms, extra, roots, now);
        }
        finally
        {
            foreach (var cert in roots)
                cert.Dispose();
            foreach (var cert in extra)
                cert.Dispose();
        }
    }

    internal static string InspectCmsAt(byte[] encoded, DateTimeOffset time,
        IEnumerable<string> rootPaths, IEnumerable<string> intermediatePaths)
    {
        var cms = new SignedCms();
        cms.Decode(encoded);
        var roots = new X509Certificate2Collection();
        var extra = cms.Certificates;
        try
        {
            foreach (var path in rootPaths)
                roots.Add(X509CertificateLoader.LoadCertificateFromFile(path));
            if (roots.Count == 0)
                throw new ArgumentException("At least one explicit trust root is required.");
            foreach (var path in intermediatePaths)
                extra.Add(X509CertificateLoader.LoadCertificateFromFile(path));
            return SerializeSigners(cms, extra, roots, time);
        }
        finally
        {
            foreach (var certificate in roots)
                certificate.Dispose();
            foreach (var certificate in extra)
                certificate.Dispose();
        }
    }

    private static string SerializeSigners(SignedCms cms, X509Certificate2Collection extra,
        X509Certificate2Collection roots, DateTimeOffset time) =>
        JsonSerializer.Serialize(cms.SignerInfos.Cast<SignerInfo>().Select(signer =>
            InspectSigner(signer, extra, roots, time)).ToArray(), JsonOptions);

    private static SignerReport InspectSigner(SignerInfo signer, X509Certificate2Collection extra,
        X509Certificate2Collection roots, DateTimeOffset now)
    {
        using var certificate = signer.Certificate;
        var timestamps = signer.UnsignedAttributes.Cast<CryptographicAttributeObject>()
            .Where(attribute => attribute.Oid.Value == "1.2.840.113549.1.9.16.2.14")
            .SelectMany(attribute => attribute.Values.Cast<AsnEncodedData>())
            .Select(value => InspectTimestamp(value.RawData, signer.GetSignature(), extra, roots, now)).ToArray();
        if (certificate is null)
            return new SignerReport(null, null, null, null, null, null, null, "unavailable", [], [],
                timestamps, "certificate_missing");
        try
        {
            DateTimeOffset notBefore = certificate.NotBefore.ToUniversalTime();
            DateTimeOffset notAfter = certificate.NotAfter.ToUniversalTime();
            var chain = InspectChain(certificate, extra, roots, now, timestamp: false);
            return new SignerReport(certificate.Subject, certificate.Issuer, certificate.SerialNumber,
                notBefore, notAfter, now >= notBefore && now <= notAfter, chain.Trusted, chain.Revocation,
                chain.Flags, chain.Subjects, timestamps, null);
        }
        catch (CryptographicException error)
        {
            return new SignerReport(certificate.Subject, certificate.Issuer, certificate.SerialNumber,
                certificate.NotBefore.ToUniversalTime(), certificate.NotAfter.ToUniversalTime(),
                null, null, "unavailable", [], [], timestamps, $"0x{error.HResult:X8}");
        }
    }

    private static ChainReport InspectChain(X509Certificate2 certificate, X509Certificate2Collection extra,
        X509Certificate2Collection roots, DateTimeOffset time, bool timestamp)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(roots);
        chain.ChainPolicy.ExtraStore.AddRange(extra);
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationTime = time.UtcDateTime;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.Offline;
        if (timestamp)
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.8"));
        bool valid = chain.Build(certificate);

        var statuses = chain.ChainStatus.Select(status => status.Status).ToArray();
        var combined = statuses.Aggregate(X509ChainStatusFlags.NoError, (left, right) => left | right);
        const X509ChainStatusFlags revocationFlags = X509ChainStatusFlags.Revoked |
            X509ChainStatusFlags.OfflineRevocation | X509ChainStatusFlags.RevocationStatusUnknown;
        bool revoked = (combined & X509ChainStatusFlags.Revoked) != 0;
        bool chainTrusted = valid || (combined != 0 && (combined & ~revocationFlags) == 0);
        string revocation = revoked ? "revoked" :
            valid && chain.ChainElements.Count > 1 ? "good_cached" : "unavailable";
        return new ChainReport(chainTrusted, revocation, statuses.Select(status => status.ToString()).ToArray(),
            chain.ChainElements.Cast<X509ChainElement>().Select(element => element.Certificate.Subject).ToArray());
    }

    internal static string InspectDocumentTimestamp(byte[] data, byte[] encoded)
    {
        using var rootStore = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        rootStore.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var roots = rootStore.Certificates;
        try
        {
            return JsonSerializer.Serialize(InspectTimestamp(encoded, data, [], roots, DateTimeOffset.UtcNow),
                JsonOptions);
        }
        finally
        {
            foreach (var cert in roots)
                cert.Dispose();
        }
    }

    private static TimestampReport InspectTimestamp(byte[] bytes, byte[] stampedData, X509Certificate2Collection extra,
        X509Certificate2Collection roots, DateTimeOffset now)
    {
        try
        {
            if (!Rfc3161TimestampToken.TryDecode(bytes, out var token, out int consumed) || consumed != bytes.Length)
                return InspectGostTimestamp(bytes, stampedData, extra, roots, now);
            DateTimeOffset time = token.TokenInfo.Timestamp;
            if (time > now)
                return new TimestampReport(time, null, "future", null, "unavailable");
            var imprintAlgorithm = token.TokenInfo.HashAlgorithmId;
            X509Certificate2? tsa;
            bool verified = imprintAlgorithm.Value is WindowsCrypto.Gost256Digest or WindowsCrypto.Gost512Digest
                ? token.VerifySignatureForHash(WindowsCrypto.GostHashData(stampedData,
                    imprintAlgorithm.Value), imprintAlgorithm, out tsa, extra)
                : token.VerifySignatureForData(stampedData, out tsa, extra);
            if (!verified || tsa is null)
                return new TimestampReport(time, null, "unverified", null, "unavailable");
            using (tsa)
            {
                var tokenCertificates = token.AsSignedCms().Certificates;
                var certificates = new X509Certificate2Collection(tokenCertificates);
                try
                {
                    certificates.AddRange(extra);
                    var chain = InspectChain(tsa, certificates, roots, time, timestamp: true);
                    return new TimestampReport(time, tsa.Subject, "verified", chain.Trusted, chain.Revocation,
                        Convert.ToHexString(SHA256.HashData(tsa.RawData)));
                }
                finally
                {
                    foreach (var certificate in tokenCertificates)
                        certificate.Dispose();
                }
            }
        }
        catch (Exception error) when (error is CryptographicException or NotSupportedException or AsnContentException)
        {
            return new TimestampReport(null, null, "unavailable", null, "unavailable");
        }
    }

    private static TimestampReport InspectGostTimestamp(byte[] bytes, byte[] stampedData,
        X509Certificate2Collection extra, X509Certificate2Collection roots, DateTimeOffset now)
    {
        var envelope = new AsnReader(bytes, AsnEncodingRules.BER);
        envelope.ReadEncodedValue();
        envelope.ThrowIfNotEmpty();
        var cms = new SignedCms();
        cms.Decode(bytes);
        if (cms.ContentInfo.ContentType.Value != "1.2.840.113549.1.9.16.1.4" || cms.SignerInfos.Count != 1
            || cms.SignerInfos[0].DigestAlgorithm.Value is not (WindowsCrypto.Gost256Digest or WindowsCrypto.Gost512Digest)
            || !Rfc3161TimestampTokenInfo.TryDecode(cms.ContentInfo.Content, out var info, out int consumed)
            || consumed != cms.ContentInfo.Content.Length || info.Version != 1)
            return new TimestampReport(null, null, "malformed", null, "unavailable");
        DateTimeOffset time = info.Timestamp;
        if (time > now)
            return new TimestampReport(time, null, "future", null, "unavailable");
        if (stampedData.Length == 0)
            return new TimestampReport(time, null, "unverified", null, "unavailable");

        bool verified = CryptVerifyTimeStampSignature(bytes, (uint)bytes.Length, stampedData,
            (uint)stampedData.Length, 0, out nint context, out nint signer, 0);
        try
        {
            if (!verified || signer == 0)
                return new TimestampReport(time, null, "unverified", null, "unavailable");
            using var tsa = new X509Certificate2(signer);
            var purpose = tsa.Extensions.OfType<X509EnhancedKeyUsageExtension>().ToArray();
            if (purpose.Length != 1 || !purpose[0].Critical || purpose[0].EnhancedKeyUsages.Count != 1
                || purpose[0].EnhancedKeyUsages[0].Value != "1.3.6.1.5.5.7.3.8"
                || time.UtcDateTime < tsa.NotBefore.ToUniversalTime() || time.UtcDateTime > tsa.NotAfter.ToUniversalTime()
                || !TimestampCertificateMatches(cms.SignerInfos[0], tsa))
                return new TimestampReport(time, null, "unverified", null, "unavailable");
            var tokenCertificates = cms.Certificates;
            try
            {
                var certificates = new X509Certificate2Collection(tokenCertificates);
                certificates.AddRange(extra);
                var chain = InspectChain(tsa, certificates, roots, time, timestamp: true);
                return new TimestampReport(time, tsa.Subject, "verified", chain.Trusted, chain.Revocation,
                    Convert.ToHexString(SHA256.HashData(tsa.RawData)));
            }
            finally
            {
                foreach (var certificate in tokenCertificates)
                    certificate.Dispose();
            }
        }
        finally
        {
            if (signer != 0)
                CertFreeCertificateContext(signer);
            if (context != 0)
                CryptMemFree(context);
        }
    }

    private static bool TimestampCertificateMatches(SignerInfo signer, X509Certificate2 certificate)
    {
        var attributes = signer.SignedAttributes.Cast<CryptographicAttributeObject>()
            .Where(attribute => attribute.Oid.Value == WindowsCrypto.SigningCertificateV2Oid)
            .ToArray();
        if (attributes.Length != 1 || attributes[0].Values.Count != 1)
            return false;
        var encoded = new AsnReader(attributes[0].Values[0].RawData, AsnEncodingRules.DER);
        var binding = encoded.ReadSequence();
        encoded.ThrowIfNotEmpty();
        var certId = binding.ReadSequence().ReadSequence();
        string algorithm = "2.16.840.1.101.3.4.2.1";
        if (certId.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            var identifier = certId.ReadSequence();
            algorithm = identifier.ReadObjectIdentifier();
            if (identifier.HasData)
                identifier.ReadNull();
            identifier.ThrowIfNotEmpty();
        }
        byte[] expected = algorithm switch
        {
            "2.16.840.1.101.3.4.2.1" => SHA256.HashData(certificate.RawData),
            WindowsCrypto.Gost256Digest or WindowsCrypto.Gost512Digest =>
                WindowsCrypto.GostHashData(certificate.RawData, algorithm),
            _ => []
        };
        if (expected.Length == 0 || !CryptographicOperations.FixedTimeEquals(certId.ReadOctetString(), expected))
            return false;
        if (certId.HasData)
        {
            var issuerSerial = certId.ReadSequence();
            var issuer = issuerSerial.ReadSequence();
            var directoryName = issuer.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 4));
            if (!directoryName.ReadEncodedValue().Span.SequenceEqual(certificate.IssuerName.RawData))
                return false;
            directoryName.ThrowIfNotEmpty();
            issuer.ThrowIfNotEmpty();
            var serial = new System.Numerics.BigInteger(certificate.GetSerialNumber(), isUnsigned: true);
            if (issuerSerial.ReadInteger() != serial)
                return false;
            issuerSerial.ThrowIfNotEmpty();
        }
        certId.ThrowIfNotEmpty();
        return true;
    }

    private sealed record ChainReport(bool Trusted, string Revocation, string[] Flags, string[] Subjects);
    private sealed record TimestampReport(DateTimeOffset? Time, string? Authority,
        string Signature, bool? ChainTrusted, string Revocation, string? CertificateSha256 = null);
    private sealed record SignerReport(
        string? Subject,
        string? Issuer,
        string? SerialNumber,
        DateTimeOffset? NotBefore,
        DateTimeOffset? NotAfter,
        bool? CurrentlyValid,
        bool? ChainTrusted,
        string Revocation,
        string[] ChainFlags,
        string[] Chain,
        TimestampReport[] Timestamps,
        string? Error);
}
