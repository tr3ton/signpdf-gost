using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

internal static unsafe class WindowsCrypto
{
    private const uint Encoding = 0x00010001;
    internal const string SigningCertificateV2Oid = "1.2.840.113549.1.9.16.2.47";
    internal const string Gost256Digest = "1.2.643.7.1.1.2.2";
    internal const string Gost512Digest = "1.2.643.7.1.1.2.3";
    private const string Sha256Digest = "2.16.840.1.101.3.4.2.1";
    private const string Gost256Provider = "Crypto-Pro GOST R 34.10-2012 Cryptographic Service Provider";
    private const string Gost512Provider = "Crypto-Pro GOST R 34.10-2012 Strong Cryptographic Service Provider";

    [StructLayout(LayoutKind.Sequential)]
    private struct AuthenticatedAttribute { public nint Oid; public uint Count; public nint Values; }

    [StructLayout(LayoutKind.Sequential)]
    private struct Blob { public uint Size; public nint Data; }

    [StructLayout(LayoutKind.Sequential)]
    private struct Algorithm { public nint Oid; public Blob Parameters; }

    [StructLayout(LayoutKind.Sequential)]
    private struct SignParameters
    {
        public uint Size, Encoding;
        public nint Certificate;
        public Algorithm Hash;
        public nint HashAux;
        public uint CertCount;
        public nint Certificates;
        public uint CrlCount;
        public nint Crls;
        public uint AuthCount;
        public nint Auth;
        public uint UnauthCount;
        public nint Unauth;
        public uint Flags, InnerContent;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct VerifyParameters
    {
        public uint Size, Encoding;
        public nint Provider, GetSigner, Context;
    }

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptSignMessage(ref SignParameters parameters, bool detached,
        uint count, byte** parts, uint* lengths, byte* output, ref uint outputLength);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptVerifyDetachedMessageSignature(ref VerifyParameters parameters,
        uint signerIndex, byte* cms, uint cmsLength, uint count, byte** parts,
        uint* lengths, nint signerCertificate);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern int CryptGetMessageSignerCount(uint encoding, byte* cms, uint cmsLength);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptDecodeObjectEx(uint encoding, nint structureType, byte[] encoded,
        uint length, uint flags, nint parameters, out nint decoded, ref uint decodedLength);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptVerifyCertificateSignature(nint provider, uint encoding,
        byte[] encoded, uint length, nint issuerPublicKey);

    [DllImport("kernel32.dll")]
    private static extern nint LocalFree(nint memory);

    internal static void VerifySignedDer(byte[] encoded, byte[] issuerPublicKey)
    {
        const uint X509Encoding = 1;
        const int X509PublicKeyInfo = 8;
        const uint DecodeAllocate = 0x8000;
        uint keyLength = 0;
        if (!CryptDecodeObjectEx(X509Encoding, X509PublicKeyInfo, issuerPublicKey, (uint)issuerPublicKey.Length,
                DecodeAllocate, 0, out nint key, ref keyLength))
            throw LastError("CryptDecodeObjectEx");
        try
        {
            if (!CryptVerifyCertificateSignature(0, X509Encoding, encoded, (uint)encoded.Length, key))
                throw LastError("CryptVerifyCertificateSignature");
        }
        finally
        {
            LocalFree(key);
        }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptAcquireContext(out nint provider, string? container,
        string providerName, uint providerType, uint flags);

    [DllImport("advapi32.dll")]
    private static extern bool CryptReleaseContext(nint provider, uint flags);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CryptCreateHash(nint provider, uint algorithm, nint key, uint flags, out nint hash);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CryptHashData(nint hash, byte[] input, uint length, uint flags);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CryptGetHashParam(nint hash, uint parameter, byte[] value, ref uint length, uint flags);
    [DllImport("advapi32.dll")]
    private static extern bool CryptDestroyHash(nint hash);

    internal static void Probe()
    {
        ProbeProvider(Gost256Provider, 80);
        ProbeProvider(Gost512Provider, 81);
    }

    private static void ProbeProvider(string name, uint type)
    {
        const uint verifyContext = 0xF0000000;
        if (!CryptAcquireContext(out nint provider, null, name, type, verifyContext))
            throw LastError($"CryptAcquireContext (provider type {type})");
        CryptReleaseContext(provider, 0);
        Console.WriteLine($"CryptoPro CSP provider type {type}: context opened without a key container.");
    }

    internal static string? GostHashOid(string? publicKeyOid) => publicKeyOid switch
    {
        "1.2.643.7.1.1.1.1" => Gost256Digest,
        "1.2.643.7.1.1.1.2" => Gost512Digest,
        _ => null
    };

    internal static byte[] GostHashData(byte[] data, string digestOid)
    {
        (string providerName, uint type, uint algorithm, uint length) = digestOid switch
        {
            Gost256Digest => (Gost256Provider, 80u, 0x8021u, 32u),
            Gost512Digest => (Gost512Provider, 81u, 0x8022u, 64u),
            _ => throw new ArgumentException("Expected a GOST 2012 digest OID.")
        };
        const uint verifyContext = 0xF0000000;
        if (!CryptAcquireContext(out nint provider, null, providerName, type, verifyContext))
            throw LastError("CryptAcquireContext (hash)");
        try
        {
            if (!CryptCreateHash(provider, algorithm, 0, 0, out nint hash))
                throw LastError("CryptCreateHash");
            try
            {
                if (!CryptHashData(hash, data, (uint)data.Length, 0))
                    throw LastError("CryptHashData");
                byte[] digest = new byte[length];
                if (!CryptGetHashParam(hash, 2, digest, ref length, 0))
                    throw LastError("CryptGetHashParam");
                if (length != digest.Length)
                    throw new CryptographicException("Unexpected GOST digest size.");
                return digest;
            }
            finally
            {
                CryptDestroyHash(hash);
            }
        }
        finally
        {
            CryptReleaseContext(provider, 0);
        }
    }

    internal static byte[] CertificateReference(byte[] certificate, string digestOid = Sha256Digest)
    {
        byte[] digest = digestOid == Sha256Digest
            ? SHA256.HashData(certificate) : GostHashData(certificate, digestOid);
        var attribute = new AsnWriter(AsnEncodingRules.DER);
        using (attribute.PushSequence())
        using (attribute.PushSequence())
        using (attribute.PushSequence())
        {
            if (digestOid != Sha256Digest)
            {
                using (attribute.PushSequence())
                    attribute.WriteObjectIdentifier(digestOid);
            }
            attribute.WriteOctetString(digest);
        }
        return attribute.Encode();
    }
    internal static byte[] Sign(byte[] data, X509Certificate2 certificate, bool protectCertificate = false)
    {
        string oid = GostHashOid(certificate.PublicKey.Oid.Value)
            ?? throw new CryptographicException("Expected a GOST 2012 certificate.");
        byte[] reference = protectCertificate ? CertificateReference(certificate.RawData, oid) : [];
        nint oidPointer = Marshal.StringToHGlobalAnsi(oid);
        nint attributeOid = 0;
        try
        {
            nint certificateContext = certificate.Handle;
            var parameters = new SignParameters
            {
                Size = (uint)sizeof(SignParameters),
                Encoding = Encoding,
                Certificate = certificateContext,
                Hash = new Algorithm { Oid = oidPointer },
                CertCount = 1,
                Certificates = (nint)(&certificateContext)
            };

            byte[] cms = new byte[PdfFixture.CmsCapacity];
            uint cmsLength = (uint)cms.Length;
            uint dataLength = (uint)data.Length;
            attributeOid = protectCertificate ? Marshal.StringToHGlobalAnsi(SigningCertificateV2Oid) : 0;
            fixed (byte* content = data, output = cms, referenceData = reference)
            {
                var blob = new Blob { Size = (uint)reference.Length, Data = (nint)referenceData };
                var attribute = new AuthenticatedAttribute { Oid = attributeOid, Count = 1, Values = (nint)(&blob) };
                if (protectCertificate)
                {
                    parameters.AuthCount = 1;
                    parameters.Auth = (nint)(&attribute);
                }
                byte* part = content;
                if (!CryptSignMessage(ref parameters, true, 1, &part, &dataLength, output, ref cmsLength))
                    throw LastError("CryptSignMessage");
            }
            return cms.AsSpan(0, checked((int)cmsLength)).ToArray();
        }
        finally
        {
            Marshal.FreeHGlobal(oidPointer);
            Marshal.FreeHGlobal(attributeOid);
            GC.KeepAlive(certificate);
        }
    }

    internal static void Verify(byte[] data, byte[] cms)
    {
        var reader = new AsnReader(cms, AsnEncodingRules.BER);
        var contentInfo = reader.ReadSequence();
        var explicitContent = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
        if (contentInfo.ReadObjectIdentifier() != "1.2.840.113549.1.7.2")
            throw new CryptographicException("Expected CMS SignedData.");
        var wrapper = contentInfo.ReadSequence(explicitContent);
        var signedData = wrapper.ReadSequence();
        reader.ThrowIfNotEmpty();
        contentInfo.ThrowIfNotEmpty();
        wrapper.ThrowIfNotEmpty();
        signedData.ReadInteger();
        signedData.ReadSetOf(skipSortOrderValidation: true);
        var encapsulated = signedData.ReadSequence();
        if (encapsulated.ReadObjectIdentifier() != "1.2.840.113549.1.7.1" || encapsulated.HasData)
            throw new CryptographicException("Expected detached CMS data.");

        var parameters = new VerifyParameters { Size = (uint)sizeof(VerifyParameters), Encoding = Encoding };
        uint length = (uint)data.Length;
        fixed (byte* content = data, signature = cms)
        {
            byte* part = content;
            int count = CryptGetMessageSignerCount(Encoding, signature, (uint)cms.Length);
            if (count < 0)
                throw LastError("CryptGetMessageSignerCount");
            if (count == 0)
                throw new CryptographicException("CMS does not contain any signers.");
            for (uint index = 0; index < count; index++)
            {
                if (!CryptVerifyDetachedMessageSignature(ref parameters, index, signature, (uint)cms.Length,
                        1, &part, &length, 0))
                    throw LastError("CryptVerifyDetachedMessageSignature");
            }
        }
    }

    private static Exception LastError(string operation)
    {
        int error = Marshal.GetLastPInvokeError();
        if (operation == nameof(CryptSignMessage) &&
            error is 1223 or unchecked((int)0x800704C7) or unchecked((int)0x8010006E))
            return new OperationCanceledException($"Signing cancelled by the operator (0x{error:X8}).");
        if (operation == nameof(CryptSignMessage) &&
            error is unchecked((int)0x8010006B) or unchecked((int)0x8010006C) or unchecked((int)0x8010006F))
            return new SigningAuthenticationException(error);
        string diagnostic = operation == nameof(CryptSignMessage) && error == 1627
            ? " Check the CryptoPro CSP license and access to the selected key."
            : "";
        return new CryptographicException($"{operation} failed (0x{error:X8}).{diagnostic}");
    }
}

internal sealed class SigningAuthenticationException(int error) : Exception(error switch
{
    unchecked((int)0x8010006B) => "The provider rejected the PIN (0x8010006B).",
    unchecked((int)0x8010006C) => "The PIN is blocked (0x8010006C).",
    _ => "The provider did not receive a PIN (0x8010006F)."
});
