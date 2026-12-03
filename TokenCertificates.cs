using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

internal static class TokenCertificates
{
    private const uint Silent = 0x40;
    private const uint CertificateKeyParameter = 26;
    private const uint KeyProviderInfoProperty = 2;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct KeyProviderInfo
    {
        public string Container;
        public string Provider;
        public uint Type;
        public uint Flags;
        public uint ParameterCount;
        public nint Parameters;
        public uint KeySpec;
    }

    private static readonly (uint Type, string Name, string PublicOid)[] Providers =
    [
        (80, "Crypto-Pro GOST R 34.10-2012 Cryptographic Service Provider", "1.2.643.7.1.1.1.1"),
        (81, "Crypto-Pro GOST R 34.10-2012 Strong Cryptographic Service Provider", "1.2.643.7.1.1.1.2")
    ];

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptAcquireContext(out nint context, string container, string provider, uint type, uint flags);
    [DllImport("advapi32.dll")]
    private static extern bool CryptReleaseContext(nint context, uint flags);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CryptGetUserKey(nint context, uint spec, out nint key);
    [DllImport("advapi32.dll")]
    private static extern bool CryptDestroyKey(nint key);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CryptGetKeyParam(nint key, uint parameter, byte[]? value, ref uint length, uint flags);
    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CertSetCertificateContextProperty(nint cert, uint property, uint flags, ref KeyProviderInfo value);

    internal static X509Certificate2 Find(string thumbprint)
    {
        if (!Regex.IsMatch(thumbprint, "\\A[0-9a-fA-F]{40}\\z"))
            throw new ArgumentException("Expected a 40-character test certificate thumbprint.");
        {
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            var matches = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
            if (matches.Count == 1 && matches[0].HasPrivateKey)
                return matches[0];
            foreach (var cert in matches)
                cert.Dispose();
        }

        foreach (var entry in Enumerate())
        {
            var cert = X509CertificateLoader.LoadCertificate(entry.Der);
            if (cert.Thumbprint.Equals(thumbprint, StringComparison.OrdinalIgnoreCase))
            {
                var info = new KeyProviderInfo
                {
                    Container = entry.Container, Provider = entry.Provider, Type = entry.Type, KeySpec = entry.Spec
                };
                if (CertSetCertificateContextProperty(cert.Handle, KeyProviderInfoProperty, 0, ref info))
                    return cert;
                int error = Marshal.GetLastPInvokeError();
                cert.Dispose();
                throw new CryptographicException($"Cannot link the in-memory token certificate (0x{error:X8}).");
            }
            cert.Dispose();
        }
        throw new CryptographicException("The selected GOST 2012 certificate was not found in CurrentUser/My or on the token.");
    }

    internal static IEnumerable<X509Certificate2> PublicCertificates() => Enumerate()
        .Select(entry => X509CertificateLoader.LoadCertificate(entry.Der));

    private static IEnumerable<TokenEntry> Enumerate()
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var provider in Providers)
        foreach (string container in EnumerateContainers(provider.Type))
        {
            if (!CryptAcquireContext(out nint context, container, provider.Name, provider.Type, Silent))
                continue;
            try
            {
                foreach (uint spec in new uint[] { 1, 2 })
                {
                    if (!CryptGetUserKey(context, spec, out nint key))
                        continue;
                    byte[]? der = null;
                    try
                    {
                        uint length = 0;
                        if (CryptGetKeyParam(key, CertificateKeyParameter, null, ref length, 0)
                            && length is > 0 and <= 65536)
                        {
                            der = new byte[length];
                            if (!CryptGetKeyParam(key, CertificateKeyParameter, der, ref length, 0))
                                der = null;
                            else if (der.Length != length)
                                Array.Resize(ref der, checked((int)length));
                        }
                    }
                    finally
                    {
                        CryptDestroyKey(key);
                    }
                    if (der is null)
                        continue;
                    using var cert = X509CertificateLoader.LoadCertificate(der);
                    if (cert.GetKeyAlgorithm() == provider.PublicOid && seen.Add(cert.Thumbprint))
                        yield return new TokenEntry(der, container, provider.Type, provider.Name, spec);
                }
            }
            finally
            {
                CryptReleaseContext(context, 0);
            }
        }
    }

    private static string[] EnumerateContainers(uint type)
    {
        string executable = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "Crypto Pro", "CSP", "csptest.exe");
        if (!File.Exists(executable))
            return [];
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        var config = new ProcessStartInfo(executable)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage)
        };
        foreach (string part in new[] { "-keyset", "-enum_cont", "-verifycontext", "-fqcn", "-silent",
                     "-provtype", type.ToString(CultureInfo.InvariantCulture) })
            config.ArgumentList.Add(part);
        using var process = Process.Start(config) ?? throw new InvalidOperationException("Could not start CryptoPro token discovery.");
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(10000))
        {
            process.Kill();
            throw new TimeoutException("CryptoPro token discovery timed out.");
        }
        Task.WhenAll(stdout, stderr).GetAwaiter().GetResult();
        if (process.ExitCode != 0)
            return [];
        return stdout.Result.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.Trim())
            .Where(line => line.StartsWith(@"\\.\", StringComparison.Ordinal))
            .Where(line => Regex.IsMatch(line.Split('\\', 5)[3], "rutoken|aktiv|рутокен|jacarta|aladdin|джакарта", RegexOptions.IgnoreCase))
            .Distinct(StringComparer.Ordinal).ToArray();
    }

    private sealed record TokenEntry(byte[] Der, string Container, uint Type, string Provider, uint Spec);
}
