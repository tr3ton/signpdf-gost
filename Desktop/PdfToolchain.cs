using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows;

namespace SignPdfGost.Desktop;

internal sealed record PdfToolchain(string Python, string Workbench, string Dotnet, string Assembly)
{
    internal static PdfToolchain Discover()
    {
        for (var folder = new DirectoryInfo(AppContext.BaseDirectory); folder is not null; folder = folder.Parent)
        {
            string workbench = Path.Combine(folder.FullName, "tools", "pdf_workbench.py");
            if (!File.Exists(workbench))
                continue;
            string portablePython = Path.Combine(folder.FullName, "python", "python.exe");
            string portableAssembly = Path.Combine(folder.FullName, "backend", "SignPdfGost.exe");
            if (File.Exists(portablePython) && File.Exists(portableAssembly))
                return new PdfToolchain(portablePython, workbench, "dotnet", portableAssembly);
            string python = Path.Combine(folder.FullName, ".venv", "Scripts", "python.exe");
            string dotnet = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "SignPdfGost", "sdk", "dotnet.exe");
            string assembly = Path.Combine(folder.FullName, "bin", "Release", "net10.0", "SignPdfGost.dll");
            if (!File.Exists(assembly))
                assembly = Path.Combine(folder.FullName, "bin", "Debug", "net10.0", "SignPdfGost.dll");
            if (!File.Exists(python) || !File.Exists(assembly))
                break;
            return new PdfToolchain(python, workbench, File.Exists(dotnet) ? dotnet : "dotnet", assembly);
        }
        throw new InvalidOperationException("Модуль тестового подписания недоступен. Проверьте установку компонентов проекта.");
    }

    internal async Task SignTestCopyAsync(string input, string output, string hash, uint page, Rect placement,
        StampProfile profile, string? thumbprint, bool pades, string? existingField = null)
    {
        var arguments = new List<string>
        {
            Workbench, thumbprint is null ? "sign-test-rsa" : "sign-test-gost", input, output,
            $"--field={existingField ?? $"Test-{Guid.NewGuid():N}"}",
            "--expected-sha256", hash,
            "--dotnet", Dotnet, "--assembly", Assembly, "--stamp-profile", "-"
        };
        if (existingField is null)
            arguments.AddRange(PlacementArguments(page, placement));
        else
            arguments.Add("--existing");
        if (thumbprint is not null)
            arguments.AddRange(["--test-thumbprint", thumbprint, "--confirm-test-key"]);
        if (pades)
            arguments.Add("--pades-b-b");
        await RunAsync([.. arguments], JsonSerializer.Serialize(profile));
    }

    internal async Task<string[]> ListEmptyFieldsAsync(string input, string hash)
    {
        string json = await RunAsync([Workbench, "list-empty-fields", input, "--expected-sha256", hash]);
        return JsonSerializer.Deserialize<string[]>(json) ?? [];
    }

    internal async Task<byte[]> PreviewAsync(string input, string hash, uint page, Rect placement,
        StampProfile profile, string? thumbprint)
    {
        var arguments = new List<string>
        {
            Workbench, "stamp-preview", input, "--expected-sha256", hash,
            "--dotnet", Dotnet, "--assembly", Assembly, "--stamp-profile", "-"
        };
        arguments.AddRange(PlacementArguments(page, placement));
        if (thumbprint is not null)
            arguments.AddRange(["--test-thumbprint", thumbprint]);
        string json = await RunAsync([.. arguments], JsonSerializer.Serialize(profile));
        return Convert.FromBase64String(JsonSerializer.Deserialize<string>(json)
            ?? throw new InvalidDataException("Пустой ответ редактора отметки."));
    }

    private static string[] PlacementArguments(uint page, Rect placement) =>
    [
        "--page", page.ToString(CultureInfo.InvariantCulture), "--viewport-box",
        placement.X.ToString("R", CultureInfo.InvariantCulture),
        placement.Y.ToString("R", CultureInfo.InvariantCulture),
        placement.Width.ToString("R", CultureInfo.InvariantCulture),
        placement.Height.ToString("R", CultureInfo.InvariantCulture)
    ];
    internal async Task<TokenCertificate[]> ListTokensAsync()
    {
        string json = await RunAsync([Workbench, "list-token-certificates", "--dotnet", Dotnet, "--assembly", Assembly]);
        return JsonSerializer.Deserialize<TokenCertificate[]>(json) ?? [];
    }
    internal async Task<SignatureInfo[]> InspectAsync(string input, string hash)
    {
        string json = await RunAsync(
        [
            Workbench, "inspect", input, "--certificates", "--expected-sha256", hash, "--dotnet", Dotnet, "--assembly", Assembly
        ]);
        return JsonSerializer.Deserialize<SignatureInfo[]>(json) ?? [];
    }

    internal async Task PlanBatchAsync(IEnumerable<string> inputs, string destination, string manifest,
        bool recursive, StampProfile profile)
    {
        var arguments = new List<string>
        {
            Path.Combine(Path.GetDirectoryName(Workbench)!, "pdf_batch.py"), "plan",
            "--destination", destination, "--manifest", manifest,
            "--viewport-box", "0.10", "0.78", "0.55", "0.12", "--stamp-profile", "-"
        };
        if (!recursive)
            arguments.Add("--flat");
        arguments.Add("--");
        arguments.AddRange(inputs);
        await RunAsync([.. arguments], JsonSerializer.Serialize(profile));
    }

    internal async Task RunBatchAsync(string manifest, string report, string cancel, string? testThumbprint)
    {
        var arguments = new List<string>
        {
            Path.Combine(Path.GetDirectoryName(Workbench)!, "pdf_batch.py"),
            "run", manifest, "--report", report, "--cancel-file", cancel,
            "--dotnet", Dotnet, "--assembly", Assembly, "--confirm-queue"
        };
        if (testThumbprint is not null)
            arguments.AddRange(["--test-thumbprint", testThumbprint, "--confirm-test-key"]);
        await RunAsync([.. arguments], acceptedExitCode: 1);
    }
    internal async Task<string> ExportMchdAsync(string pdf, string hash, string xml, string signature, string schema,
        string output, string field, string power)
    {
        var arguments = new List<string>
        {
            Path.Combine(Path.GetDirectoryName(Workbench)!, "mchd_bundle.py"),
            pdf, xml, signature, schema, output, "--expected-sha256", hash, "--dotnet", Dotnet, "--assembly", Assembly
        };
        if (field.Length > 0) { arguments.Add("--field"); arguments.Add(field); }
        if (power.Length > 0) { arguments.Add("--power"); arguments.Add(power); }
        return await RunAsync([.. arguments]);
    }

    internal Task<string> InspectArchiveAsync(string pdf, string hash, IEnumerable<string> roots)
    {
        var arguments = new List<string>
        {
            Path.Combine(Path.GetDirectoryName(Workbench)!, "pades_lta.py"), pdf,
            "--expected-sha256", hash, "--dotnet", Dotnet, "--assembly", Assembly
        };
        foreach (string root in roots)
            arguments.AddRange(["--trust-root", root]);
        return RunAsync([.. arguments]);
    }
    internal static string UpdateConfig => Path.Combine(AppContext.BaseDirectory, "update-config.json");
    internal static string UpdateRoot => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SignPdfGost", "releases");

    internal async Task<ReleaseInfo?> UpdateAsync(string command, string channel, string? expectedVersion = null)
    {
        if (!File.Exists(UpdateConfig))
            throw new InvalidOperationException("Для этой сборки не настроен подписанный канал обновлений.");
        string current = typeof(PdfToolchain).Assembly
            .GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>()
            .First().InformationalVersion.Split('+')[0];
        var arguments = new List<string>
        {
            Path.Combine(Path.GetDirectoryName(Workbench)!, "release_update.py"), command,
            "--config", UpdateConfig, "--root", UpdateRoot, "--current", current,
            "--running", Path.Combine(AppContext.BaseDirectory, "SignPdfGost.Desktop.exe"),
            "--channel", channel
        };
        if (expectedVersion is not null)
        {
            arguments.Add("--expected-version");
            arguments.Add(expectedVersion);
        }
        return JsonSerializer.Deserialize<ReleaseInfo>(await RunAsync([.. arguments]));
    }
    private async Task<string> RunAsync(string[] arguments, string? standardInput = null, int acceptedExitCode = 0)
    {
        var config = new ProcessStartInfo(Python)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = standardInput is not null
        };
        config.Environment["PYTHONUTF8"] = "1";
        config.ArgumentList.Add("-B");
        foreach (string part in arguments)
            config.ArgumentList.Add(part);
        using var process = Process.Start(config) ?? throw new InvalidOperationException("Модуль подписи не запустился.");
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        if (standardInput is not null)
        {
            await process.StandardInput.WriteAsync(standardInput);
            process.StandardInput.Close();
        }
        await Task.WhenAll(process.WaitForExitAsync(), stdout, stderr);
        if (process.ExitCode == 3 && arguments.Length > 1 && arguments[1] == "sign-test-gost")
            throw new OperationCanceledException("Подписание отменено в окне криптопровайдера.");
        if (process.ExitCode != 0 && process.ExitCode != acceptedExitCode)
            throw new InvalidOperationException((await stderr).Trim());
        return await stdout;
    }
}

internal sealed record SignatureInfo(
    [property: JsonPropertyName("field")] string Field,
    [property: JsonPropertyName("revision")] int Revision,
    [property: JsonPropertyName("coverage")] string Coverage,
    [property: JsonPropertyName("intact")] bool? Intact,
    [property: JsonPropertyName("cryptographically_valid")] bool? Valid,
    [property: JsonPropertyName("docmdp_ok")] bool? PermittedChanges,
    [property: JsonPropertyName("certificates")] SignerCertificate[]? Certificates,
    [property: JsonPropertyName("document_timestamp")] TimestampInfo? DocumentTimestamp);

internal sealed record SignerCertificate(
    [property: JsonPropertyName("subject")] string? Subject,
    [property: JsonPropertyName("issuer")] string? Issuer,
    [property: JsonPropertyName("currently_valid")] bool? CurrentlyValid,
    [property: JsonPropertyName("chain_trusted")] bool? ChainTrusted,
    [property: JsonPropertyName("revocation")] string Revocation,
    [property: JsonPropertyName("not_before")] DateTimeOffset? NotBefore,
    [property: JsonPropertyName("not_after")] DateTimeOffset? NotAfter,
    [property: JsonPropertyName("timestamps")] TimestampInfo[] Timestamps);

internal sealed record TimestampInfo(
    [property: JsonPropertyName("time")] DateTimeOffset? Time,
    [property: JsonPropertyName("signature")] string Signature,
    [property: JsonPropertyName("chain_trusted")] bool? ChainTrusted,
    [property: JsonPropertyName("revocation")] string Revocation);
internal sealed record ReleaseInfo(
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("application")] string? Application);
internal sealed record TokenCertificate(
    [property: JsonPropertyName("thumbprint")] string Thumbprint,
    [property: JsonPropertyName("expires")] string Expires,
    [property: JsonPropertyName("oid")] string Oid)
{
    public string Label => $"ГОСТ {(Oid.EndsWith(".2", StringComparison.Ordinal) ? "512" : "256")} · до {Expires} · …{Thumbprint[^8..]}";
}
