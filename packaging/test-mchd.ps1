param(
    [string]$Dotnet = 'dotnet',
    [string]$Python = 'python',
    [string]$Assembly = (Join-Path $PSScriptRoot '../bin/Release/net10.0/SignPdfGost.dll'),
    [string]$PortablePayload
)

$ErrorActionPreference = 'Stop'
$directory = Join-Path ([IO.Path]::GetTempPath()) "signpdf-mchd-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $directory | Out-Null
try {
    $commonArchive = Join-Path $directory 'common.zip'
    $commonName = 'ON_EMCHD_1_928_00_01_01_01.xsd'
    $commonSchema = Join-Path $directory $commonName
    $taxSchema = Join-Path $directory 'ON_DOVEL_1_885_00_05_03_01.xsd'
    Invoke-WebRequest 'https://gu-st.ru/content/partners/ON_EMCHD_1_928_00_01_01_01.zip' -OutFile $commonArchive -TimeoutSec 30
    $archive = [IO.Compression.ZipFile]::OpenRead($commonArchive)
    try {
        $entry = $archive.GetEntry($commonName)
        if (!$entry -or $entry.Length -gt 8MB) { throw 'Unexpected EMCHD_1 archive contents.' }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $commonSchema)
    }
    finally {
        $archive.Dispose()
    }
    Invoke-WebRequest 'https://www.nalog.gov.ru/html/sites/www.new.nalog.ru/files/about_fts/docs/xsd/ON_DOVEL_1_885_00_05_03_01.xsd' -OutFile $taxSchema -TimeoutSec 30

    $test = Join-Path $PSScriptRoot '../tools/mchd_selftest.py'
    $commonArgs = @('--dotnet', $Dotnet, '--assembly', $Assembly)
    if ($PortablePayload) {
        $commonArgs += @('--portable-payload', $PortablePayload)
    }
    & $Python $test --schema $commonSchema @commonArgs
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    & $Python $test --schema $taxSchema --tax @commonArgs
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    & $Python $test --schema $taxSchema --tax-delegated @commonArgs
    exit $LASTEXITCODE
}
finally {
    Get-ChildItem -LiteralPath $directory -File | Remove-Item
    Remove-Item -LiteralPath $directory
}
