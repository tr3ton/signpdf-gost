param(
    [Parameter(Mandatory)] [string] $Dotnet,
    [Parameter(Mandatory)] [string] $BuildPython,
    [Parameter(Mandatory)] [string] $Wix,
    [Parameter(Mandatory)] [ValidatePattern('^\d+\.\d+\.\d+$')] [string] $Version,
    [Parameter(Mandatory)] [string] $OutputDirectory,
    [string] $UpdateConfig
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$output = (New-Item -ItemType Directory -Path $OutputDirectory -Force).FullName
$payload = Join-Path $output "SignPDF-GOST-$Version-win-x64"
if (Test-Path -LiteralPath $payload) {
    throw "Package staging directory already exists: $payload"
}
$cache = (New-Item -ItemType Directory -Path (Join-Path $output 'cache') -Force).FullName
$pythonName = 'python-3.13.17-embed-amd64.zip'
$pythonArchive = Join-Path $cache $pythonName
if (-not (Test-Path -LiteralPath $pythonArchive)) {
    Invoke-WebRequest "https://www.python.org/ftp/python/3.13.17/$pythonName" -OutFile $pythonArchive
}
$expectedHash = '9E35319BFFEDAB8B36AD44D8F377CB4F1733BCEC257A0B6D04D94F01486DDB38'
if ((Get-FileHash -LiteralPath $pythonArchive -Algorithm SHA256).Hash -ne $expectedHash) {
    throw 'The downloaded CPython archive did not match the published SHA-256.'
}

$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:PYTHONUTF8 = '1'
& $Dotnet publish (Join-Path $root 'Desktop/SignPdfGost.Desktop.csproj') -c Release -r win-x64 --self-contained -p:Version=$Version -o $payload
if ($LASTEXITCODE -ne 0) { throw 'Desktop publish failed.' }

$backend = Join-Path $payload 'backend'
& $Dotnet publish (Join-Path $root 'SignPdfGost.csproj') -c Release -r win-x64 --self-contained -p:Version=$Version -o $backend
if ($LASTEXITCODE -ne 0) { throw 'CMS backend publish failed.' }

$runtime = Join-Path $payload 'python'
Expand-Archive -LiteralPath $pythonArchive -DestinationPath $runtime
@('python313.zip', '.', 'vendor', '..\tools', 'import site') |
    Set-Content -LiteralPath (Join-Path $runtime 'python313._pth') -Encoding ascii
$pipArguments = @(
    '-m', 'pip', '--disable-pip-version-check', 'install', '--index-url', 'https://pypi.org/simple',
    '--only-binary=:all:', '--platform', 'win_amd64', '--python-version', '3.13', '--no-compile', '--require-hashes',
    '-r', (Join-Path $PSScriptRoot 'windows-python.lock'), '--target', (Join-Path $runtime 'vendor')
)
& $BuildPython @pipArguments
if ($LASTEXITCODE -ne 0) { throw 'Installing pinned Python wheel files failed.' }

$toolsDirectory = (New-Item -ItemType Directory -Path (Join-Path $payload 'tools')).FullName
foreach ($file in 'pdf_workbench.py', 'pdf_batch.py', 'release_update.py', 'mchd_bundle.py', 'pades_lta.py') {
    Copy-Item -LiteralPath (Join-Path $root "tools/$file") -Destination $toolsDirectory
}
if ($UpdateConfig) {
    $configuration = Get-Content -LiteralPath $UpdateConfig -Raw | ConvertFrom-Json
    if ($configuration.repository -notmatch '^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+$' -or
        $configuration.public_key_pem -notmatch '(?s)^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\s*$') {
        throw 'Update configuration must contain a GitHub repository and a public PEM key.'
    }
    @{
        repository = $configuration.repository
        public_key_pem = $configuration.public_key_pem
    } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $payload 'update-config.json') -Encoding utf8
}
foreach ($file in 'README.md', 'LICENSE') {
    Copy-Item -LiteralPath (Join-Path $root $file) -Destination $payload
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'windows-python.lock') -Destination $payload
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'THIRD-PARTY.md') -Destination $payload
& (Join-Path $runtime 'python.exe') -B -c "import pyhanko, PIL, resvg_py, pdf_workbench, pdf_batch"
if ($LASTEXITCODE -ne 0) { throw 'Embedded runtime could not load its dependencies.' }

$zip = "$payload.zip"
$msi = "$payload.msi"
if ((Test-Path -LiteralPath $zip) -or (Test-Path -LiteralPath $msi)) { throw 'Release artifacts already exist.' }
Compress-Archive -LiteralPath $payload -DestinationPath $zip -CompressionLevel Optimal
$env:DOTNET_ROOT = Split-Path -Parent $Dotnet
& $Wix build (Join-Path $PSScriptRoot 'SignPdfGost.wxs') -arch x64 -d "Version=$Version" -d "Payload=$payload" -o $msi
if ($LASTEXITCODE -ne 0) { throw 'MSI build failed.' }

foreach ($path in $zip, $msi) {
    $file = Get-Item -LiteralPath $path
    $digest = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    "$digest  $($file.Name)" | Set-Content -LiteralPath "$path.sha256" -Encoding ascii
}
