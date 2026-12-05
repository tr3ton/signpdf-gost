param(
    [Parameter(Mandatory)] [string] $Archive,
    [Parameter(Mandatory)] [string] $Fixture,
    [string] $MchdTestPython
)

$ErrorActionPreference = 'Stop'
$Archive = (Resolve-Path -LiteralPath $Archive).Path
$Fixture = (Resolve-Path -LiteralPath $Fixture).Path
$root = [System.IO.Directory]::CreateTempSubdirectory('signpdf-portable-')
Expand-Archive -LiteralPath $Archive -DestinationPath $root.FullName
$payloads = @(Get-ChildItem -LiteralPath $root.FullName -Directory)
if ($payloads.Count -ne 1) { throw 'Expected one portable payload directory.' }
$payload = $payloads[0].FullName
$output = (New-Item -ItemType Directory -Path (Join-Path $root.FullName 'smoke-output')).FullName
$exe = Join-Path $payload 'SignPdfGost.Desktop.exe'
$signed = Join-Path $output 'signed.pdf'
$originalPath = $env:PATH
$originalDotnetRoot = $env:DOTNET_ROOT
try {
    $env:PATH = "$env:WINDIR\System32;$env:WINDIR"
    $env:DOTNET_ROOT = ''
    foreach ($test in @(@('--sign-smoke', $signed), @('--batch-smoke', $output))) {
        $argumentLine = '{0} "{1}" "{2}"' -f $test[0], $Fixture, $test[1]
        $process = Start-Process -FilePath $exe -ArgumentList $argumentLine -WorkingDirectory $output -WindowStyle Hidden -Wait -PassThru
        if ($process.ExitCode -ne 0) { throw "Portable mode $($test[0]) failed. Test directory: $output" }
    }
    $python = Join-Path $payload 'python\python.exe'
    $workbench = Join-Path $payload 'tools\pdf_workbench.py'
    $backend = Join-Path $payload 'backend\SignPdfGost.exe'
    $results = & $python -B $workbench inspect $signed --assembly $backend --certificates
    if ($LASTEXITCODE -ne 0) { throw 'Portable verification failed.' }
    $signatures = ($results -join [Environment]::NewLine) | ConvertFrom-Json
    if (!$signatures -or ($signatures | Where-Object {-not $_.cryptographically_valid})) {
        throw 'Portable output contained an unverified signature.'
    }
    $report = Get-ChildItem -LiteralPath $output -Filter 'signpdf-report-*.json' | Select-Object -First 1
    if (!$report -or ((Get-Content -LiteralPath $report.FullName -Raw | ConvertFrom-Json).documents[0].status -ne 'signed')) {
        throw 'Portable batch report did not confirm a signed file.'
    }
    "Portable smoke passed. Test directory: $output"
}
finally {
    $env:PATH = $originalPath
    $env:DOTNET_ROOT = $originalDotnetRoot
}
if ($MchdTestPython) {
    & (Join-Path $PSScriptRoot 'test-mchd.ps1') -Python $MchdTestPython -Assembly $backend -PortablePayload $payload
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
