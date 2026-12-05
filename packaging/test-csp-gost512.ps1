param(
    [Parameter(Mandatory)] [string] $Backend,
    [string] $Python = 'python',
    [string] $Workbench = (Join-Path $PSScriptRoot '../tools/pdf_workbench.py'),
    [string] $CspTest = (Join-Path $env:ProgramFiles 'Crypto Pro/CSP/csptest.exe'),
    [ValidateSet('exchange', 'signature')] [string] $KeyType = 'exchange'
)

$ErrorActionPreference = 'Stop'
$executable = (Resolve-Path -LiteralPath $Backend).Path
$workbenchScript = (Resolve-Path -LiteralPath $Workbench).Path
$csptest = (Resolve-Path -LiteralPath $CspTest).Path
$id = 'SignPdfGostSynthetic512-' + [guid]::NewGuid().ToString('N')
$subject = "CN=$id"
$container = '\\.\REGISTRY\' + $id
$work = [IO.Directory]::CreateTempSubdirectory('signpdf-gost512-').FullName
$certificateFile = Join-Path $work 'test.cer'
$data = Join-Path $work 'data.bin'
$appSignature = Join-Path $work 'signpdf.p7s'
$cspSignature = Join-Path $work 'csptest.p7s'
$appPdf = Join-Path $work 'signpdf.pdf'
$fixture = Join-Path $work 'rsa-fixture.pdf'
$padesPdf = Join-Path $work 'signpdf-pades.pdf'
$alteredPdf = Join-Path $work 'signpdf-pades-altered.pdf'
[IO.File]::WriteAllText($data, 'SignPDF ГОСТ: generated test content.')

function Read-Signatures([string] $Pdf) {
    $result = & $Python -B $workbenchScript inspect $Pdf --assembly $executable
    if ($LASTEXITCODE) { throw 'SignPDF could not inspect the generated PDF.' }
    ($result -join [Environment]::NewLine) | ConvertFrom-Json
}

try {
    # The CSP may open its interactive random number generator.
    $generate = @('-minica', '-root', '-dn', $subject, '-provtype', '81', '-keytype', $KeyType,
        '-until', '1', '-container', $container, '-store', 'uMy', '-fcert', $certificateFile)
    $generated = & $csptest @generate
    if ($LASTEXITCODE -ne 0) {
        $generated | Select-String 'ErrorCode'
        throw 'CSP did not generate the isolated certificate.'
    }

    $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certificateFile)
    try {
        if ($certificate.Subject -ne $subject -or $certificate.GetKeyAlgorithm() -ne '1.2.643.7.1.1.1.2') {
            throw 'CSP did not return the expected generated GOST-512 certificate.'
        }
        $thumbprint = $certificate.Thumbprint
    }
    finally {
        $certificate.Dispose()
    }

    $selected = Get-Item -LiteralPath "Cert:\CurrentUser\My\$thumbprint"
    try {
        if (!$selected.HasPrivateKey) { throw 'Generated certificate has no private key association.' }
    }
    finally {
        $selected.Dispose()
    }

    $vendorArguments = @('-sfsign', '-sign', '-detached', '-add', '-alg', 'GOST12_512', '-ask',
        '-cades_disable', '-silent', '-my', $thumbprint, '-in', $data, '-out', $cspSignature)
    $vendorTrace = & $csptest @vendorArguments
    $vendorExit = $LASTEXITCODE
    $vendorTrace | Select-String 'ErrorCode'
    "CryptoPro detached signing exit code: $vendorExit"
    if ($vendorExit -eq 0) {
        & $executable verify-detached $data $cspSignature
        "SignPDF verification of CryptoPro CMS exit code: $LASTEXITCODE"
    }

    & $executable sign-detached-test-gost $data $thumbprint $appSignature --confirm-test-key
    $appExit = $LASTEXITCODE
    "SignPDF detached signing exit code: $appExit"
    if ($appExit -ne 0) { throw 'SignPDF did not produce the detached GOST-512 signature.' }
    & $executable verify-detached $data $appSignature
    if ($LASTEXITCODE -ne 0) { throw 'SignPDF could not verify its own detached signature.' }
    & $executable sign-test-fixture $thumbprint $appPdf --confirm-test-key
    if ($LASTEXITCODE -ne 0) { throw 'SignPDF did not produce the embedded GOST-512 CMS signature.' }
    $cms = @(Read-Signatures $appPdf)
    if ($cms.Count -ne 1 -or $cms[0].digest_oid -ne '1.2.643.7.1.1.2.3' -or
            $cms[0].coverage -ne 'ENTIRE_FILE' -or !$cms[0].cryptographically_valid) {
        throw 'Embedded CMS does not verify as GOST-512 over the complete PDF.'
    }

    & $executable self-test $fixture
    if ($LASTEXITCODE) { throw 'Unable to create the synthetic input PDF.' }
    & $Python -B $workbenchScript sign-test-gost $fixture $padesPdf --field Gost512 --assembly $executable `
        --test-thumbprint $thumbprint --confirm-test-key --pades-b-b
    if ($LASTEXITCODE) { throw 'SignPDF did not produce the GOST-512 PAdES test signature.' }
    $pades = @(Read-Signatures $padesPdf | Where-Object field -eq Gost512)
    if ($pades.Count -ne 1 -or $pades[0].digest_oid -ne '1.2.643.7.1.1.2.3' -or
            $pades[0].coverage -ne 'ENTIRE_FILE' -or !$pades[0].cryptographically_valid -or
            $pades[0].pades_baseline_markers.cms_certificate_binding -ne $true) {
        throw 'PAdES verification did not confirm the GOST-512 digest, full coverage and certificate binding.'
    }
    $bytes = [IO.File]::ReadAllBytes($padesPdf)
    $offset = [Text.Encoding]::Latin1.GetString($bytes).IndexOf('SignPDF GOST - Test document', [StringComparison]::Ordinal)
    if ($offset -lt 0) { throw 'Synthetic PDF content marker is missing.' }
    $bytes[$offset] = [byte][char]'X'
    [IO.File]::WriteAllBytes($alteredPdf, $bytes)
    $altered = @(Read-Signatures $alteredPdf | Where-Object field -eq Gost512)
    if ($altered.Count -ne 1 -or $altered[0].coverage -ne 'ENTIRE_FILE' -or $altered[0].intact -ne $false) {
        throw 'The PDF verifier did not report a cryptographic failure for the altered input.'
    }

    "PASS: detached CMS, embedded CMS and PAdES GOST-512 signing, full coverage and tamper rejection."
}
finally {
    Get-ChildItem Cert:\CurrentUser\My | Where-Object Subject -EQ $subject | ForEach-Object {
        Remove-Item -LiteralPath $_.PSPath
    }
    $cleanup = & $csptest -keyset -deletekeyset -provtype 81 -container $container -silent
    if ($LASTEXITCODE -ne 0) { $cleanup | Select-String 'ErrorCode' }
    $remaining = & $csptest -keyset -enum_containers -verifycontext -provtype 81 -filterbytype -fqcn -silent
    if ($LASTEXITCODE -ne 0 -or ($remaining | Select-String -SimpleMatch $id) -or
            (Get-ChildItem Cert:\CurrentUser\My | Where-Object Subject -EQ $subject)) {
        throw 'Unable to confirm removal of the temporary GOST-512 key and certificate.'
    }
    "Temporary certificate and key removed. Local diagnostic files: $work"
}
