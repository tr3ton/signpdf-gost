param(
    [Parameter(Mandatory)] [string] $Backend,
    [string] $CspTest = (Join-Path $env:ProgramFiles 'Crypto Pro/CSP/csptest.exe'),
    [ValidateSet('exchange', 'signature')] [string] $KeyType = 'exchange'
)

$ErrorActionPreference = 'Stop'
$executable = (Resolve-Path -LiteralPath $Backend).Path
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
[IO.File]::WriteAllText($data, 'SignPDF ГОСТ: generated test content.')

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

    "PASS: detached and embedded GOST-512 signing on generated test data."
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
