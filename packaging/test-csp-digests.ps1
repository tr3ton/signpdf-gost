param(
    [Parameter(Mandatory)] [string] $Backend
)

$ErrorActionPreference = 'Stop'
$executable = (Resolve-Path -LiteralPath $Backend).Path

# RFC 6986 section 10 prints vectors most significant byte first.
# CryptoAPI takes the message and returns the digest in octet order.
$vectors = @(
    @{
        Name = 'M1'
        Message = '323130393837363534333231303938373635343332313039383736353433323130393837363534333231303938373635343332313039383736353433323130'
        Hash256 = '00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d'
        Hash512 = '486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b'
    }
    @{
        Name = 'M2'
        Message = 'fbe2e5f0eee3c820fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2f120fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202ce8f0f2e5e220e5d1'
        Hash256 = '508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d'
        Hash512 = '28fbc9bada033b1460642bdcddb90c3fb3e56c497ccd0f62b8a2ad4935e85f037613966de4ee00531ae60f3b5a47f8dae06915d5f2f194996fcabf2622e6881e'
    }
)
$algorithms = @(
    @{ Bits = 256; Oid = '1.2.643.7.1.1.2.2'; Field = 'Hash256' }
    @{ Bits = 512; Oid = '1.2.643.7.1.1.2.3'; Field = 'Hash512' }
)
$fixture = [IO.Path]::GetTempFileName()
try {
    foreach ($vector in $vectors) {
        $message = [Convert]::FromHexString($vector.Message)
        [array]::Reverse($message)
        [IO.File]::WriteAllBytes($fixture, $message)
        foreach ($algorithm in $algorithms) {
            $expected = [Convert]::FromHexString($vector[$algorithm.Field])
            [array]::Reverse($expected)
            $actual = & $executable gost-hash-public $fixture $algorithm.Oid
            if ($LASTEXITCODE -ne 0 -or $actual -ne [Convert]::ToHexString($expected)) {
                throw "RFC 6986 $($vector.Name) digest mismatch ($($algorithm.Bits) bits)."
            }
            "PASS: RFC 6986 $($vector.Name), GOST R 34.11-2012 $($algorithm.Bits) bits."
        }
    }
}
finally {
    Remove-Item -LiteralPath $fixture
}
