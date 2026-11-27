#Requires -Version 7.4
<#
.SYNOPSIS
    Key pair, signing and checking of the Sonny.Revit lease (format: specs/attic/004-signed-lease/contracts/lease-format.md).
.DESCRIPTION
    keygen  -KeyId k1 -OutDir <folder>                       private-key.pem (PKCS#8) and public-key.txt ("<keyId> <base64 X||Y>")
    sign    -KeyId k1 [-KeyPath <pem>] [-Status active|revoked] [-Days 30] -Out <file>
            the key comes from -KeyPath or the SONNY_LEASE_PRIVATE_KEY variable; nothing is written when it is missing or broken
    verify  [-Lease <file|url>] -PublicKeys <file> [-MinDays 20]
            prints status, issuedAt, notAfter, daysLeft; exit 0 passes, 2 signature/format/fetch failed, 3 fewer days left than -MinDays (default 20; -MinDays 0 checks the signature only).
            Without -Lease, the address the add-in fetches (licensing/Lease.props).
.EXAMPLE
    pwsh licensing/lease.ps1 verify -PublicKeys licensing/public-keys.txt -MinDays 20
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateSet('keygen', 'sign', 'verify')]
    [string] $Command,

    [ValidatePattern('^[A-Za-z0-9_-]{1,32}$')]
    [string] $KeyId = 'k1',

    [string] $OutDir = '.',

    [string] $KeyPath,

    [ValidateSet('active', 'revoked')]
    [string] $Status = 'active',

    [ValidateRange(1, 3650)]
    [int] $Days = 30,

    [string] $Out,

    [string] $Lease,

    [string] $PublicKeys,

    [ValidateRange(0, 3650)]
    [double] $MinDays = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Product = 'sonny-revit'
$StampFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"
$Invariant = [Globalization.CultureInfo]::InvariantCulture

function ConvertTo-Base64Url([byte[]] $bytes) { [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') }

function ConvertFrom-Base64Url([string] $text) {
    if ($text -notmatch '^[A-Za-z0-9_-]+$' -or $text.Length % 4 -eq 1) { throw 'not base64url without padding' }
    $standard = $text.Replace('-', '+').Replace('_', '/')
    [Convert]::FromBase64String($standard.PadRight($standard.Length + (4 - $standard.Length % 4) % 4, '='))
}

function Format-Stamp([datetime] $utc) { $utc.ToString($StampFormat, $Invariant) }

function Read-Stamp([string] $text) {
    $parsed = [datetime]::MinValue
    $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    if (-not [datetime]::TryParseExact($text, $StampFormat, $Invariant, $styles, [ref] $parsed)) { throw "not a UTC stamp: $text" }
    $parsed
}

function Get-LeaseAddress {
    [xml] $props = Get-Content -Raw (Join-Path $PSScriptRoot 'Lease.props')
    $group = $props.Project.PropertyGroup
    "https://raw.githubusercontent.com/$($group.SonnyLeaseRepository)/$($group.SonnyLeaseBranch)/$($group.SonnyLeasePath)"
}

function Write-KeyPair([string] $keyId, [string] $outDir) {
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    $key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    try {
        $point = $key.ExportParameters($false).Q
        $publicKey = [Convert]::ToBase64String([byte[]]($point.X + $point.Y))
        $privatePath = Join-Path $outDir 'private-key.pem'
        $publicPath = Join-Path $outDir 'public-key.txt'
        [IO.File]::WriteAllText($privatePath, $key.ExportPkcs8PrivateKeyPem() + "`n")
        [IO.File]::WriteAllText($publicPath, "$keyId $publicKey`n")
        Write-Output "private key: $privatePath"
        Write-Output "public key:  $publicPath"
    }
    finally {
        $key.Dispose()
    }
}

function Read-PrivateKey([string] $keyPath) {
    $pem = if ($keyPath) { Get-Content -Raw -LiteralPath $keyPath } else { $env:SONNY_LEASE_PRIVATE_KEY }
    if ([string]::IsNullOrWhiteSpace($pem)) { throw 'no private key: pass -KeyPath or set SONNY_LEASE_PRIVATE_KEY' }
    $key = [Security.Cryptography.ECDsa]::Create()
    $key.ImportFromPem($pem)
    if ($key.KeySize -ne 256) { throw 'the private key is not a P-256 key' }
    $key
}

function Write-Lease([string] $keyId, [string] $keyPath, [string] $status, [int] $days, [string] $out) {
    if (-not $out) { throw 'sign needs -Out' }
    $key = Read-PrivateKey $keyPath
    try {
        $now = [datetime]::UtcNow
        $issuedAt = [datetime]::new($now.Year, $now.Month, $now.Day, $now.Hour, $now.Minute, $now.Second, [DateTimeKind]::Utc)
        $content = '{{"product":"{0}","status":"{1}","issuedAt":"{2}","notAfter":"{3}"}}' -f $Product, $status, (Format-Stamp $issuedAt), (Format-Stamp $issuedAt.AddDays($days))
        $payload = [Text.Encoding]::UTF8.GetBytes($content)
        # SignData of .NET writes IEEE P1363 (r||s, 64 bytes), the form the add-in reads; OpenSSL's DER would not verify.
        $signature = $key.SignData($payload, [Security.Cryptography.HashAlgorithmName]::SHA256)
        $file = '{{"keyId":"{0}","payload":"{1}","signature":"{2}"}}' -f $keyId, (ConvertTo-Base64Url $payload), (ConvertTo-Base64Url $signature)
        $folder = Split-Path -Parent ([IO.Path]::GetFullPath($out))
        New-Item -ItemType Directory -Force -Path $folder | Out-Null
        [IO.File]::WriteAllText([IO.Path]::GetFullPath($out), $file)
        Write-Output "signed $status lease $keyId, issuedAt $(Format-Stamp $issuedAt), notAfter $(Format-Stamp $issuedAt.AddDays($days)): $out"
    }
    finally {
        $key.Dispose()
    }
}

function Read-LeaseBytes([string] $lease) {
    if ($lease -match '^https?://') {
        $answer = Invoke-WebRequest -Uri $lease -UseBasicParsing -TimeoutSec 10 -MaximumRedirection 3
        return [Text.Encoding]::UTF8.GetBytes([string] $answer.Content)
    }

    [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $lease).Path)
}

function Read-PublicKeys([string] $path) {
    if (-not $path) { throw 'verify needs -PublicKeys' }
    $keys = @{}
    foreach ($line in Get-Content -LiteralPath $path) {
        $trimmed = $line.Trim()
        if ($trimmed.Length -eq 0 -or $trimmed.StartsWith('#')) { continue }
        $parts = $trimmed -split '\s+'
        $keys[$parts[0]] = [Convert]::FromBase64String($parts[1])
    }
    $keys
}

function Test-Lease([string] $lease, [string] $publicKeys, [double] $minDays) {
    try {
        $keys = Read-PublicKeys $publicKeys
        $bytes = Read-LeaseBytes $lease
        if ($bytes.Length -eq 0 -or $bytes.Length -gt 65536) { throw "the lease is $($bytes.Length) bytes" }
        $file = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
        if (-not $keys.ContainsKey([string] $file.keyId)) { throw "no public key $($file.keyId)" }
        $point = $keys[[string] $file.keyId]
        $payload = ConvertFrom-Base64Url ([string] $file.payload)
        $signature = ConvertFrom-Base64Url ([string] $file.signature)
        $key = [Security.Cryptography.ECDsa]::Create()
        $parameters = [Security.Cryptography.ECParameters]::new()
        $parameters.Curve = [Security.Cryptography.ECCurve+NamedCurves]::nistP256
        $q = [Security.Cryptography.ECPoint]::new()
        $q.X = [byte[]] $point[0..31]
        $q.Y = [byte[]] $point[32..63]
        $parameters.Q = $q
        $key.ImportParameters($parameters)
        # Checked on the payload's bytes as they came, as the add-in checks them.
        if ($signature.Length -ne 64 -or -not $key.VerifyData($payload, $signature, [Security.Cryptography.HashAlgorithmName]::SHA256)) { throw 'the signature does not verify' }
        # JsonDocument, not ConvertFrom-Json: the stamps stay the strings that were signed.
        $content = [Text.Json.JsonDocument]::Parse([Text.Encoding]::UTF8.GetString($payload)).RootElement
        $product = $content.GetProperty('product').GetString()
        if ($product -ne $Product) { throw "the lease is for $product" }
        $leaseStatus = $content.GetProperty('status').GetString()
        $issuedAt = Read-Stamp $content.GetProperty('issuedAt').GetString()
        $notAfter = Read-Stamp $content.GetProperty('notAfter').GetString()
        if ($notAfter -le $issuedAt) { throw 'notAfter is not after issuedAt' }
    }
    catch {
        [Console]::WriteLine("invalid: $($_.Exception.Message)")
        return 2
    }

    $daysLeft = ($notAfter - [datetime]::UtcNow).TotalDays
    [Console]::WriteLine("status    $leaseStatus")
    [Console]::WriteLine("issuedAt  $(Format-Stamp $issuedAt)")
    [Console]::WriteLine("notAfter  $(Format-Stamp $notAfter)")
    [Console]::WriteLine("daysLeft  " + $daysLeft.ToString('0.0', $Invariant))
    if ($daysLeft -lt $minDays) {
        [Console]::WriteLine("fewer than $minDays days left")
        return 3
    }

    return 0
}

switch ($Command) {
    'keygen' {
        Write-KeyPair $KeyId $OutDir
        exit 0
    }
    'sign' {
        try {
            Write-Lease $KeyId $KeyPath $Status $Days $Out
            exit 0
        }
        catch {
            Write-Output "sign failed: $($_.Exception.Message)"
            exit 1
        }
    }
    'verify' {
        $code = Test-Lease ($Lease ? $Lease : (Get-LeaseAddress)) $PublicKeys $MinDays
        exit $code
    }
}
