#Requires -Version 7.4
<#
.SYNOPSIS
    Signs a lease, checks it, and only then overwrites the published one: any failed step exits non-zero and -Target keeps its bytes.
.EXAMPLE
    pwsh licensing/publish-lease.ps1 -KeyId k1 -Status active -Target lease/sonny-revit.lease.json -PublicKeys licensing/public-keys.txt
    The private key comes from -KeyPath or the SONNY_LEASE_PRIVATE_KEY variable, as for lease.ps1 sign.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $KeyId,

    [ValidateSet('active', 'revoked')]
    [string] $Status = 'active',

    [Parameter(Mandatory)]
    [string] $Target,

    [Parameter(Mandatory)]
    [string] $PublicKeys,

    [string] $KeyPath,

    [int] $Days = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$lease = Join-Path $PSScriptRoot 'lease.ps1'
$signed = [IO.Path]::GetFullPath("$Target.new")
try {
    $sign = @{ KeyId = $KeyId; Status = $Status; Days = $Days; Out = $signed }
    if ($KeyPath) { $sign.KeyPath = $KeyPath }
    & $lease sign @sign
    if ($LASTEXITCODE -ne 0) { throw 'signing failed' }

    & $lease verify -Lease $signed -PublicKeys $PublicKeys -MinDays 0
    if ($LASTEXITCODE -ne 0) { throw 'the signed lease does not verify against the public keys' }

    New-Item -ItemType Directory -Force -Path (Split-Path -Parent ([IO.Path]::GetFullPath($Target))) | Out-Null
    Move-Item -LiteralPath $signed -Destination $Target -Force
    Write-Output "published: $Target"
    exit 0
}
catch {
    Write-Output "publish failed, $Target unchanged: $($_.Exception.Message)"
    exit 1
}
finally {
    if (Test-Path -LiteralPath $signed) { Remove-Item -LiteralPath $signed -Force }
}
