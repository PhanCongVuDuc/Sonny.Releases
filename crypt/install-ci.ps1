<#
.SYNOPSIS
    1-line CI installer for Sonny Crypt headless CLI on Windows (win-x64).
.DESCRIPTION
    Supports public releases (PhanCongVuDuc/Sonny.Releases, tag sonny-crypt-v<v>), private GitHub
    Internal Releases (-Repo PhanCongVuDuc/Sonny.Crypt, tag v<v> via Releases API Accept: application/octet-stream),
    and custom https:// / file:// mirrors. Enforces mandatory SHA-256 verification against SHA256SUMS.txt,
    hash-based caching, GITHUB_PATH registration, and zero token leakage.
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$Repo = "",
    [string]$ApiBaseUrl = "",
    [string]$InstallDir = "",
    [string]$BaseUrl = "",
    [string]$PlatformOverride = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$DefaultPublicRepo = "PhanCongVuDuc/Sonny.Releases"
$AuthToken = if (-not [string]::IsNullOrWhiteSpace($env:SONNY_ECOSYSTEM_TOKEN)) {
    $env:SONNY_ECOSYSTEM_TOKEN.Trim()
}
elseif (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) {
    $env:GITHUB_TOKEN.Trim()
}
else {
    ""
}

function Redact-Secrets([string]$Text) {
    if ([string]::IsNullOrEmpty($Text) -or [string]::IsNullOrEmpty($AuthToken)) {
        return $Text
    }
    return $Text.Replace($AuthToken, "***REDACTED***")
}

function Fail([string]$Code, [string]$Message) {
    [Console]::Error.WriteLine("[$Code] $(Redact-Secrets $Message)")
    if ($Code -ceq "InvalidArguments") {
        exit 2
    }
    exit 1
}

function Test-AllowedHttpUri([System.Uri]$Uri) {
    if ($Uri.Scheme -ieq "https") { return $true }
    if ($Uri.Scheme -ieq "http" -and ($Uri.Host -ieq "127.0.0.1" -or $Uri.Host -ieq "localhost")) {
        return $true
    }
    return $false
}

function Resolve-PlatformRid([string]$Override) {
    if (-not [string]::IsNullOrWhiteSpace($Override)) {
        if ($Override -ceq "win-x64") { return "win-x64" }
        Fail "UnsupportedPlatform" "Unsupported platform '$Override'. Supported platforms: win-x64, linux-x64, osx-arm64."
    }

    $isWin = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform([System.Runtime.InteropServices.OSPlatform]::Windows)
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    if ($isWin -and $arch -ieq "X64") {
        return "win-x64"
    }

    $osDesc = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
    Fail "UnsupportedPlatform" "Unsupported platform '$osDesc-$arch'. Supported platforms: win-x64, linux-x64, osx-arm64."
}

function Copy-OrDownloadUrl([string]$Url, [string]$DestinationPath, [string]$AcceptHeader = "") {
    try {
        $uri = [System.Uri]$Url
    }
    catch {
        Fail "DownloadFailed" "Invalid download URL '$Url': $($_.Exception.Message)"
    }

    if ($uri.Scheme -ieq "file") {
        $localPath = $uri.LocalPath
        if (-not (Test-Path -LiteralPath $localPath -PathType Leaf)) {
            Fail "DownloadFailed" "Failed to read '$Url': file not found at '$localPath'."
        }
        Copy-Item -LiteralPath $localPath -Destination $DestinationPath -Force
        return
    }

    if (-not (Test-AllowedHttpUri $uri)) {
        Fail "DownloadFailed" "Unsupported URL scheme '$($uri.Scheme)' in '$Url'. Only https://, loopback http://, and file:// are supported."
    }

    $headers = @{ "User-Agent" = "SonnyCrypt-CI-Installer" }
    if (-not [string]::IsNullOrWhiteSpace($AcceptHeader)) {
        $headers["Accept"] = $AcceptHeader
    }
    if (-not [string]::IsNullOrWhiteSpace($AuthToken)) {
        $headers["Authorization"] = "Bearer $AuthToken"
    }

    try {
        Invoke-WebRequest -Uri $Url -Headers $headers -OutFile $DestinationPath -UseBasicParsing | Out-Null
    }
    catch {
        if (Test-Path -LiteralPath $DestinationPath) {
            Remove-Item -LiteralPath $DestinationPath -Force -ErrorAction SilentlyContinue
        }
        $statusCode = "connection_error"
        if ($_.Exception.PSObject.Properties["Response"] -and $null -ne $_.Exception.Response) {
            try { $statusCode = [int]$_.Exception.Response.StatusCode } catch { <# ignore #> }
        }
        Fail "DownloadFailed" "Failed to download '$Url' (HTTP status: $statusCode): $($_.Exception.Message)"
    }
}

function Resolve-PublicLatestVersion([string]$ApiBase, [string]$EffectiveBaseUrl, [string]$TempDir) {
    if ($EffectiveBaseUrl.StartsWith("file://", [System.StringComparison]::OrdinalIgnoreCase)) {
        Fail "InvalidArguments" "Explicit -Version <X.Y.Z> (or SONNY_CRYPT_VERSION) is required when using a file:// mirror."
    }

    $apiUrl = "$ApiBase/repos/$DefaultPublicRepo/releases?per_page=30"
    $jsonFile = Join-Path $TempDir "releases.json"
    Copy-OrDownloadUrl -Url $apiUrl -DestinationPath $jsonFile -AcceptHeader "application/vnd.github+json"

    $releases = Get-Content -LiteralPath $jsonFile -Raw | ConvertFrom-Json
    foreach ($rel in @($releases)) {
        if ($null -eq $rel) { continue }
        if ($rel.PSObject.Properties["draft"] -and $rel.draft -eq $true) { continue }
        if ($rel.PSObject.Properties["tag_name"] -and $rel.tag_name -cmatch '^sonny-crypt-v(.+)$') {
            return $Matches[1]
        }
    }
    Fail "DownloadFailed" "No published 'sonny-crypt-v*' release tag was found at '$apiUrl'."
}

function Resolve-PrivateReleaseRecord([string]$ApiBase, [string]$TargetRepo, [string]$RequestedVersion, [string]$TempDir) {
    if ([string]::IsNullOrWhiteSpace($AuthToken)) {
        Fail "MissingEcosystemToken" "SONNY_ECOSYSTEM_TOKEN or GITHUB_TOKEN is required to download from private repository '$TargetRepo'."
    }
    $jsonFile = Join-Path $TempDir "private-release.json"
    if ($RequestedVersion -ieq "latest") {
        $listUrl = "$ApiBase/repos/$TargetRepo/releases?per_page=30"
        Copy-OrDownloadUrl -Url $listUrl -DestinationPath $jsonFile -AcceptHeader "application/vnd.github+json"
        $releases = Get-Content -LiteralPath $jsonFile -Raw | ConvertFrom-Json
        foreach ($rel in @($releases)) {
            if ($null -eq $rel) { continue }
            if ($rel.PSObject.Properties["draft"] -and $rel.draft -eq $true) { continue }
            if ($rel.PSObject.Properties["tag_name"] -and $rel.tag_name -cmatch '^v(.+)$') {
                return [pscustomobject]@{ Version = $Matches[1]; Release = $rel }
            }
        }
        Fail "DownloadFailed" "No published 'v*' release tag was found in '$TargetRepo'."
    }

    $tagUrl = "$ApiBase/repos/$TargetRepo/releases/tags/v$RequestedVersion"
    Copy-OrDownloadUrl -Url $tagUrl -DestinationPath $jsonFile -AcceptHeader "application/vnd.github+json"
    $relObj = Get-Content -LiteralPath $jsonFile -Raw | ConvertFrom-Json
    return [pscustomobject]@{ Version = $RequestedVersion; Release = $relObj }
}

function Find-ReleaseAssetApiUrl($ReleaseObj, [string]$AssetFileName) {
    foreach ($asset in @($ReleaseObj.assets)) {
        if ($null -ne $asset -and $asset.name -ceq $AssetFileName -and -not [string]::IsNullOrWhiteSpace($asset.url)) {
            return [string]$asset.url
        }
    }
    Fail "DownloadFailed" "Asset '$AssetFileName' was not found in release '$($ReleaseObj.tag_name)'."
}

$rid = Resolve-PlatformRid -Override $PlatformOverride

if ([string]::IsNullOrWhiteSpace($Version)) {
    $Version = if (-not [string]::IsNullOrWhiteSpace($env:SONNY_CRYPT_VERSION)) { $env:SONNY_CRYPT_VERSION.Trim() } else { "latest" }
}
else { $Version = $Version.Trim() }

if ([string]::IsNullOrWhiteSpace($Repo)) {
    $Repo = if (-not [string]::IsNullOrWhiteSpace($env:SONNY_CRYPT_GITHUB_REPO)) { $env:SONNY_CRYPT_GITHUB_REPO.Trim() } else { $DefaultPublicRepo }
}
else { $Repo = $Repo.Trim() }

if ([string]::IsNullOrWhiteSpace($ApiBaseUrl)) {
    $ApiBaseUrl = if (-not [string]::IsNullOrWhiteSpace($env:SONNY_CRYPT_GITHUB_API_URL)) { $env:SONNY_CRYPT_GITHUB_API_URL.Trim() } else { "https://api.github.com" }
}
$ApiBaseUrl = $ApiBaseUrl.Trim().TrimEnd('/')

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = if (-not [string]::IsNullOrWhiteSpace($env:SONNY_CRYPT_INSTALL_DIR)) { $env:SONNY_CRYPT_INSTALL_DIR.Trim() } else { Join-Path $env:LOCALAPPDATA "Sonny\Crypt" }
}
else { $InstallDir = $InstallDir.Trim() }

$explicitBaseUrl = if (-not [string]::IsNullOrWhiteSpace($BaseUrl)) {
    $BaseUrl.Trim().TrimEnd('/')
}
elseif (-not [string]::IsNullOrWhiteSpace($env:SONNY_CRYPT_RELEASE_BASE_URL)) {
    $env:SONNY_CRYPT_RELEASE_BASE_URL.Trim().TrimEnd('/')
}
else { "" }

$semverRegex = '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-(alpha|beta|rc)\.([1-9]\d*))?$'
if ($Version -ine "latest" -and $Version -cnotmatch $semverRegex) {
    Fail "InvalidArguments" "Version '$Version' is not a valid Sonny SemVer 2.0.0 string."
}

$usePrivateApi = [string]::IsNullOrWhiteSpace($explicitBaseUrl) -and ($Repo -ine $DefaultPublicRepo)
$tempWorkDir = Join-Path ([System.IO.Path]::GetTempPath()) (Join-Path "Sonny\Crypt" ("ci_" + [Guid]::NewGuid().ToString("N")))
New-Item -ItemType Directory -Path $tempWorkDir -Force | Out-Null

try {
    $shaUrl = ""
    $assetUrl = ""
    $assetAcceptHeader = ""
    $privateRelease = $null

    if ($usePrivateApi) {
        $resolved = Resolve-PrivateReleaseRecord -ApiBase $ApiBaseUrl -TargetRepo $Repo -RequestedVersion $Version -TempDir $tempWorkDir
        $Version = $resolved.Version
        $privateRelease = $resolved.Release
    }
    else {
        $effectiveBase = if (-not [string]::IsNullOrWhiteSpace($explicitBaseUrl)) { $explicitBaseUrl } else { "https://github.com/$DefaultPublicRepo/releases" }
        if ($Version -ieq "latest") {
            $Version = Resolve-PublicLatestVersion -ApiBase $ApiBaseUrl -EffectiveBaseUrl $effectiveBase -TempDir $tempWorkDir
        }
    }

    $semverRegex = '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-(alpha|beta|rc)\.([1-9]\d*))?$'
    if ($Version -cnotmatch $semverRegex) {
        Fail "InvalidArguments" "Version '$Version' is not a valid Sonny SemVer 2.0.0 string."
    }

    $assetName = "Sonny.Crypt-$Version-cli-$rid.zip"
    if ($usePrivateApi) {
        $shaUrl = Find-ReleaseAssetApiUrl -ReleaseObj $privateRelease -AssetFileName "SHA256SUMS.txt"
        $assetUrl = Find-ReleaseAssetApiUrl -ReleaseObj $privateRelease -AssetFileName $assetName
        $assetAcceptHeader = "application/octet-stream"
    }
    else {
        $effectiveBase = if (-not [string]::IsNullOrWhiteSpace($explicitBaseUrl)) { $explicitBaseUrl } else { "https://github.com/$DefaultPublicRepo/releases" }
        $downloadRoot = if ($effectiveBase.EndsWith("/releases", [System.StringComparison]::OrdinalIgnoreCase)) {
            "$effectiveBase/download/sonny-crypt-v$Version"
        }
        else { $effectiveBase }
        $shaUrl = "$downloadRoot/SHA256SUMS.txt"
        $assetUrl = "$downloadRoot/$assetName"
    }

    $shaTmpPath = Join-Path $tempWorkDir "SHA256SUMS.txt"
    Copy-OrDownloadUrl -Url $shaUrl -DestinationPath $shaTmpPath -AcceptHeader $assetAcceptHeader

    $expectedHash = $null
    foreach ($line in (Get-Content -LiteralPath $shaTmpPath)) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
        if ($trimmed -cmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            if ($Matches[2].Trim() -ceq $assetName) {
                $expectedHash = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($expectedHash)) {
        Fail "ChecksumMismatch" "SHA256SUMS.txt does not contain a valid SHA-256 entry for '$assetName'."
    }

    $cliExeTarget = Join-Path $InstallDir "sonnycrypt-cli.exe"
    $stampFile = Join-Path $InstallDir ".sonnycrypt-sha256"
    $reusedCache = $false
    if ((Test-Path -LiteralPath $cliExeTarget) -and (Test-Path -LiteralPath $stampFile)) {
        $cachedStamp = (Get-Content -LiteralPath $stampFile -Raw).Trim()
        if ($cachedStamp -ceq "${Version}:${expectedHash}") {
            Write-Host "[Sonny Crypt CI] Reusing verified cached CLI v$Version ($rid) at $InstallDir"
            $reusedCache = $true
        }
    }

    if (-not $reusedCache) {
        $archiveTmpPath = Join-Path $tempWorkDir $assetName
        Write-Host "[Sonny Crypt CI] Downloading $assetName..."
        Copy-OrDownloadUrl -Url $assetUrl -DestinationPath $archiveTmpPath -AcceptHeader $assetAcceptHeader

        $actualHash = (Get-FileHash -LiteralPath $archiveTmpPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -cne $expectedHash) {
            Remove-Item -LiteralPath $archiveTmpPath -Force -ErrorAction SilentlyContinue
            Fail "ChecksumMismatch" "SHA-256 mismatch for '$assetName': expected $expectedHash, got $actualHash. Temporary archive deleted."
        }

        $extractTmpDir = Join-Path $tempWorkDir "extracted"
        New-Item -ItemType Directory -Path $extractTmpDir -Force | Out-Null
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($archiveTmpPath, $extractTmpDir)
        Remove-Item -LiteralPath $archiveTmpPath -Force -ErrorAction SilentlyContinue

        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        Copy-Item -Path (Join-Path $extractTmpDir "*") -Destination $InstallDir -Recurse -Force
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($stampFile, "${Version}:${expectedHash}", $utf8NoBom)
    }

    $fullInstallDir = (Resolve-Path -LiteralPath $InstallDir).Path
    if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_PATH)) {
        Add-Content -LiteralPath $env:GITHUB_PATH -Value $fullInstallDir -Encoding UTF8
    }

    $pathParts = @($env:PATH -split ';' | ForEach-Object { $_.Trim().TrimEnd('\') })
    if ($pathParts -notcontains $fullInstallDir.TrimEnd('\')) {
        $env:PATH = "$fullInstallDir;$env:PATH"
    }

    & $cliExeTarget --version
    if ($LASTEXITCODE -ne 0) {
        Fail "InstallVerificationFailed" "Installed sonnycrypt-cli.exe --version exited with code $LASTEXITCODE."
    }
}
finally {
    if (Test-Path -LiteralPath $tempWorkDir) {
        Remove-Item -LiteralPath $tempWorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
exit 0
