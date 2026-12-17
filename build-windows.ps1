param(
    [switch]$UseWSL,
    [string]$Distribution = 'Debian',
    [string]$Version = '1.0.0-phase2'
)

$ErrorActionPreference = 'Stop'
$repo = $PSScriptRoot
$output = Join-Path $repo 'artifacts\windows'
New-Item -ItemType Directory -Force -Path $output | Out-Null
$binary = Join-Path $output 'shellhub-agent.exe'
$flags = "-X main.AgentVersion=$Version"

if ($UseWSL) {
    $linuxRepo = (& wsl -d $Distribution -- wslpath -a -u $repo).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Cannot resolve repository path in WSL.' }
    & wsl -d $Distribution --cd "$linuxRepo/agent" -- /usr/bin/env GOOS=windows GOARCH=amd64 CGO_ENABLED=0 /usr/local/go/bin/go build -trimpath -ldflags $flags -o ../artifacts/windows/shellhub-agent.exe .
    if ($LASTEXITCODE -ne 0) { throw 'Windows build failed.' }
} else {
    $previousGOOS = $env:GOOS
    $previousGOARCH = $env:GOARCH
    $previousCGO = $env:CGO_ENABLED
    Push-Location (Join-Path $repo 'agent')
    try {
        $env:GOOS = 'windows'
        $env:GOARCH = 'amd64'
        $env:CGO_ENABLED = '0'
        & go build -trimpath -ldflags $flags -o $binary .
        if ($LASTEXITCODE -ne 0) { throw 'Windows build failed.' }
    } finally {
        Pop-Location
        $env:GOOS = $previousGOOS
        $env:GOARCH = $previousGOARCH
        $env:CGO_ENABLED = $previousCGO
    }
}

$hash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  shellhub-agent.exe" | Set-Content -LiteralPath "$binary.sha256" -Encoding ascii
Write-Output "Built $binary"
Write-Output "SHA256 $hash"
