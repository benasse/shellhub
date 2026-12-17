#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BinaryPath,
    [Parameter(Mandatory)][string]$SHA256,
    [string]$ServiceName = 'ShellHubAgent',
    [string]$DataDirectory = 'C:\ProgramData\ShellHub'
)
. "$PSScriptRoot\scripts\windows\common.ps1"
$lock = Enter-InstallationLock $ServiceName
try {
    $state = Get-ManagedState $DataDirectory $ServiceName
    if (!(Assert-ManagedService $state)) { throw 'Install the service before updating it.' }
    $source = Assert-Binary $BinaryPath $SHA256
    $binary = Join-Path $state.InstallDirectory 'shellhub-agent.exe'
    $null = Assert-Binary $binary $state.CurrentSHA256
    $backup = Join-Path $state.InstallDirectory ('shellhub-agent.rollback-' + $state.InstallID + '.exe')
    $candidate = Join-Path $state.InstallDirectory ('shellhub-agent.candidate-' + $state.InstallID + '.exe')
    $previous = Join-Path $state.InstallDirectory 'shellhub-agent.previous.exe'
    if ((Test-Path -LiteralPath $backup) -or (Test-Path -LiteralPath $candidate)) { throw 'An interrupted update needs inspection; temporary binaries have been preserved.' }
    if ((Test-Path -LiteralPath $previous) -and (!$state.PreviousSHA256 -or (Get-FileHash -LiteralPath $previous).Hash -ne $state.PreviousSHA256)) { throw 'Previous binary ownership/hash mismatch.' }
    [IO.File]::Copy($source, $candidate, $false)
    $null = Assert-Binary $candidate $SHA256
    $swapped = $false
    Invoke-AgentHelper $binary @('-service-name',$ServiceName,'-service-recovery','disable')
    try {
        Stop-ManagedService $ServiceName
        [IO.File]::Move($binary, $backup)
        try { [IO.File]::Move($candidate, $binary) } catch { [IO.File]::Move($backup, $binary); throw }
        $swapped = $true
        Start-Service -Name $ServiceName; Wait-ServiceRunning $ServiceName
        # Verify the running candidate still matches the expected package.
        if ((Get-FileHash -LiteralPath $binary).Hash -ne $SHA256) { throw 'Installed binary changed during update.' }
        Enable-ServiceRecovery $state $binary
    } catch {
        $failure = $_
        if ($swapped) {
            Stop-ManagedService $ServiceName
            Remove-Item -LiteralPath $binary
            [IO.File]::Move($backup, $binary)
        }
        try { Start-Service -Name $ServiceName; Wait-ServiceRunning $ServiceName; Enable-ServiceRecovery $state $binary } catch { throw ('Update failed; previous binary restored but service recovery needs attention: ' + $_.Exception.Message) }
        throw ('Update failed; previous binary restored and running: ' + $failure.Exception.Message)
    } finally { if (Test-Path -LiteralPath $candidate) { Remove-Item -LiteralPath $candidate } }
    if (Test-Path -LiteralPath $previous) { Remove-Item -LiteralPath $previous }
    [IO.File]::Move($backup, $previous)
    $state.PreviousSHA256 = $state.CurrentSHA256; $state.CurrentSHA256 = $SHA256.ToLowerInvariant(); Save-State $state
    Write-Output ('Updated ' + $ServiceName + '; previous executable retained; account, configuration and identity preserved.')
} finally { $lock.ReleaseMutex(); $lock.Dispose() }
