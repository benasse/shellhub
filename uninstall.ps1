#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$ServiceName = 'ShellHubAgent',
    [string]$DataDirectory = 'C:\ProgramData\ShellHub',
    [switch]$RemoveAccount,
    [switch]$RemoveEventSource
)
. "$PSScriptRoot\scripts\windows\common.ps1"
$lock = Enter-InstallationLock $ServiceName
try {
    $state = Get-ManagedState $DataDirectory $ServiceName
    $binary = Join-Path $state.InstallDirectory 'shellhub-agent.exe'
    $null = Assert-Binary $binary $state.CurrentSHA256
    if (Assert-ManagedService $state) {
        Invoke-AgentHelper $binary @('-service-name',$ServiceName,'-service-recovery','disable')
        Stop-ManagedService $ServiceName
        & "$env:SystemRoot\System32\sc.exe" delete $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Service deletion failed.' }
    }
    $user = Assert-ManagedAccount $state
    if ($user) {
        Invoke-AgentHelper $binary @('-service-right','revoke','-service-account',$state.Username)
        if ($RemoveAccount) { Remove-LocalUser -Name $state.Username }
    }
    if ($RemoveEventSource -and $state.EventSourceOwned) {
        $eventPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\' + $ServiceName
        if (Test-Path -LiteralPath $eventPath) { Invoke-AgentHelper $binary @('-service-name',$ServiceName,'-event-source','remove') }
        $state.EventSourceOwned = $false; Save-State $state
    }
    Write-Output ('Removed service ' + $ServiceName + '. Binaries, configuration, identity, profiles and test/user data are preserved.')
} finally { $lock.ReleaseMutex(); $lock.Dispose() }
