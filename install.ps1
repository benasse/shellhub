#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ServerAddress,
    [Parameter(Mandatory)][Guid]$TenantID,
    [string]$Username = 'shellhub-agent',
    [string]$BinaryPath = (Join-Path $PSScriptRoot 'shellhub-agent.exe'),
    [Parameter(Mandatory)][string]$SHA256,
    [string]$ServiceName = 'ShellHubAgent',
    [string]$InstallDirectory = 'C:\Program Files\ShellHub',
    [string]$DataDirectory = 'C:\ProgramData\ShellHub',
    [ValidateSet(1,2)][int]$TransportVersion = 2,
    [string]$PreferredHostname = '',
    [switch]$NoStart
)
. "$PSScriptRoot\scripts\windows\common.ps1"
$lock = Enter-InstallationLock $ServiceName
try {
    $uri = $null
    if (![Uri]::TryCreate($ServerAddress, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https' -or !$uri.Host -or $uri.UserInfo -or $ServerAddress.IndexOfAny([char[]]@(13,10)) -ge 0) { throw 'ServerAddress must be HTTPS without embedded credentials.' }
    if ($TenantID -eq [Guid]::Empty) { throw 'TenantID must not be empty.' }
    if (!$Username -or $Username.Length -gt 20 -or $Username.Trim() -cne $Username -or $Username -match '[\\/"\[\]:;|=,+*?<>@\x00-\x1f]' -or $Username.EndsWith('.')) { throw 'Invalid dedicated local username.' }
    if ($PreferredHostname -and $PreferredHostname -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$') { throw 'Invalid preferred hostname.' }
    $source = Assert-Binary $BinaryPath $SHA256
    $install = Assert-LocalPath $InstallDirectory; $data = Assert-LocalPath $DataDirectory
    if ($install -ieq $data -or $install.StartsWith($data + '\', [StringComparison]::OrdinalIgnoreCase) -or $data.StartsWith($install + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Use separate binary and data directories.' }
    $statePath = Join-Path $data 'installation.json'
    $eventPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\' + $ServiceName
    if (Test-Path -LiteralPath $statePath) {
        $state = Get-ManagedState $data $ServiceName
        if ($state.InstallDirectory -ine $install -or $state.Username -cne $Username) { throw 'Existing installation parameters differ.' }
    } else {
        if (Get-LocalUser -Name $Username -ErrorAction SilentlyContinue) { throw 'Refusing an existing unmanaged local account.' }
        if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) { throw 'Refusing an existing unmanaged service.' }
        if (Test-Path -LiteralPath $eventPath) { throw 'Refusing an existing unmanaged event source.' }
        foreach ($path in @($install, $data)) {
            if ((Test-Path -LiteralPath $path) -and @(Get-ChildItem -LiteralPath $path -Force).Count) { throw 'Refusing a nonempty unmanaged directory.' }
        }
        foreach ($path in @($install, $data)) { $null = New-Item -ItemType Directory -Path $path -Force; Set-DirectoryProtection $path }
        $state = [pscustomobject]@{ Owner=$script:Owner; InstallID=[Guid]::NewGuid().ToString(); ServiceName=$ServiceName; Username=$Username; AccountSID=''; InstallDirectory=$install; DataDirectory=$data; CurrentSHA256=''; PreviousSHA256=''; EventSourceOwned=$false }
        Write-AtomicText (Join-Path $install '.shellhub-installation.json') (@{Owner=$script:Owner;InstallID=$state.InstallID} | ConvertTo-Json)
        Save-State $state
    }
    $config = @(
        'SHELLHUB_SERVER_ADDRESS=' + $ServerAddress
        'SHELLHUB_TENANT_ID=' + $TenantID.ToString()
        'SHELLHUB_TRANSPORT_VERSION=' + $TransportVersion
        'SHELLHUB_WINDOWS_USERNAME=' + $Username
        'SHELLHUB_PRIVATE_KEY=' + (Join-Path $data 'device.key')
        'SHELLHUB_PREFERRED_HOSTNAME=' + $PreferredHostname
    ) -join [Environment]::NewLine
    $configPath = Join-Path $data 'config.env'
    if (Test-Path -LiteralPath $configPath) {
        if ([IO.File]::ReadAllText($configPath).TrimEnd() -cne $config.TrimEnd()) { throw 'Existing configuration differs; it has been preserved.' }
    } else { Write-AtomicText $configPath ($config + [Environment]::NewLine) }
    $binary = Join-Path $install 'shellhub-agent.exe'
    if (Test-Path -LiteralPath $binary) {
        if ((Get-FileHash -LiteralPath $binary).Hash -ne $SHA256) { throw 'Use update.ps1 to replace an installed binary.' }
    } else { [IO.File]::Copy($source, $binary, $false) }
    $null = Assert-Binary $binary $SHA256
    $state.CurrentSHA256 = $SHA256.ToLowerInvariant(); Save-State $state
    $user = Assert-ManagedAccount $state
    $service = Assert-ManagedService $state
    if (!$service) {
        $random = New-Object byte[] 32; $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($random); $secret = ConvertTo-SecureString ([Convert]::ToBase64String($random) + 'aA1!') -AsPlainText -Force } finally { $rng.Dispose(); [Array]::Clear($random,0,$random.Length) }
        try {
            if ($user) { Set-LocalUser -Name $Username -Password $secret } else {
                $user = New-LocalUser -Name $Username -Password $secret -Description ('ShellHub ' + $state.InstallID) -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword
                $state.AccountSID = $user.SID.Value; Save-State $state
            }
            $admins = Get-LocalGroup -SID 'S-1-5-32-544'
            if (!@(Get-LocalGroupMember -Group $admins | Where-Object { $_.SID.Value -eq $user.SID.Value }).Count) { Add-LocalGroupMember -Group $admins -Member $user }
            $credential = New-Object Management.Automation.PSCredential(($env:COMPUTERNAME + '\' + $Username), $secret)
            Initialize-AccountProfile $user $credential
            Invoke-AgentHelper $binary @('-service-right','grant','-service-account',$Username)
            New-Service -Name $ServiceName -DisplayName ('ShellHub Agent (' + $ServiceName + ')') -Description ('ShellHub Agent managed ' + $state.InstallID) -BinaryPathName (Get-ServiceCommand $state) -Credential $credential -StartupType Automatic | Out-Null
        } finally { $secret.Dispose() }
    }
    if (!(Test-Path -LiteralPath $eventPath)) {
        Invoke-AgentHelper $binary @('-service-name',$ServiceName,'-event-source','install')
        $state.EventSourceOwned = $true; Save-State $state
    } elseif (!$state.EventSourceOwned) { throw 'Refusing an unmanaged event source.' }
    Enable-ServiceRecovery $state $binary
    if (!$NoStart) { Start-Service -Name $ServiceName; Wait-ServiceRunning $ServiceName }
    Write-Output ('Installed ' + $ServiceName + '; account and identity are managed; configuration: ' + $configPath)
} finally { $lock.ReleaseMutex(); $lock.Dispose() }
