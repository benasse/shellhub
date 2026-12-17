# Shared by the elevated Windows PowerShell 5.1 lifecycle scripts.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:Owner = 'ShellHub.Agent.Windows/v1'
function Assert-Administrator {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess -or !([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Use an elevated 64-bit Windows PowerShell 5.1.' }
}
function Assert-Name([string]$Name) {
    if ($Name -notmatch '^[A-Za-z][A-Za-z0-9-]{0,63}$') { throw 'Invalid service name.' }
}
function Assert-LocalPath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.IndexOfAny([char[]]@(34,13,10)) -ge 0) { throw 'An absolute local drive path is required.' }
    if ($Path.Substring(2).Contains(':')) { throw 'Alternate data streams are not allowed in managed paths.' }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($full.Length -le 3) { throw 'A drive root cannot be an installation directory.' }
    $drive = New-Object IO.DriveInfo([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'Managed paths require a fixed local drive.' }
    $probe = $full
    while ($probe.Length -gt 3) {
        if (Test-Path -LiteralPath $probe) {
            $item = Get-Item -LiteralPath $probe -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse points are not allowed in managed paths.' }
        }
        $probe = [IO.Path]::GetDirectoryName($probe)
    }
    return $full
}
function Enter-InstallationLock([string]$Name) {
    Assert-Administrator; Assert-Name $Name
    $mutex = New-Object Threading.Mutex($false, ('Global\ShellHub-Install-' + $Name))
    try { $acquired = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $acquired = $true }
    if (!$acquired) { $mutex.Dispose(); throw 'Another lifecycle operation is running.' }
    return $mutex
}
function Write-AtomicText([string]$Path, [string]$Text) {
    $temp = $Path + '.tmp-' + [Guid]::NewGuid().ToString('N')
    try {
        [IO.File]::WriteAllText($temp, $Text, (New-Object Text.UTF8Encoding($false)))
        if (Test-Path -LiteralPath $Path) { [IO.File]::Replace($temp, $Path, [NullString]::Value) } else { [IO.File]::Move($temp, $Path) }
    } finally { if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp } }
}
function Save-State($State) { Write-AtomicText (Join-Path $State.DataDirectory 'installation.json') ($State | ConvertTo-Json -Depth 5) }
function Get-TrustedFilesystemSIDs {
    # Local administrators already control the agent. Do not equate any other
    # owner with a trusted owner merely because its current DACL looks safe:
    # an owner (or an old WRITE_DAC handle) can restore access afterwards.
    $trusted = @{'S-1-5-18'=$true; 'S-1-5-32-544'=$true}
    $trusted[[Security.Principal.WindowsIdentity]::GetCurrent().User.Value] = $true
    $trusted['S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'] = $true # TrustedInstaller
    foreach ($member in @(Get-LocalGroupMember -SID 'S-1-5-32-544')) { $trusted[$member.SID.Value] = $true }
    return $trusted
}
function Assert-ProtectedItem([string]$Path, [switch]$Ancestor, [switch]$Private) {
    if (!$Ancestor -or $Path.Length -gt 3) { $null = Assert-LocalPath $Path }
    $item = Get-Item -LiteralPath $Path -Force
    $acl = Get-Acl -LiteralPath $Path
    $raw = New-Object Security.AccessControl.RawSecurityDescriptor($acl.GetSecurityDescriptorBinaryForm(),0)
    if ($null -eq $raw.DiscretionaryAcl) { throw "Null filesystem DACL: $Path" }
    foreach ($entry in $raw.DiscretionaryAcl) {
        if ([int]$entry.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly) { continue }
        if ($entry.AceType -notin @([Security.AccessControl.AceType]::AccessAllowed,[Security.AccessControl.AceType]::AccessDenied)) { throw "Unsupported filesystem ACL entry: $Path" }
    }
    $trusted = Get-TrustedFilesystemSIDs
    if (!$trusted.ContainsKey($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value)) { throw "Untrusted filesystem owner: $Path" }
    $dangerous = [int64][Security.AccessControl.FileSystemRights]'ChangePermissions,TakeOwnership,Delete,DeleteSubdirectoriesAndFiles'
    if (!$Ancestor) { $dangerous = $dangerous -bor [int64][Security.AccessControl.FileSystemRights]'WriteData,AppendData,WriteAttributes,WriteExtendedAttributes' }
    if ($Private) { $dangerous = $dangerous -bor [int64][Security.AccessControl.FileSystemRights]::ReadData -bor 0x80000000L }
    $dangerous = $dangerous -bor 0x40000000L -bor 0x10000000L
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ([int]$rule.PropagationFlags -band [int][Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if ($rule.AccessControlType -eq 'Allow' -and !$trusted.ContainsKey($rule.IdentityReference.Value) -and ([int64]$rule.FileSystemRights -band $dangerous)) { throw "Unsafe filesystem permissions: $Path" }
    }
}
function Assert-TrustedAncestors([string]$Path) {
    $parent = [IO.Path]::GetDirectoryName($Path)
    while ($parent) {
        if (!(Test-Path -LiteralPath $parent -PathType Container)) { throw "Parent directory must already exist: $parent" }
        # A drive root is permitted as an ancestor, never as a managed target.
        Assert-ProtectedItem $parent -Ancestor
        if ($parent.Length -le 3) { break }
        $parent = [IO.Path]::GetDirectoryName($parent)
    }
}
function New-ProtectedDirectory([string]$Path, [string]$Binary) {
    if (!$Binary) { throw "A verified agent binary is required to create a protected directory." }
    $full = Assert-LocalPath $Path
    Assert-TrustedAncestors $full
    # The verified native helper uses CreateDirectoryW with its security
    # descriptor at creation. No Add-Type compilation in an untrusted TEMP.
    Invoke-AgentHelper $Binary @('-create-protected-directory',$full)
    Assert-ProtectedItem $full
}
function Assert-Binary([string]$Path, [string]$SHA256) {
    if ($SHA256 -notmatch '^[0-9a-fA-F]{64}$') { throw 'Supply the expected SHA256 from a trusted source.' }
    $full = Assert-LocalPath (Get-Item -LiteralPath $Path -Force).FullName
    if ((Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash -ne $SHA256) { throw 'Binary SHA256 mismatch.' }
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $full; $start.Arguments = '-version'; $start.UseShellExecute = $false; $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
    $process = New-Object Diagnostics.Process
    $process.StartInfo = $start
    try {
        $null = $process.Start(); $stdout = $process.StandardOutput.ReadToEndAsync(); $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(10000)) { $process.Kill(); throw 'Binary version probe timed out.' }
        if ($process.ExitCode -ne 0 -or $stdout.Result.Trim() -notmatch '^ShellHub Agent Windows \S+$') { throw 'Not a supported ShellHub Windows executable.' }
    } finally { $process.Dispose() }
    return $full
}
function Invoke-AgentHelper([string]$Binary, [string[]]$Arguments) {
    & $Binary @Arguments
    if ($LASTEXITCODE -ne 0) { throw 'Windows agent helper failed.' }
}
function Get-ServiceCommand($State) { return ('"' + (Join-Path $State.InstallDirectory 'shellhub-agent.exe') + '" -service -service-name "' + $State.ServiceName + '" -config-file "' + (Join-Path $State.DataDirectory 'config.env') + '"') }
function Assert-ManagedAccount($State) {
    $user = Get-LocalUser -Name $State.Username -ErrorAction SilentlyContinue
    if ($user -and ($user.SID.Value -ne $State.AccountSID -or $user.Description -ne ('ShellHub ' + $State.InstallID))) { throw 'Refusing an unmanaged or replaced local account.' }
    return $user
}
function Assert-ManagedService($State) {
    $service = Get-CimInstance Win32_Service -Filter ("Name='" + $State.ServiceName + "'")
    if ($service) {
        $logins = @(('.\' + $State.Username), ($env:COMPUTERNAME + '\' + $State.Username))
        if ($service.PathName -ine (Get-ServiceCommand $State) -or $service.StartName -notin $logins -or $service.Description -ne ('ShellHub Agent managed ' + $State.InstallID)) { throw 'Refusing an unmanaged or changed Windows service.' }
    }
    return $service
}
function Get-ManagedState([string]$DataDirectory, [string]$ServiceName) {
    $data = Assert-LocalPath $DataDirectory
    Assert-TrustedAncestors $data
    Assert-ProtectedItem $data
    Assert-ProtectedItem (Join-Path $data 'installation.json') -Private
    $state = Get-Content -LiteralPath (Join-Path $data 'installation.json') -Raw | ConvertFrom-Json
    if ($state.Owner -ne $script:Owner -or $state.ServiceName -cne $ServiceName -or $state.DataDirectory -ine $data -or $state.InstallID -notmatch '^[0-9a-f-]{36}$') { throw 'Managed installation metadata mismatch.' }
    $install = Assert-LocalPath $state.InstallDirectory
    Assert-TrustedAncestors $install
    Assert-ProtectedItem $install
    Assert-ProtectedItem (Join-Path $install '.shellhub-installation.json') -Private
    $marker = Get-Content -LiteralPath (Join-Path $install '.shellhub-installation.json') -Raw | ConvertFrom-Json
    if ($marker.Owner -ne $script:Owner -or $marker.InstallID -cne $state.InstallID) { throw 'Binary directory ownership mismatch.' }
    foreach ($name in @('config.env','device.key','device.key.identity')) {
        $file = Join-Path $data $name
        if (Test-Path -LiteralPath $file) { Assert-ProtectedItem $file -Private }
    }
    $null = Assert-ManagedAccount $state; $null = Assert-ManagedService $state
    return $state
}
function Wait-ServiceRunning([string]$Name, [int]$TimeoutSeconds = 30) {
    $service = Get-Service -Name $Name
    try { $service.WaitForStatus('Running', [TimeSpan]::FromSeconds($TimeoutSeconds)) } finally { $service.Dispose() }
    $deadline = [DateTime]::UtcNow.AddSeconds(3)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ((Get-Service -Name $Name).Status -ne 'Running') { throw 'Service exited during startup validation.' }
        Start-Sleep -Milliseconds 200
    }
}
function Stop-ManagedService([string]$Name) {
    $service = Get-Service -Name $Name
    try { if ($service.Status -ne 'Stopped') { Stop-Service -Name $Name; $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) } } finally { $service.Dispose() }
}
function Enable-ServiceRecovery($State, [string]$Binary) {
    Invoke-AgentHelper $Binary @('-service-name', $State.ServiceName, '-service-recovery', 'enable')
    & "$env:SystemRoot\System32\sc.exe" config $State.ServiceName 'start=' 'auto' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Automatic service startup configuration failed.' }
}
function Initialize-AccountProfile($User, $Credential) {
    $profileKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $User.SID.Value
    $profile = Get-ItemProperty -LiteralPath $profileKey -ErrorAction SilentlyContinue
    if (!$profile -or !(Test-Path -LiteralPath $profile.ProfileImagePath)) {
        $initializer = $null
        try {
            $initializer = Start-Process -FilePath "$PSHOME\powershell.exe" -ArgumentList @('-NoProfile','-NonInteractive','-Command','exit 0') -Credential $Credential -LoadUserProfile -WindowStyle Hidden -PassThru
            if (!$initializer.WaitForExit(15000)) { $initializer.Kill(); throw 'Profile initializer timed out.' }
        } finally { if ($initializer) { $initializer.Dispose() } }
        $profile = Get-ItemProperty -LiteralPath $profileKey -ErrorAction SilentlyContinue
        if (!$profile -or !(Test-Path -LiteralPath $profile.ProfileImagePath)) { throw 'Dedicated profile was not initialized.' }
    }
}
