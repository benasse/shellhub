#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CommonScriptPath,
    [Parameter(Mandatory)][string]$InstallScriptPath,
    [Parameter(Mandatory)][string]$BinaryPath,
    [Parameter(Mandatory)][string]$SHA256,
    [Parameter(Mandatory)][string]$KeyTestsPath
)
. $CommonScriptPath
Assert-Administrator
$trustedBinary = Assert-Binary $BinaryPath $SHA256
$run = [Guid]::NewGuid().ToString('N')
$root = 'C:\ProgramData\ShellHub-ACL-Qualification-' + $run
$probeName = 'shprobe' + $run.Substring(0,8)
$installName = 'shagent' + $run.Substring(0,8)
$serviceName = 'ShellHubACL' + $run.Substring(0,8)
$description = 'SH ACL ' + $run
$probeUser = $null
$password = $null
$token = $null
$held = $null
$failed = $false
try {
    if ((Test-Path -LiteralPath $root) -or (Get-LocalUser -Name $probeName -ErrorAction SilentlyContinue) -or (Get-LocalUser -Name $installName -ErrorAction SilentlyContinue) -or (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { throw 'Qualification resources already exist.' }
    New-ProtectedDirectory $root -Binary $trustedBinary
    [IO.File]::WriteAllText((Join-Path $root '.qualification-owner'),$run)
    $compiler = Join-Path $root 'compiler'
    New-ProtectedDirectory $compiler -Binary $trustedBinary
    # This qualification helper compiles only inside its protected test root,
    # never in a preexisting personal TEMP. Production installation uses Go.
    $parameters = New-Object CodeDom.Compiler.CompilerParameters
    $parameters.GenerateInMemory = $true
    $null = $parameters.ReferencedAssemblies.Add("System.dll")
    $null = $parameters.ReferencedAssemblies.Add("System.Core.dll")
    $null = $parameters.ReferencedAssemblies.Add("System.Security.dll")
    $parameters.TempFiles = New-Object CodeDom.Compiler.TempFileCollection($compiler,$false)
    try {
        if (!('ShellHub.ACLQualification.Probe' -as [type])) {
            Add-Type -CompilerParameters $parameters -TypeDefinition @'
using System;
using System.IO;
using System.ComponentModel;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
namespace ShellHub.ACLQualification {
    public static class Probe {
        [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern bool LogonUser(string user,string domain,IntPtr password,int type,int provider,out SafeAccessTokenHandle token);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
        static extern SafeFileHandle CreateFile(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
        public static SafeAccessTokenHandle Logon(string user,string domain,SecureString password) {
            IntPtr clear=Marshal.SecureStringToGlobalAllocUnicode(password);
            try {
                SafeAccessTokenHandle token;
                if(!LogonUser(user,domain,clear,2,0,out token)) throw new Win32Exception(Marshal.GetLastWin32Error());
                return token;
            } finally { Marshal.ZeroFreeGlobalAllocUnicode(clear); }
        }
        static void AssertStandard() {
            if(new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) throw new Exception("Probe must use a different, non-admin token");
        }
        public static SafeFileHandle HoldDirectory(SafeAccessTokenHandle token,string path) {
            using(WindowsIdentity.Impersonate(token.DangerousGetHandle())) {
                AssertStandard();
                Directory.CreateDirectory(path);
                var acl=Directory.GetAccessControl(path);
                acl.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User,FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
                Directory.SetAccessControl(path,acl);
                var handle=CreateFile(path,0x40000,7,IntPtr.Zero,3,0x02000000,IntPtr.Zero);
                if(handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                return handle;
            }
        }
        public static bool CanRead(SafeAccessTokenHandle token,string path) {
            using(WindowsIdentity.Impersonate(token.DangerousGetHandle())) {
                AssertStandard();
                try { byte[] data=File.ReadAllBytes(path);Array.Clear(data,0,data.Length);return true; }
                catch(UnauthorizedAccessException) { return false; }
            }
        }
        public static bool CanWrite(SafeAccessTokenHandle token,string path) {
            using(WindowsIdentity.Impersonate(token.DangerousGetHandle())) {
                AssertStandard();
                try { using(File.Open(path,FileMode.Open,FileAccess.Write,FileShare.Read)) {} return true; }
                catch(UnauthorizedAccessException) { return false; }
            }
        }
    }
}
'@
        }
    } finally { $parameters.TempFiles.Delete() }
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes); $password = ConvertTo-SecureString (([Convert]::ToBase64String($bytes))+'aA1!') -AsPlainText -Force } finally { $rng.Dispose(); [Array]::Clear($bytes,0,$bytes.Length) }
    $probeUser = New-LocalUser -Name $probeName -Password $password -Description $description -AccountNeverExpires
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $probeUser
    $sid = $probeUser.SID
    # The standard account can precreate children, but cannot change the root
    # DACL or delete its other children. No profile or interactive process is needed.
    $acl = Get-Acl -LiteralPath $root
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')))
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'WriteData,AppendData','None','None','Allow')))
    Set-Acl -LiteralPath $root -AclObject $acl
    $token = [ShellHub.ACLQualification.Probe]::Logon($probeName,$env:COMPUTERNAME,$password)
    $held = [ShellHub.ACLQualification.Probe]::HoldDirectory($token,(Join-Path $root 'attacker-data'))
    $expectedFailure = $false
    try {
        & $InstallScriptPath -ServerAddress 'https://shellhub.example.com' -TenantID '00000000-0000-4000-0000-000000000001' -Username $installName -ServiceName $serviceName -InstallDirectory (Join-Path $root 'agent') -DataDirectory (Join-Path $root 'attacker-data') -BinaryPath $BinaryPath -SHA256 $SHA256 -NoStart
    } catch { if ($_.Exception.Message -like '*existing unmanaged directory*') { $expectedFailure=$true } else { throw } }
    if (!$expectedFailure -or (Test-Path -LiteralPath (Join-Path $root 'agent')) -or (Test-Path -LiteralPath (Join-Path $root 'attacker-data\config.env')) -or (Get-LocalUser -Name $installName -ErrorAction SilentlyContinue) -or (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) { throw 'Installer adopted an attacker-owned directory or created side effects.' }
    'PASS installer refuses an empty attacker-owned directory with a live WRITE_DAC handle'
    try { New-ProtectedDirectory (Join-Path $root 'attacker-data') -Binary $trustedBinary; throw 'Atomic creation adopted an existing directory.' } catch { if ($_.Exception.Message -eq 'Atomic creation adopted an existing directory.') { throw } }
    'PASS native exclusive creation refuses a preexisting directory'
    New-ProtectedDirectory (Join-Path $root 'protected') -Binary $trustedBinary
    [IO.File]::WriteAllText((Join-Path $root 'protected\config.env'),'unchanged')
    New-ProtectedDirectory (Join-Path $root 'console') -Binary $trustedBinary
    $consoleACL=Get-Acl -LiteralPath (Join-Path $root 'console')
    $consoleACL.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')))
    Set-Acl -LiteralPath (Join-Path $root 'console') -AclObject $consoleACL
    $env:SHELLHUB_KEY_TEST_PATH=Join-Path $root 'console\console.key'
    try { & $KeyTestsPath '-test.run=^TestWindowsKeyAtRequestedPath$'; if ($LASTEXITCODE -ne 0) { throw 'Console key creation failed.' } } finally { Remove-Item Env:\SHELLHUB_KEY_TEST_PATH }
    if ([ShellHub.ACLQualification.Probe]::CanRead($token,(Join-Path $root 'console\console.key'))) { throw 'Standard user read the console key.' }
    if ([ShellHub.ACLQualification.Probe]::CanWrite($token,(Join-Path $root 'console\console.key'))) { throw 'Standard user could overwrite the console key.' }
    if ([ShellHub.ACLQualification.Probe]::CanWrite($token,(Join-Path $root 'protected\config.env'))) { throw 'Standard user could overwrite protected configuration.' }
    if ([IO.File]::ReadAllText((Join-Path $root 'protected\config.env')) -cne 'unchanged') { throw 'Configuration was modified.' }
    'PASS a different standard user cannot read/write the console key or replace protected configuration'
} catch { $failed=$true; throw } finally {
    if ($held) { $held.Dispose() }
    if ($token) { $token.Dispose() }
    $unexpectedState = Join-Path $root 'attacker-data\installation.json'
    if (Test-Path -LiteralPath $unexpectedState) {
        $owned = Get-ManagedState (Join-Path $root 'attacker-data') $serviceName
        if ($owned.Username -cne $installName -or $owned.InstallDirectory -ine (Join-Path $root 'agent')) { throw 'Unexpected installation ownership during qualification cleanup.' }
        & (Join-Path (Split-Path $InstallScriptPath -Parent) 'uninstall.ps1') -DataDirectory (Join-Path $root 'attacker-data') -ServiceName $serviceName -RemoveAccount -RemoveEventSource
    }
    if ($probeUser) {
        $existing=Get-LocalUser -Name $probeName -ErrorAction SilentlyContinue
        if ($existing -and $existing.SID.Value -eq $probeUser.SID.Value -and $existing.Description -ceq $description) { Remove-LocalUser -Name $probeName }
    }
    if ($password) { $password.Dispose() }
    if (!$failed -and (Test-Path -LiteralPath $root)) {
        if ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint -or [IO.File]::ReadAllText((Join-Path $root '.qualification-owner')) -cne $run) { throw 'Qualification ownership mismatch.' }
        foreach($file in @('console\console.key','protected\config.env','.qualification-owner')) { $path=Join-Path $root $file; if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path} }
        foreach($file in @(Get-ChildItem -LiteralPath $compiler -Force -File)){if($file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected compiler file reparse point'};Remove-Item -LiteralPath $file.FullName}
        foreach($dir in @('console','protected','attacker-data','compiler')) { [IO.Directory]::Delete((Join-Path $root $dir),$false) }
        [IO.Directory]::Delete($root,$false)
    }
}
