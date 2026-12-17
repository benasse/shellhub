#requires -Version 5.1
[CmdletBinding()]
param(
 [Parameter(Mandatory)][string]$CommonScriptPath,
 [Parameter(Mandatory)][string]$BinaryPath,
 [Parameter(Mandatory)][string]$SHA256,
 [Parameter(Mandatory)][string]$ProbePath,
 [Parameter(Mandatory)][string]$ServerAddress,
 [Parameter(Mandatory)][guid]$TenantID,
 [Parameter(Mandatory)][string]$Namespace,
 [Parameter(Mandatory)][string]$RelayAddress,
 [Parameter(Mandatory)][string]$Fingerprint,
 [Parameter(Mandatory)][string]$StatePath
)
. $CommonScriptPath
Assert-Administrator
$binary=Assert-Binary $BinaryPath $SHA256
if(Test-Path -LiteralPath $StatePath){throw 'Qualification state already exists'}
$run=[guid]::NewGuid().ToString('N')
$root='C:\ProgramData\ShellHub-Password-Qualification-'+$run
$userName='shpw'+$run.Substring(0,8)
$serviceName='ShellHubPwd'+$run.Substring(0,8)
$hostName='pwtest-'+$run.Substring(0,8)
$description='SH PW '+$run
$user=$null;$password=$null;$probe=$null;$serviceOwned=$false;$eventOwned=$false;$rightOwned=$false
$metadata=[ordered]@{Run=$run;Root=$root;Username=$userName;ServiceName=$serviceName;DeviceName=$hostName;Phase='creating';AccountSID='';MAC='';Success=$false;CleanupComplete=$false}
try {
 if((Test-Path -LiteralPath $root) -or (Get-LocalUser -Name $userName -ErrorAction SilentlyContinue) -or (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)){throw 'Qualification resources exist'}
 New-ProtectedDirectory $root -Binary $binary
 [IO.File]::WriteAllText((Join-Path $root '.password-qualification'),$run)
 $data=Join-Path $root 'data';New-ProtectedDirectory $data -Binary $binary
 $bytes=New-Object byte[] 32;$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
 try{$rng.GetBytes($bytes);$password=ConvertTo-SecureString (([Convert]::ToBase64String($bytes))+'aA1!') -AsPlainText -Force}finally{$rng.Dispose();[Array]::Clear($bytes,0,$bytes.Length)}
 $user=New-LocalUser -Name $userName -Password $password -Description $description -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword
 Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $user
 $credential=New-Object Management.Automation.PSCredential(($env:COMPUTERNAME+'\'+$userName),$password)
 Initialize-AccountProfile $user $credential
 $metadata.AccountSID=$user.SID.Value
 $mac='02:'+($run.Substring(0,10) -replace '(.{2})(?!$)','$1:')
 $metadata.MAC=$mac
 # Persist a MAC unique to this fixture before starting; never reuse production
 # identity or change the production account/service password.
 [IO.File]::WriteAllText((Join-Path $data 'device.key.identity'),$mac+[Environment]::NewLine)
 $config=@(
  'SHELLHUB_SERVER_ADDRESS='+$ServerAddress
  'SHELLHUB_TENANT_ID='+$TenantID.ToString()
  'SHELLHUB_TRANSPORT_VERSION=2'
  'SHELLHUB_WINDOWS_USERNAME='+$userName
  'SHELLHUB_PRIVATE_KEY='+(Join-Path $data 'device.key')
  'SHELLHUB_PREFERRED_HOSTNAME='+$hostName
 ) -join [Environment]::NewLine
 $configPath=Join-Path $data 'config.env';Write-AtomicText $configPath ($config+[Environment]::NewLine)
 Invoke-AgentHelper $binary @('-service-right','grant','-service-account',$userName);$rightOwned=$true
 Invoke-AgentHelper $binary @('-service-name',$serviceName,'-event-source','install');$eventOwned=$true
 $command='"'+$binary+'" -service -service-name "'+$serviceName+'" -config-file "'+$configPath+'"'
 New-Service -Name $serviceName -DisplayName $serviceName -Description $description -BinaryPathName $command -Credential $credential -StartupType Manual | Out-Null
 $serviceOwned=$true
 Start-Service -Name $serviceName;Wait-ServiceRunning $serviceName
 $public=Join-Path $root 'client.pub';$signal=Join-Path $root 'continue'
 $start=New-Object Diagnostics.ProcessStartInfo
 $start.FileName=$ProbePath
 $start.Arguments='-address '+$RelayAddress+' -login '+$userName+'@'+$Namespace+'.'+$hostName+' -username '+$userName+' -sid '+$user.SID.Value+' -fingerprint '+$Fingerprint+' -public-key '+$public+' -continue-file '+$signal
 $start.UseShellExecute=$false;$start.CreateNoWindow=$true;$start.RedirectStandardInput=$true;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
 $probe=New-Object Diagnostics.Process;$probe.StartInfo=$start;$null=$probe.Start();$null=$probe.Handle
 $stdout=$probe.StandardOutput.ReadToEndAsync();$stderr=$probe.StandardError.ReadToEndAsync()
 $clear=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($password)
 try{$wire=@{Password=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($clear)} | ConvertTo-Json -Compress;$probe.StandardInput.Write($wire);$wire=$null}finally{[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($clear);$probe.StandardInput.Close()}
 $metadata.Phase='waiting-authorization';Write-AtomicText $StatePath ($metadata | ConvertTo-Json)
 if(!$probe.WaitForExit(360000)){$probe.Kill();$probe.WaitForExit();throw 'Password qualification timed out'}
 $probe.WaitForExit();$code=$probe.ExitCode
 $stdout.Result
 if($code -ne 0){$stderr.Result;throw ('Password probe failed: '+$code)}
 $metadata.Success=$true;$metadata.Phase='passed'
} finally {
 if($probe){if(!$probe.HasExited){$probe.Kill();$probe.WaitForExit()};$probe.Dispose()}
 if($serviceOwned){$svc=Get-CimInstance Win32_Service -Filter ("Name='"+$serviceName+"'");if($svc.Description -cne $description){throw 'Test service ownership mismatch'};Stop-ManagedService $serviceName;& "$env:SystemRoot\System32\sc.exe" delete $serviceName | Out-Null;if($LASTEXITCODE -ne 0){throw 'Test service deletion failed'}}
 if($rightOwned){Invoke-AgentHelper $binary @('-service-right','revoke','-service-account',$userName)}
 if($eventOwned){Invoke-AgentHelper $binary @('-service-name',$serviceName,'-event-source','remove')}
 if($user){
  $current=Get-LocalUser -Name $userName -ErrorAction SilentlyContinue
  if($current -and $current.SID.Value -eq $user.SID.Value -and $current.Description -ceq $description){Remove-LocalUser -Name $userName}
  for($i=0;$i -lt 50;$i++){$profile=Get-CimInstance Win32_UserProfile -Filter ("SID='"+$user.SID.Value+"'");if(!$profile -or !$profile.Loaded){break};Start-Sleep -Milliseconds 100}
  if($profile){$expected='C:\Users\'+$userName;if($profile.Special -or [IO.Path]::GetFullPath($profile.LocalPath) -ine $expected){throw 'Test profile ownership mismatch'};if($profile.Loaded){$metadata.ProfileRetained=$user.SID.Value}else{Remove-CimInstance -InputObject $profile}}
 }
 if($password){$password.Dispose()}
 $metadata.Phase='finished';$metadata.CleanupComplete=(!$metadata.Contains('ProfileRetained'))
 if(Test-Path -LiteralPath $root){
  if([IO.File]::ReadAllText((Join-Path $root '.password-qualification')) -cne $run -or (Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Test root ownership mismatch'}
  foreach($name in @('client.pub','client.pub.fingerprint','continue','continue.key-used','continue.revoked','.password-qualification')){$file=Join-Path $root $name;if(Test-Path -LiteralPath $file){if((Get-Item -LiteralPath $file).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Test file reparse point'};Remove-Item -LiteralPath $file}}
  foreach($name in @('config.env','device.key','device.key.identity','agent.log','agent.log.1')){$file=Join-Path $root ('data\'+$name);if(Test-Path -LiteralPath $file){if((Get-Item -LiteralPath $file).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Test data reparse point'};Remove-Item -LiteralPath $file}}
  [IO.Directory]::Delete((Join-Path $root 'data'),$false);[IO.Directory]::Delete($root,$false)
 }
 Write-AtomicText $StatePath ($metadata | ConvertTo-Json)
}
