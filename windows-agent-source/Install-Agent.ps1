# Run from an elevated PowerShell session on 64-bit Windows.
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open PowerShell using Run as administrator, then run this script again.'
}
if (-not [Environment]::Is64BitOperatingSystem) {
    throw 'This build requires 64-bit Windows.'
}

$published = Join-Path $PSScriptRoot 'publish'
$sourceExe = Join-Path $published 'CyberDefence.WindowsAgent.exe'
if (-not (Test-Path $sourceExe)) {
    throw 'Missing publish\CyberDefence.WindowsAgent.exe. Extract the complete Windows agent package before installing.'
}

$root = Join-Path $env:ProgramFiles 'Cyber Defence AI Agent'
New-Item -ItemType Directory -Force -Path $root | Out-Null
Copy-Item -Path (Join-Path $published '*') -Destination $root -Recurse -Force
$exe = Join-Path $root 'CyberDefence.WindowsAgent.exe'

& $exe --self-test
if ($LASTEXITCODE -ne 0) {
    throw 'Windows posture self-test failed. Agent was not installed.'
}

# Restrict the DPAPI LocalMachine blob directory before the sensor key is written.
$cfg = Join-Path $env:ProgramData 'CyberDefenceAI'
New-Item -ItemType Directory -Force -Path $cfg | Out-Null
icacls $cfg /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'Could not secure the sensor-key storage directory.'
}

$secureKey = Read-Host 'Enter the sensor key for this Windows device' -AsSecureString
$bstr = [IntPtr]::Zero
$plainKey = $null
try {
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureKey)
    $plainKey = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    if ([string]::IsNullOrWhiteSpace($plainKey) -or $plainKey.Length -lt 20) {
        throw 'Sensor key is missing or invalid.'
    }
    $env:CYBER_SENSOR_KEY = $plainKey
    & $exe --configure 'https://tkronsciequupvzcezue.supabase.co/functions/v1/agent-heartbeat'
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not encrypt and save the sensor key.'
    }
}
finally {
    Remove-Item Env:CYBER_SENSOR_KEY -ErrorAction SilentlyContinue
    if ($bstr -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
    if ($secureKey) { $secureKey.Dispose() }
    $plainKey = $null
}

if (-not (Test-Path (Join-Path $cfg 'agent.bin'))) {
    throw 'Encrypted agent configuration was not created.'
}

$svc = Get-Service -Name 'CyberDefenceAIAgent' -ErrorAction SilentlyContinue
if ($svc) {
    Stop-Service $svc.Name -Force -ErrorAction SilentlyContinue
    sc.exe delete CyberDefenceAIAgent | Out-Null
    Start-Sleep -Seconds 2
}
sc.exe create CyberDefenceAIAgent binPath= "`"$exe`"" start= auto obj= LocalSystem display= "Cyber Defence AI Agent" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'Could not register the Windows service.'
}
sc.exe description CyberDefenceAIAgent 'Cyber Defence AI Windows device posture agent.' | Out-Null
sc.exe start CyberDefenceAIAgent | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'Windows service failed to start. Check Event Viewer.'
}

Write-Host 'Installed. Verify with Get-Service CyberDefenceAIAgent.'
