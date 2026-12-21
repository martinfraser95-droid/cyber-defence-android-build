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
$pairSource = Join-Path $PSScriptRoot 'Pair-Agent.ps1'
if (-not (Test-Path $pairSource)) {
    throw 'Missing Pair-Agent.ps1. Download and extract the complete Windows agent package.'
}

$root = Join-Path $env:ProgramFiles 'Cyber Defence AI Agent'
New-Item -ItemType Directory -Force -Path $root | Out-Null
Copy-Item -Path (Join-Path $published '*') -Destination $root -Recurse -Force
Copy-Item -Path $pairSource -Destination (Join-Path $root 'Pair-Agent.ps1') -Force
$exe = Join-Path $root 'CyberDefence.WindowsAgent.exe'

& $exe --self-test
if ($LASTEXITCODE -ne 0) {
    throw 'Windows posture self-test failed. Agent was not installed.'
}

# Restrict the DPAPI LocalMachine configuration directory before any credential is written.
$cfg = Join-Path $env:ProgramData 'CyberDefenceAI'
New-Item -ItemType Directory -Force -Path $cfg | Out-Null
icacls $cfg /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'Could not secure the device configuration directory.'
}

# Register the one-use pairing link handler for this computer.
$protocolPath = 'HKLM:\Software\Classes\cyberdefenceai'
$commandPath = Join-Path $protocolPath 'shell\open\command'
New-Item -Path $protocolPath -Force | Out-Null
Set-Item -Path $protocolPath -Value 'URL:Cyber Defence AI secure device pairing'
New-ItemProperty -Path $protocolPath -Name 'URL Protocol' -Value '' -PropertyType String -Force | Out-Null
New-Item -Path $commandPath -Force | Out-Null
$powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$pairScript = Join-Path $root 'Pair-Agent.ps1'
$handler = '"{0}" -NoProfile -ExecutionPolicy Bypass -File "{1}" "%1"' -f $powerShell, $pairScript
Set-Item -Path $commandPath -Value $handler

$service = Get-Service -Name 'CyberDefenceAIAgent' -ErrorAction SilentlyContinue
if ($service) {
    Stop-Service $service.Name -Force -ErrorAction SilentlyContinue
    sc.exe delete CyberDefenceAIAgent | Out-Null
    for ($i = 0; $i -lt 20; $i++) {
        if (-not (Get-Service -Name 'CyberDefenceAIAgent' -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 500
    }
    if (Get-Service -Name 'CyberDefenceAIAgent' -ErrorAction SilentlyContinue) {
        throw 'The previous Windows service could not be removed.'
    }
}

New-Service -Name 'CyberDefenceAIAgent' -BinaryPathName ('"' + $exe + '"') -DisplayName 'Cyber Defence AI Agent' -StartupType Automatic | Out-Null
Start-Service -Name 'CyberDefenceAIAgent'
$service = Get-Service -Name 'CyberDefenceAIAgent' -ErrorAction Stop
$service.WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
$service.Refresh()
if ($service.Status -ne 'Running') {
    throw 'Windows service failed to start. Check Event Viewer.'
}

Write-Host 'Installed. Sign in to your CyberDefence AI dashboard, add a Windows computer, then choose Open app and connect computer.'
