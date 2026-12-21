# Run from an elevated PowerShell session. This removes the service, pairing handler and encrypted local device credential.
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open PowerShell using Run as administrator, then run this script again.'
}

$service = Get-Service -Name 'CyberDefenceAIAgent' -ErrorAction SilentlyContinue
if ($service) {
    Stop-Service $service.Name -Force -ErrorAction SilentlyContinue
    sc.exe delete CyberDefenceAIAgent | Out-Null
    for ($i = 0; $i -lt 20; $i++) {
        if (-not (Get-Service -Name 'CyberDefenceAIAgent' -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 500
    }
}
Remove-Item 'HKLM:\Software\Classes\cyberdefenceai' -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $env:ProgramData 'CyberDefenceAI') -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $env:ProgramFiles 'Cyber Defence AI Agent') -Recurse -Force -ErrorAction SilentlyContinue
Write-Host 'Agent service, pairing handler, program files and encrypted local credential removed.'
