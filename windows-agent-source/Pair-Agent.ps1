param(
    [Parameter(Mandatory = $true)]
    [string]$PairingUrl
)

$ErrorActionPreference = 'Stop'

if ($PairingUrl -notmatch '^cyberdefenceai://pair\?code=pair_[a-f0-9]{64}$') {
    throw 'This is not a valid Cyber Defence AI connection link.'
}

$exe = Join-Path $env:ProgramFiles 'Cyber Defence AI Agent\CyberDefence.WindowsAgent.exe'
if (-not (Test-Path $exe)) {
    throw 'Cyber Defence AI is not installed on this computer. Run Install-Agent.ps1 first.'
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # Elevate this short pairing action so DPAPI LocalMachine credentials and the service can be updated.
    $powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'), ('"' + $PairingUrl + '"'))
    $elevated = Start-Process -FilePath $powerShell -ArgumentList $arguments -Verb RunAs -Wait -PassThru
    exit $elevated.ExitCode
}

& $exe --pair-url $PairingUrl
if ($LASTEXITCODE -ne 0) {
    throw 'The computer could not be connected. Create a fresh connection link from your dashboard and try again.'
}

$service = Get-Service -Name 'CyberDefenceAIAgent' -ErrorAction SilentlyContinue
if (-not $service) {
    throw 'The agent service is not installed. Run Install-Agent.ps1 first.'
}
Restart-Service -Name 'CyberDefenceAIAgent' -Force
Write-Host 'Computer connected. Return to your dashboard to confirm its status.'
