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

# The service credential is machine-protected and writable only by SYSTEM/Administrators.
# Elevate the short pairing operation so the one-use code can be redeemed and stored securely.
$arguments = @('--pair-url', ('"' + $PairingUrl + '"'))
$process = Start-Process -FilePath $exe -ArgumentList $arguments -Verb RunAs -Wait -PassThru
if ($process.ExitCode -ne 0) {
    throw 'The computer could not be connected. Create a fresh connection link from your dashboard and try again.'
}

$service = Get-Service -Name 'CyberDefenceAIAgent' -ErrorAction SilentlyContinue
if (-not $service) {
    throw 'The agent service is not installed. Run Install-Agent.ps1 first.'
}
Restart-Service -Name 'CyberDefenceAIAgent' -Force
Write-Host 'Computer connected. Return to your dashboard to confirm its status.'
