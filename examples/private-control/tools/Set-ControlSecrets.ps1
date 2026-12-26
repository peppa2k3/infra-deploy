[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $VpsHost,
    [Parameter(Mandatory)][string] $PrivateKeyPath,
    [Parameter(Mandatory)][string] $KnownHostsPath,
    [ValidateRange(1,65535)][int] $Port = 22,
    [switch] $Apply,
    [switch] $Replace
)
$ErrorActionPreference = 'Stop'
$repo = 'peppa2k3/infra-control'
if ($VpsHost -notmatch '\A[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}\z') { throw 'Invalid SSH host (no user, scheme or port here)' }
$gh = (Get-Command gh -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$sshKeygen = (Get-Command ssh-keygen -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$keyPath = (Resolve-Path -LiteralPath $PrivateKeyPath).ProviderPath
$pinPath = (Resolve-Path -LiteralPath $KnownHostsPath).ProviderPath
if ((Get-Item -LiteralPath $keyPath).Length -gt 32768 -or (Get-Content -LiteralPath $keyPath -TotalCount 1) -ne '-----BEGIN OPENSSH PRIVATE KEY-----') {
    throw 'Expected a dedicated OpenSSH private key file'
}
$lookup = if ($Port -eq 22) { $VpsHost } else { "[$VpsHost]:$Port" }
$pins = @(& $sshKeygen -F $lookup -f $pinPath | Where-Object { $_ -and -not $_.StartsWith('#') })
if ($LASTEXITCODE -ne 0 -or $pins.Count -eq 0) { throw 'No verified host entry in selected known_hosts file' }
$private = & $gh api "repos/$repo" --jq '.private'
if ($LASTEXITCODE -ne 0 -or "$private".Trim() -ne 'true') { throw 'Cannot verify target is the private control repository' }
$existing = @(& $gh secret list --repo $repo --app actions --json name --jq '.[].name')
if ($LASTEXITCODE -ne 0) { throw 'Cannot list secret names in private control repo' }
$names = @('CONTROL_SSH_HOST','CONTROL_SSH_PORT','CONTROL_SSH_KEY','CONTROL_SSH_KNOWN_HOSTS')
$conflicts = @($names | Where-Object { $existing -contains $_ })
if ($conflicts.Count -and -not $Replace) { throw 'Control secrets already exist; use -Replace only after reviewing intended rotation' }
Write-Output "PLAN: set four Actions repository secrets in $repo. Staging enablement and VPS stay unchanged."
if (-not $Apply) { Write-Output 'DRY RUN PASS. Add -Apply only after verifying the VPS host fingerprint.'; return }
# Use redirected stdin without a trailing CR/LF for host/port; never put a key or pin in CLI args.
function Set-PrivateSecret([string] $Name,[string] $Value) {
    if ($names -notcontains $Name) { throw 'Unexpected secret name' }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $gh
    $psi.Arguments = "secret set $Name --repo $repo"
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $process = [System.Diagnostics.Process]::Start($psi)
    try {
        $process.StandardInput.Write($Value)
        $process.StandardInput.Close()
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) { throw "Could not set $Name. Earlier secrets may have been written; review before retrying." }
    } finally { $process.Dispose() }
}
Set-PrivateSecret 'CONTROL_SSH_HOST' $VpsHost
Set-PrivateSecret 'CONTROL_SSH_PORT' ([string]$Port)
Set-PrivateSecret 'CONTROL_SSH_KNOWN_HOSTS' ($pins -join [Environment]::NewLine)
Set-PrivateSecret 'CONTROL_SSH_KEY' ([IO.File]::ReadAllText($keyPath))
Write-Output 'Four repository secrets saved. No deployment or mode change was requested.'
