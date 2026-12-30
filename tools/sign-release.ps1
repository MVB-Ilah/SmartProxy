# Signs SmartProxy.exe for a release: writes SmartProxy.exe.sig next to it. Upload both files to the GitHub release;
# without a valid signature the app refuses to update itself.
#   .\tools\sign-release.ps1            sign the Release build
#   .\tools\sign-release.ps1 -NewKey    once: make the key pair and print the public half for Updates.cs
# The key file is the whole secret: never commit or upload it, and keep a copy offline (losing it means every
# machine has to be updated by hand once).
param(
    [string]$Exe = "$PSScriptRoot\..\SmartProxy\bin\Release\net48\SmartProxy.exe",
    [string]$KeyFile = "$HOME\.smartproxy\release-key.txt",
    [switch]$NewKey
)
$ErrorActionPreference = 'Stop'
$curve = [Security.Cryptography.ECCurve+NamedCurves]::nistP256

if ($NewKey) {
    if (Test-Path $KeyFile) { throw "$KeyFile already exists; a new key would cut off every installed app" }
    New-Item -ItemType Directory -Force (Split-Path $KeyFile) | Out-Null
    $ec = [Security.Cryptography.ECDsa]::Create($curve)
    $p = $ec.ExportParameters($true)
    [IO.File]::WriteAllText($KeyFile, [Convert]::ToBase64String([byte[]]($p.Q.X + $p.Q.Y + $p.D))) # X, Y, private D
    icacls $KeyFile /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:F" | Out-Null
    if ($LASTEXITCODE) { throw "could not restrict who can read $KeyFile" }
    "Public key: " + [Convert]::ToBase64String([byte[]]($p.Q.X + $p.Q.Y))
    return
}

$k = [Convert]::FromBase64String([IO.File]::ReadAllText($KeyFile))
$public = [Convert]::ToBase64String([byte[]]$k[0..63])
if (-not (Select-String -Path "$PSScriptRoot\..\SmartProxy\Updates.cs" -SimpleMatch $public -Quiet)) { throw "this key is not the one in Updates.cs: the apps would refuse the release" }
$q = New-Object Security.Cryptography.ECPoint
$q.X = [byte[]]$k[0..31]; $q.Y = [byte[]]$k[32..63]
$p = New-Object Security.Cryptography.ECParameters
$p.Curve = $curve; $p.Q = $q; $p.D = [byte[]]$k[64..95]
$ec = [Security.Cryptography.ECDsa]::Create($p)
$Exe = (Resolve-Path $Exe).Path
$data = [IO.File]::ReadAllBytes($Exe)
$sig = $ec.SignData($data, [Security.Cryptography.HashAlgorithmName]::SHA256)
if (-not $ec.VerifyData($data, $sig, [Security.Cryptography.HashAlgorithmName]::SHA256)) { throw "signature check failed" }
[IO.File]::WriteAllText("$Exe.sig", [Convert]::ToBase64String($sig))
"Signed $((Get-Item $Exe).VersionInfo.FileVersion): $Exe.sig"
