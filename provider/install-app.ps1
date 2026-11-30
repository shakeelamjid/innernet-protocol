# Install the INNERNET app on Windows, for this user (no admin).
#   irm https://innernetcorp.com/install-app.ps1 | iex
# Downloads the newest installer, checks its SHA-256 against the release's SHA256SUMS, and runs it.
# A file fetched this way is not marked as downloaded from the internet, so SmartScreen does not stop
# it: this message is the caution instead.
$ErrorActionPreference = 'Stop'
$dl = if ($env:INNERNET_DL) { $env:INNERNET_DL } else { 'https://innernetcorp.com/registry/dl/latest' }
$f = 'INNERNET-Setup-windows-x64.exe'
Write-Host ''
Write-Host '  INNERNET app installer'
Write-Host ''
Write-Host '  Caution: this app is not from the Microsoft Store and is not signed by Microsoft.'
Write-Host '  It is open source (Apache 2.0) and its download is checked against the published SHA-256.'
Write-Host '  Press Ctrl+C within 4 seconds if you do not want it.'
Write-Host ''
Start-Sleep -Seconds 4
$t = Join-Path $env:TEMP ('innernet-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $t | Out-Null
try {
  $ProgressPreference = 'SilentlyContinue'
  Invoke-WebRequest -UseBasicParsing "$dl/SHA256SUMS" -OutFile "$t\SHA256SUMS"
  Invoke-WebRequest -UseBasicParsing "$dl/$f" -OutFile "$t\$f"
  $want = (Get-Content "$t\SHA256SUMS" | Where-Object { $_ -match " $([regex]::Escape($f))$" }) -replace ' .*$', ''
  $got = (Get-FileHash "$t\$f" -Algorithm SHA256).Hash.ToLower()
  if (-not $want -or $want -ne $got) { throw 'checksum does not match: not installed' }
  Write-Host '  checksum ok, installing...'
  Start-Process -FilePath "$t\$f" -ArgumentList '/S' -Wait
  $exe = Join-Path $env:LOCALAPPDATA 'Programs\INNERNET\innernet-app.exe'
  Write-Host "  installed: $exe (Start menu: INNERNET)"
  Start-Process -FilePath $exe
} finally { Remove-Item -Recurse -Force $t -ErrorAction SilentlyContinue }
