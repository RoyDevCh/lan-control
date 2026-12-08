param(
    [string]$Version = "1.5.0"
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "== LAN Control GUI build ==" -ForegroundColor Cyan

if (-not (Test-Path "assets\lancontrol.ico")) {
    python assets\make_icon.py
}
$icon = (Resolve-Path "assets\lancontrol.ico").Path

# GUI (windowed, requires administrator through its embedded manifest)
python -m PyInstaller --noconfirm --clean --onefile --windowed --uac-admin `
    --name LANControl `
    --icon $icon `
    --add-data "$icon;assets" `
    --distpath dist --workpath "build\gui" `
    lancontrol_gui.py
if ($LASTEXITCODE -ne 0) { throw "GUI PyInstaller build failed" }

# Diagnostic / advanced console CLI (also admin)
python -m PyInstaller --noconfirm --clean --onefile --console --uac-admin `
    --name LANControl-CLI `
    --icon $icon `
    --distpath dist --workpath "build\cli" `
    lancontrol.py
if ($LASTEXITCODE -ne 0) { throw "CLI PyInstaller build failed" }

$package = "dist\LAN-Control-$Version-win64"
if (Test-Path $package) { Remove-Item -Recurse -Force $package }
New-Item -ItemType Directory -Path $package | Out-Null
Copy-Item -LiteralPath "dist\LANControl.exe" -Destination $package
Copy-Item -LiteralPath "dist\LANControl-CLI.exe" -Destination $package
Copy-Item -LiteralPath "README.md" -Destination $package
Copy-Item -LiteralPath "QUICKSTART.txt" -Destination $package
Copy-Item -LiteralPath "allow-firewall.bat" -Destination $package

foreach ($name in @("LANControl.exe", "LANControl-CLI.exe", "README.md", "QUICKSTART.txt", "allow-firewall.bat")) {
    if (-not (Test-Path -LiteralPath (Join-Path $package $name))) {
        throw "Package is missing $name"
    }
}

# Batch files must use CRLF for reliable cmd.exe parsing.
$bat = Join-Path $package "allow-firewall.bat"
$text = [System.IO.File]::ReadAllText($bat)
$text = $text -replace "`r?`n", "`r`n"
[System.IO.File]::WriteAllText($bat, $text, [System.Text.UTF8Encoding]::new($false))

$zip = "dist\LAN-Control-$Version-win64.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path "$package\*" -DestinationPath $zip
Write-Host "Built: $zip" -ForegroundColor Green
Write-Host "Package: $package" -ForegroundColor Green
