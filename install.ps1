#Requires -Version 5.1
param(
    [switch]$Uninstall,
    [switch]$NoService,
    [switch]$NoTray
)

$ErrorActionPreference = 'Stop'
$InstallDir = "$env:LOCALAPPDATA\nsm"

function Write-Step($msg) { Write-Host "`n>>> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "    OK  $msg" -ForegroundColor Green }
function Write-Warn($msg) { Write-Host "    --  $msg" -ForegroundColor Yellow }

# ── Uninstall ────────────────────────────────────────────────────────────────
if ($Uninstall) {
    Write-Step "Stopping and removing NSM service"
    $svc = Get-Service -Name 'nsm' -ErrorAction SilentlyContinue
    if ($svc) {
        if ($svc.Status -eq 'Running') { Stop-Service -Name 'nsm' -Force }
        & "$InstallDir\nsm.exe" uninstall 2>$null
        Write-Ok "Service removed"
    } else {
        Write-Warn "Service not found"
    }

    Write-Step "Removing tray autostart"
    $lnk = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\Network Security Monitor Tray.lnk"
    if (Test-Path $lnk) {
        Remove-Item $lnk -Force
        Write-Ok "Shortcut removed"
    } else {
        Write-Warn "No autostart shortcut found"
    }

    Write-Step "Removing from user PATH"
    $path = [System.Environment]::GetEnvironmentVariable('PATH', 'User')
    $newPath = ($path -split ';' | Where-Object { $_ -ne $InstallDir }) -join ';'
    [System.Environment]::SetEnvironmentVariable('PATH', $newPath, 'User')
    Write-Ok "PATH updated"

    Write-Step "Deleting install directory"
    if (Test-Path $InstallDir) {
        Remove-Item $InstallDir -Recurse -Force
        Write-Ok "Deleted $InstallDir"
    }

    Write-Host "`nUninstall complete." -ForegroundColor Green
    return
}

# ── Build ────────────────────────────────────────────────────────────────────
Write-Step "Building release binary"
cargo build --release
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
Write-Ok "Build complete"

# ── Install files ────────────────────────────────────────────────────────────
Write-Step "Installing to $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

Copy-Item "target\release\nsm.exe" "$InstallDir\nsm.exe" -Force
Write-Ok "nsm.exe copied"

if (Test-Path "$InstallDir\config.toml") {
    Write-Warn "config.toml already exists - keeping your settings"
} else {
    Copy-Item "config.toml" "$InstallDir\config.toml"
    Write-Ok "config.toml copied"
}

if (Test-Path "rules") {
    Copy-Item "rules" "$InstallDir\rules" -Recurse -Force
    Write-Ok "rules\ copied"
}

# ── PATH ─────────────────────────────────────────────────────────────────────
Write-Step "Adding $InstallDir to user PATH"
$currentPath = [System.Environment]::GetEnvironmentVariable('PATH', 'User')
if ($currentPath -eq $null) { $currentPath = '' }
if ($currentPath -notlike "*$InstallDir*") {
    [System.Environment]::SetEnvironmentVariable('PATH', "$currentPath;$InstallDir", 'User')
    Write-Ok "Added to PATH"
} else {
    Write-Ok "Already in PATH"
}

# ── Windows Service ──────────────────────────────────────────────────────────
if ($NoService) {
    Write-Warn "Skipping service install (-NoService). Run manually: nsm run"
} else {
    Write-Step "Installing Windows service"
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)

    if (-not $isAdmin) {
        Write-Warn "Not running as Administrator - skipping service install"
        Write-Warn "Re-run as Administrator, or run: nsm install"
    } else {
        $svc = Get-Service -Name 'nsm' -ErrorAction SilentlyContinue
        if ($svc) {
            if ($svc.Status -eq 'Running') { Stop-Service -Name 'nsm' -Force }
            & "$InstallDir\nsm.exe" uninstall 2>$null
            Start-Sleep -Seconds 1
        }

        Push-Location $InstallDir
        & "$InstallDir\nsm.exe" install
        Pop-Location

        if ($LASTEXITCODE -eq 0) {
            sc.exe failure nsm reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null
            Start-Service -Name 'nsm'
            Write-Ok "Service installed and started"
            Write-Ok "Dashboard: http://127.0.0.1:8080"
        } else {
            Write-Warn "Service install returned non-zero"
        }
    }
}

# ── Tray autostart ───────────────────────────────────────────────────────────
if ($NoTray) {
    Write-Warn "Skipping tray autostart (-NoTray)"
} else {
    Write-Step "Installing tray autostart"
    $lnk = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\Network Security Monitor Tray.lnk"
    $ws = New-Object -ComObject WScript.Shell
    $s = $ws.CreateShortcut($lnk)
    $s.TargetPath = "$InstallDir\nsm.exe"
    $s.Arguments = "tray"
    $s.WorkingDirectory = $InstallDir
    $s.Description = "Network Security Monitor Tray"
    $s.Save()
    Write-Ok "Tray will start at login"
}

# ── Done ─────────────────────────────────────────────────────────────────────
Write-Host "`nDone. Open a new terminal, then:" -ForegroundColor Green
Write-Host "  nsm run        Start the monitor" -ForegroundColor White
Write-Host "  nsm tray       Start the tray companion" -ForegroundColor White
Write-Host "  nsm devices    List capture devices" -ForegroundColor White
Write-Host "`n  Config: $InstallDir\config.toml" -ForegroundColor Gray
