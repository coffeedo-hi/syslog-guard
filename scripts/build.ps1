# SyslogGuard Windows Build Script (PowerShell 5.1, Zero CGO)
$ErrorActionPreference = "Stop"

$goBin = "C:\Program Files\Go\bin"
if (Test-Path $goBin) {
    $env:Path = "$goBin;" + $env:Path
}
$env:CGO_ENABLED = "0"

Write-Host "[1/6] Checking Go version..." -ForegroundColor Cyan
go version
if ($LASTEXITCODE -ne 0) { throw "go version failed (exit code $LASTEXITCODE)" }

Write-Host "[2/6] Generating multi-resolution assets/icon.ico..." -ForegroundColor Cyan
go run ./cmd/genicon -out assets/icon.ico
if ($LASTEXITCODE -ne 0) { throw "genicon failed (exit code $LASTEXITCODE)" }

Write-Host "[3/6] Copying icon to internal/web/assets/favicon.ico..." -ForegroundColor Cyan
$webAssetsDir = "internal\web\assets"
if (-not (Test-Path $webAssetsDir)) {
    New-Item -ItemType Directory -Path $webAssetsDir -Force | Out-Null
}
Copy-Item -Path "assets\icon.ico" -Destination (Join-Path $webAssetsDir "favicon.ico") -Force

Write-Host "[4/6] Embedding Windows icon resource via rsrc..." -ForegroundColor Cyan
go run github.com/akavel/rsrc@latest -ico assets/icon.ico -o cmd/syslog-guard/rsrc_windows_amd64.syso
if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to download/run github.com/akavel/rsrc@latest (exit code $LASTEXITCODE). Check network connectivity or Go module proxy settings."
    exit $LASTEXITCODE
}

Write-Host "[5/6] Running go vet and go test..." -ForegroundColor Cyan
go vet ./...
if ($LASTEXITCODE -ne 0) { throw "go vet failed (exit code $LASTEXITCODE)" }
go test ./...
if ($LASTEXITCODE -ne 0) { throw "go test failed (exit code $LASTEXITCODE)" }

Write-Host "[6/6] Building syslog-guard.exe..." -ForegroundColor Cyan
go build -trimpath -ldflags "-s -w" -o syslog-guard.exe ./cmd/syslog-guard
if ($LASTEXITCODE -ne 0) { throw "go build failed (exit code $LASTEXITCODE)" }

$exe = Get-Item "syslog-guard.exe"
Write-Host "Build succeeded: $($exe.FullName) ($([Math]::Round($exe.Length / 1MB, 2)) MB)" -ForegroundColor Green
