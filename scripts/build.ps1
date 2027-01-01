$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host "==> Running go vet ./..."
go vet ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> Running unit tests (go test ./...)"
go test -v -count=1 ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> Building plugin.wasm (wasip1/wasm reactor)"
$env:GOOS = "wasip1"
$env:GOARCH = "wasm"
go build -buildmode=c-shared -ldflags="-s -w" -o plugin.wasm .
$buildCode = $LASTEXITCODE
Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
if ($buildCode -ne 0) { exit $buildCode }

Write-Host "==> Packaging idc_vm_audit.zip (forward-slash root entries)"
$ZipPath = Join-Path $Root "idc_vm_audit.zip"
if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$fs = [System.IO.File]::Open($ZipPath, [System.IO.FileMode]::Create)
try {
    $zip = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create, $false)
    try {
        foreach ($file in @("plugin.json", "plugin.wasm")) {
            $full = Join-Path $Root $file
            $entry = $zip.CreateEntry($file, [System.IO.Compression.CompressionLevel]::Optimal)
            $entryStream = $entry.Open()
            try {
                $src = [System.IO.File]::OpenRead($full)
                try {
                    $src.CopyTo($entryStream)
                } finally {
                    $src.Dispose()
                }
            } finally {
                $entryStream.Dispose()
            }
        }
    } finally {
        $zip.Dispose()
    }
} finally {
    $fs.Dispose()
}

Write-Host "==> Verifying zip and WASM import/export contract"
go test -v -count=1 -run TestManifestAndZipPackageContract ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$item = Get-Item $ZipPath
$wasmItem = Get-Item (Join-Path $Root "plugin.wasm")
$hash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash
Write-Host ""
Write-Host "Build succeeded!"
Write-Host ("  plugin.wasm      : {0:N2} MiB ({1} bytes)" -f ($wasmItem.Length / 1MB), $wasmItem.Length)
Write-Host ("  idc_vm_audit.zip : {0:N2} MiB ({1} bytes)" -f ($item.Length / 1MB), $item.Length)
Write-Host ("  SHA256           : {0}" -f $hash)
