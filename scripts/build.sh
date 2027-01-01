#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "==> Running go vet ./..."
go vet ./...

echo "==> Running unit tests"
go test -v -count=1 ./...

echo "==> Building plugin.wasm (wasip1/wasm reactor)"
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -ldflags="-s -w" -o plugin.wasm .

echo "==> Packaging idc_vm_audit.zip"
rm -f idc_vm_audit.zip
zip -9 idc_vm_audit.zip plugin.json plugin.wasm

echo "==> Verifying zip and WASM contract"
go test -v -count=1 -run TestManifestAndZipPackageContract ./...

ls -lh plugin.wasm idc_vm_audit.zip
sha256sum idc_vm_audit.zip
