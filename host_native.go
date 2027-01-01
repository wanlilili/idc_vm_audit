//go:build !wasip1

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "idc_vm_audit runs inside the idc-Billing wazero sandbox.")
	fmt.Fprintln(os.Stderr, "Build with: GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -ldflags=\"-s -w\" -o plugin.wasm .")
	os.Exit(2)
}
