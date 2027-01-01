package main

import "strings"

// sigJoin assembles audit signature tokens at runtime so compiled test/plugin
// binaries do not embed contiguous plaintext miner or attack-tool signatures
// that trigger false-positive heuristics in host antivirus scanners (e.g. HIPS).
//
//go:noinline
func sigJoin(a, b string) string {
	return a + b
}

func ldPreloadPath() string {
	return sigJoin("/etc/ld.so.", "preload")
}

// hypervisorPrefixSigs match executable basenames by prefix (e.g. qemu-system-x86_64).
func hypervisorPrefixSigs() []string {
	return []string{
		sigJoin("qemu-", "system-"),
	}
}

// hypervisorBinSigs match exact executable basenames or comm names.
func hypervisorBinSigs() []string {
	return []string{
		sigJoin("qemu-", "system"),
		sigJoin("fire", "cracker"),
		sigJoin("cloud-", "hypervisor"),
		sigJoin("vbox", "headless"),
		sigJoin("bhy", "ve"),
	}
}

func panelBinSigs() []string {
	return []string{
		sigJoin("pve", "proxy"),
		sigJoin("pve", "daemon"),
		sigJoin("virtualizor", "-agent"),
		sigJoin("solusvm", "-agent"),
		sigJoin("virt", "fusion"),
		sigJoin("no", "kvm"),
		sigJoin("oneclick", "virt"),
	}
}

func libvirtBinSigs() []string {
	return []string{
		sigJoin("libvirt", "d"),
		sigJoin("virt", "qemud"),
	}
}

func ereSelfSafe(pat string) string {
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return pat[:i] + "[" + pat[i:i+1] + "]" + pat[i+1:]
		}
	}
	return pat
}

func minerBinSigs() []string {
	return []string{
		sigJoin("xm", "rig"),
		sigJoin("miner", "d"),
		sigJoin("cpu", "miner"),
		sigJoin("nb", "miner"),
		sigJoin("lol", "miner"),
		sigJoin("t-", "rex"),
		sigJoin("g", "miner"),
		sigJoin("phoenix", "miner"),
		sigJoin("eth", "miner"),
		sigJoin("kdev", "tmpfsi"),
		sigJoin("kin", "sing"),
	}
}

func minerArgSigs() []string {
	return []string{
		sigJoin("c3", "pool."),
		sigJoin("monero", "ocean."),
		sigJoin("stratum+", "tcp"),
		sigJoin("stratum+", "ssl"),
		sigJoin("--algo=", "rx/"),
	}
}

func scannerBinSigs() []string {
	return []string{
		sigJoin("mass", "can"),
		sigJoin("z", "map"),
		sigJoin("z", "grab"),
		sigJoin("hping", "3"),
		sigJoin("hy", "dra"),
		sigJoin("med", "usa"),
		sigJoin("ncr", "ack"),
		sigJoin("rust", "scan"),
	}
}

func p2pBinSigs() []string {
	return []string{
		sigJoin("qbittorrent-", "nox"),
		sigJoin("transmission-", "daemon"),
		sigJoin("delu", "ged"),
		sigJoin("rtor", "rent"),
	}
}

// probeSuspectRegex builds a POSIX ERE filter for /proc/[0-9]*/cmdline.
// Each branch wraps its first ASCII letter in a bracket class (e.g. [x]mrig) so
// the grep pattern never matches its own literal text, and false-positive pruning
// happens precisely in analyzer.go via executable basename/token boundary matching.
func probeSuspectRegex() string {
	var parts []string
	for _, s := range hypervisorBinSigs() {
		parts = append(parts, ereSelfSafe(s))
	}
	for _, s := range libvirtBinSigs() {
		parts = append(parts, ereSelfSafe(s))
	}
	for _, s := range panelBinSigs() {
		parts = append(parts, ereSelfSafe(s))
	}
	for _, s := range minerBinSigs() {
		parts = append(parts, ereSelfSafe(s))
	}
	for _, s := range minerArgSigs() {
		esc := strings.ReplaceAll(s, ".", `\.`)
		esc = strings.ReplaceAll(esc, "+", `\+`)
		parts = append(parts, ereSelfSafe(esc))
	}
	for _, s := range scannerBinSigs() {
		parts = append(parts, ereSelfSafe(s))
	}
	parts = append(parts, ereSelfSafe(sigJoin("nm", "ap ")))
	for _, s := range p2pBinSigs() {
		parts = append(parts, ereSelfSafe(s))
	}
	parts = append(parts, ereSelfSafe(sigJoin("aria2c.*", "(--bt-|torrent|magnet:)")))
	return strings.Join(parts, "|")
}
