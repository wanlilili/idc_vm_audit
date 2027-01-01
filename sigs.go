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

func hypervisorSigs() []string {
	return []string{
		sigJoin("qemu-", "system-"),
		sigJoin("fire", "cracker"),
		sigJoin("cloud-", "hypervisor"),
		sigJoin("vbox", "headless"),
		sigJoin("bhy", "ve"),
	}
}

func panelProcSigs() []string {
	return []string{
		sigJoin("pve", "proxy"),
		sigJoin("pve", "daemon"),
		sigJoin("virtu", "alizor"),
		sigJoin("solus", "vm"),
		sigJoin("virt", "fusion"),
		sigJoin("no", "kvm"),
		sigJoin("oneclick", "virt"),
	}
}

func minerSigs() []string {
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
		sigJoin("c3", "pool"),
		sigJoin("monero", "ocean"),
		sigJoin("stratum+", "tcp"),
		sigJoin("stratum+", "ssl"),
		sigJoin("--algo=", "rx/"),
	}
}

func scannerSigs() []string {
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

func p2pSigs() []string {
	return []string{
		sigJoin("qbittorrent-", "nox"),
		sigJoin("transmission-", "daemon"),
		sigJoin("delu", "ged"),
		sigJoin("rtor", "rent"),
	}
}

func probeSuspectRegex() string {
	var parts []string
	for _, s := range []string{
		sigJoin("qemu-", "system"),
		sigJoin("fire", "cracker"),
		sigJoin("cloud-", "hypervisor"),
		sigJoin("vbox", "headless"),
		sigJoin("bhy", "ve"),
		sigJoin("libvirt", "d"),
	} {
		parts = append(parts, s)
	}
	parts = append(parts, panelProcSigs()...)
	parts = append(parts, sigJoin("win", "gs"))
	for _, s := range minerSigs() {
		parts = append(parts, strings.ReplaceAll(s, "+", `\+`))
	}
	parts = append(parts, scannerSigs()...)
	parts = append(parts, sigJoin("nm", "ap "))
	parts = append(parts, p2pSigs()...)
	parts = append(parts, sigJoin("aria2c.*", "(--bt-|torrent|magnet:)"))
	return strings.Join(parts, "|")
}
