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
		sigJoin("qemu-", "kvm"),
		sigJoin("fire", "cracker"),
		sigJoin("cloud-", "hypervisor"),
		sigJoin("vbox", "headless"),
		sigJoin("bhy", "ve"),
		sigJoin("cros", "vm"),
		sigJoin("lk", "vm"),
		sigJoin("vmware-", "vmx"),
		sigJoin("prl_vm_", "app"),
		sigJoin("multi", "passd"),
		sigJoin("virt-", "launcher"),
		sigJoin("containerd-shim-", "kata-v2"),
	}
}

func sysboxBinSigs() []string {
	return []string{
		sigJoin("sysbox-", "mgr"),
		sigJoin("sysbox-", "fs"),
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
		sigJoin("nova-", "compute"),
		sigJoin("cloudstack-", "agent"),
		sigJoin("incudal", "-agent"),
		sigJoin("incus-v6-", "guardian.sh"),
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
		sigJoin("rqi", "ner"),
		sigJoin("qli-", "client"),
		sigJoin("hell", "miner"),
		sigJoin("verus-", "solver"),
		sigJoin("cc", "miner"),
		sigJoin("astro", "miner"),
		sigJoin("dero", "luna"),
		sigJoin("srb", "miner"),
		sigJoin("srbminer-", "multi"),
		sigJoin("teamred", "miner"),
		sigJoin("nano", "miner"),
		sigJoin("b", "miner"),
		sigJoin("wild", "rig"),
		sigJoin("crypto", "dredge"),
		sigJoin("spectre-", "miner"),
		sigJoin("tnn-", "miner"),
	}
}

func minerArgSigs() []string {
	return []string{
		sigJoin("c3", "pool."),
		sigJoin("monero", "ocean."),
		sigJoin("stratum+", "tcp"),
		sigJoin("stratum+", "ssl"),
		sigJoin("--algo=", "rx/"),
		sigJoin("support", "xmr."),
		sigJoin("hash", "vault."),
		sigJoin("nano", "pool."),
		sigJoin("hero", "miners."),
		sigJoin("2", "miners."),
		sigJoin("f2", "pool."),
		sigJoin("luck", "pool."),
		sigJoin("qubic.", "li"),
		sigJoin("--rand", "omx-"),
		sigJoin("--donate-", "level="),
	}
}

func arpSpoofBinSigs() []string {
	return []string{
		sigJoin("arp", "spoof"),
		sigJoin("etter", "cap"),
		sigJoin("better", "cap"),
		sigJoin("mac", "of"),
		sigJoin("yer", "sinia"),
	}
}

func ddosBinSigs() []string {
	return []string{
		sigJoin("mhd", "dos"),
		sigJoin("db10", "00n"),
		sigJoin("ufo", "net"),
		sigJoin("slow", "loris"),
		sigJoin("golden", "eye"),
		sigJoin("xer", "xes"),
	}
}

func rootkitModSigs() []string {
	return []string{
		sigJoin("diamor", "phine"),
		sigJoin("rep", "tile"),
		sigJoin("sute", "rusu"),
		sigJoin("bd", "vl"),
		sigJoin("beu", "rk"),
		sigJoin("enye", "lkm"),
		sigJoin("adore_", "ng"),
		sigJoin("pus", "zek"),
		sigJoin("ko", "vid"),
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

// probeSuspectRegex builds a compact POSIX ERE filter for /proc/[0-9]*/cmdline.
// Literal signatures are deduplicated by substring subsumption (so e.g. [b]miner
// covers nbminer/srbminer and [e]ttercap covers bettercap without matching each
// other's literal text), and each branch wraps its first ASCII letter in [x] so
// the grep pattern never matches itself. Exact basename pruning happens in
// analyzer.go.
func probeSuspectRegex() string {
	var lits []string
	lits = append(lits, hypervisorBinSigs()...)
	lits = append(lits, sysboxBinSigs()...)
	lits = append(lits, libvirtBinSigs()...)
	lits = append(lits, panelBinSigs()...)
	lits = append(lits, minerBinSigs()...)
	lits = append(lits, arpSpoofBinSigs()...)
	lits = append(lits, ddosBinSigs()...)
	lits = append(lits, scannerBinSigs()...)
	lits = append(lits, sigJoin("nm", "ap "))
	lits = append(lits, p2pBinSigs()...)

	// Sort shortest-first and drop literals already covered by a shorter branch.
	for i := 0; i < len(lits); i++ {
		for j := i + 1; j < len(lits); j++ {
			if len(lits[j]) < len(lits[i]) {
				lits[i], lits[j] = lits[j], lits[i]
			}
		}
	}
	var keptLits []string
	for _, s := range lits {
		ls := strings.ToLower(s)
		covered := false
		for _, k := range keptLits {
			if strings.Contains(ls, strings.ToLower(k)) {
				covered = true
				break
			}
		}
		if !covered {
			keptLits = append(keptLits, s)
		}
	}

	parts := make([]string, 0, len(keptLits)+len(minerArgSigs())+1)
	for _, s := range keptLits {
		parts = append(parts, ereSelfSafe(s))
	}
	for _, s := range minerArgSigs() {
		esc := strings.ReplaceAll(s, ".", `\.`)
		esc = strings.ReplaceAll(esc, "+", `\+`)
		parts = append(parts, ereSelfSafe(esc))
	}
	parts = append(parts, ereSelfSafe(sigJoin("aria2c.*", "(--bt-|torrent|magnet:)")))
	return strings.Join(parts, "|")
}
