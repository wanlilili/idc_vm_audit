package main

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	reNFTDNAT      = regexp.MustCompile(`(?i)\b(tcp|udp)\s+dport\s+(\d+(?:\s*-\s*\d+)?)\s+dnat(?:\s+ip6?)?\s+to\s+([0-9a-fA-F.:[\]-]+:\d+|\S+)`)
	reIPTablesDNAT = regexp.MustCompile(`(?i)-p\s+(tcp|udp)\b.*?(?:--dport|--dports)\s+(\d+(?::\d+)?).*?-j\s+DNAT\s+--to-destination\s+(\S+)`)
	reForkproxy    = regexp.MustCompile(`(?i)\bforkproxy\b.*?\b(tcp|udp):(?:\[[^\]]*\]|[^:\s]*):(\d+)\s+\d+\s+\d+\s+(tcp|udp):([0-9.]+:\d+)`)
)

func portPurposeLabel(dest string) string {
	idx := strings.LastIndexByte(dest, ':')
	if idx < 0 || idx+1 >= len(dest) {
		return ""
	}
	switch dest[idx+1:] {
	case "22":
		return " (SSH)"
	case "3389":
		return " (RDP)"
	case "80", "443":
		return " (Web)"
	case "25":
		return " (SMTP)"
	case "53":
		return " (DNS)"
	default:
		return ""
	}
}

// HumanizeNATRule parses one nftables, iptables, or forkproxy rule into concise ops text.
// Returns (key, humanLine, ok) where key allows deduplicating duplicate hairpin rules.
func parseNATRule(raw string) (key, line string, ok bool) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", "", false
	}
	if m := reNFTDNAT.FindStringSubmatch(t); len(m) == 4 {
		proto := strings.ToUpper(m[1])
		extPort := strings.ReplaceAll(m[2], " ", "")
		dest := m[3]
		key = proto + "|" + extPort + "|" + dest
		line = fmt.Sprintf("%s %s -> %s%s", proto, extPort, dest, portPurposeLabel(dest))
		return key, line, true
	}
	if m := reIPTablesDNAT.FindStringSubmatch(t); len(m) == 4 {
		proto := strings.ToUpper(m[1])
		extPort := strings.ReplaceAll(m[2], ":", "-")
		dest := m[3]
		key = proto + "|" + extPort + "|" + dest
		line = fmt.Sprintf("%s %s -> %s%s", proto, extPort, dest, portPurposeLabel(dest))
		return key, line, true
	}
	if m := reForkproxy.FindStringSubmatch(t); len(m) == 5 {
		proto := strings.ToUpper(m[1])
		extPort := m[2]
		dest := m[4]
		key = proto + "|" + extPort + "|" + dest
		line = fmt.Sprintf("%s %s -> %s%s", proto, extPort, dest, portPurposeLabel(dest))
		return key, line, true
	}
	return "", "", false
}

// HumanizeNATRule returns a plain-Chinese translation of a single DNAT rule.
func HumanizeNATRule(raw string) string {
	if _, line, ok := parseNATRule(raw); ok {
		return line
	}
	return strings.TrimSpace(raw)
}

// DecodeUniqueNATRules deduplicates identical (proto, extPort, dest) mappings
// (e.g. Incus writes both external and local hairpin nftables rules per port).
func DecodeUniqueNATRules(lines []string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range lines {
		key, text, ok := parseNATRule(raw)
		if !ok || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, text)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func explainRulePlainly(f AuditFinding, s *GuestProbeSnapshot) string {
	switch f.RuleID {
	case "RESELL_PANEL_DETECTED":
		if strings.Contains(f.Evidence, "incudal") {
			return "检出 IncuDal 容器分销被控端（/etc/incudal-agent）"
		}
		if strings.Contains(f.Evidence, "/var/lib/incus/containers") {
			if s != nil && s.GuestRootfsCounts["/var/lib/incus/containers"] > 0 {
				return fmt.Sprintf("存在 Incus 容器目录 /var/lib/incus/containers（%d 个子机目录）", s.GuestRootfsCounts["/var/lib/incus/containers"])
			}
			return "存在 Incus 容器目录 /var/lib/incus/containers"
		}
		if strings.Contains(f.Evidence, "/var/lib/lxc") || strings.Contains(f.Evidence, "lxd/containers") {
			return "存在 LXC/LXD 容器目录，机内建有独立系统容器"
		}
		if strings.Contains(f.Evidence, "/var/lib/libvirt/images") {
			return "存在 libvirt 镜像目录 /var/lib/libvirt/images"
		}
		return "检出虚拟化管理面板或客机目录（" + clipRunes(f.Evidence, 80) + "）"
	case "CONTAINER_NAT_RESELLING":
		if s != nil && s.ChildPIDNSCount > 0 && s.DNATCount > 0 {
			return fmt.Sprintf("运行 %d 个带独立 init/sshd 的隔离容器，配置 %d 条 DNAT 转发（SSH 映射 %d 条）",
				s.ChildPIDNSCount, s.DNATCount, s.DNATSSHCount)
		}
		if s != nil && s.ChildPIDNSCount > 0 {
			return fmt.Sprintf("运行 %d 个带独立 init/sshd 的隔离容器", s.ChildPIDNSCount)
		}
		return "存在隔离容器与批量 NAT 端口映射"
	case "NESTED_KVM_ACTIVE":
		return "机内正运行 QEMU/KVM/Firecracker/VMware 等嵌套虚拟机进程"
	case "LIBVIRT_DAEMON_ACTIVE":
		return "机内运行了 libvirtd 虚拟化管理服务（暂未见运行中子机）"
	case "NESTED_SYSTEM_CONTAINER_RUNTIME":
		return "机内运行了 Sysbox 系统容器运行时"
	case "HIGH_CONTAINER_DENSITY":
		return "容器数量超出阈值（未见独立 init/sshd），如为正常业务可加容器白名单"
	case "MINER_PROCESS_DETECTED":
		return "检出挖矿进程或矿池参数"
	case "MINER_STRATUM_CONN":
		return "外连矿池常用端口且 CPU 持续偏高"
	case "UNAUTHORIZED_IP_HIJACK":
		return "主网卡绑定了未分配给该实例的同网段公网 IP"
	case "UNAUTHORIZED_IP_BINDING":
		return "主网卡绑定了系统未登记的公网 IP"
	case "ARP_SPOOF_TOOL_ACTIVE":
		return "机内运行 ARP 欺骗/二层中间人工具"
	case "DDOS_TOOL_ACTIVE":
		return "机内运行 DDoS/发包攻击工具"
	case "SCAN_ATTACK_TOOL_ACTIVE":
		return "机内运行端口扫描或密码爆破工具"
	case "OUTBOUND_BRUTEFORCE_ACTIVE":
		return "大量外连 22/23/445/3389/5901 端口，疑似爆破或蠕虫"
	case "SMTP_SPAM_SUSPECTED":
		return "大量外连 25 端口发信，有 IP 进黑名单风险"
	case "UDP_FLOOD_SUSPECTED":
		return "UDP 并发套接字异常偏高且出向带宽持续跑满"
	case "SYN_FLOOD_OR_BRUTEFORCE":
		return "SYN_SENT 半开连接或连接追踪数异常飙升"
	case "TOR_RELAY_ACTIVE":
		return "机内运行 Tor 中继/出口节点"
	case "P2P_TORRENT_ACTIVE":
		return "机内运行 BT/PT 下载客户端"
	case "LKM_ROOTKIT_DETECTED":
		return "内核加载了已知 Rootkit 模块"
	case "KERNEL_THREAD_MASQUERADE":
		return "用户态进程伪装成内核线程名运行"
	case "FILELESS_OR_SHM_EXEC":
		return "存在从 /dev/shm、隐藏临时目录或已删文件运行的进程"
	case "EXTRA_UID0_ACCOUNT":
		return "/etc/passwd 存在 root/toor 以外的 UID=0 账号"
	case "PROCESS_HIDING_SUSPECTED":
		return "存在 /etc/ld.so.preload 劫持或高负载无可见进程"
	case "QGA_EXEC_BLOCKED":
		return "客机 QGA 在线但禁用了 guest-exec 指令"
	case "QGA_OFFLINE_HIGH_LOAD":
		return "客机 QGA 失联且伴随持续高负载"
	case "QGA_UNREACHABLE":
		return "客机 QGA 暂不可达，本次仅采集宿主机 RRD 指标"
	case "CPU_SUSTAINED_HIGH":
		return "近 1 小时 CPU 均值持续高于阈值"
	case "NET_OUT_SUSTAINED_HIGH":
		return "近 1 小时出向带宽均值持续高于阈值"
	case "NET_IN_SUSTAINED_HIGH":
		return "近 1 小时入向带宽均值持续高于阈值"
	case "DISK_IO_SUSTAINED_HIGH":
		return "近 1 小时磁盘 IO 均值持续高于阈值"
	case "GUEST_OVERLOAD_THRASHING":
		return "客机 5m/15m 负载过高或进程数异常膨胀"
	case "KVM_DEV_EXPOSED":
		return "可见 /dev/kvm（宿主机开启 CPU 透传），未运行嵌套虚拟机，计 0 分"
	case "NORMAL_CONTAINERS_OBSERVED":
		return "检测到普通应用容器，无多租户切分特征，计 0 分"
	default:
		return f.Title
	}
}

// ExplainReportPlainly returns a concise headline, non-repetitive factual bullets,
// and an optional next-step action hint for the admin console.
func ExplainReportPlainly(rep *AuditReport) (headline string, bullets []string, verifyHint string) {
	if rep == nil {
		return "暂无审计报告", nil, ""
	}
	s := rep.ProbeSnapshot
	active := 0
	hasNested, hasIncus, hasNAT := false, false, false
	for _, f := range rep.Findings {
		if f.Score > 0 && !f.Exempted {
			active++
			if f.Category == CatNestedVirt {
				hasNested = true
			}
			if strings.Contains(f.Evidence, "/var/lib/incus/containers") {
				hasIncus = true
			}
			if f.RuleID == "CONTAINER_NAT_RESELLING" {
				hasNAT = true
			}
		}
	}

	switch {
	case active == 0 && rep.Whitelisted:
		headline = "已命中白名单豁免，当前计 0 分。"
	case active == 0:
		headline = "各项指标正常，未见违规进程、嵌套虚拟化或异常发包。"
	case hasIncus && hasNAT && s != nil:
		headline = fmt.Sprintf("判定：Incus 容器切分（NAT 小鸡）。机内运行 %d 台独立容器，配置 %d 条端口转发。",
			s.ChildPIDNSCount, s.DNATCount)
		verifyHint = "可点下方「查容器/虚拟化」实时拉取子机列表与内部进程。"
	case hasNAT && s != nil && s.ChildPIDNSCount > 0:
		headline = fmt.Sprintf("判定：容器切分（NAT 小鸡）。机内运行 %d 台带独立 init/sshd 的容器，配置 %d 条端口转发。",
			s.ChildPIDNSCount, s.DNATCount)
		verifyHint = "可点下方「查容器/虚拟化」实时拉取子机列表与内部进程。"
	case hasNested:
		headline = fmt.Sprintf("判定：检出二次虚拟化或分销环境特征（%d 分 · %s）。", rep.RiskScore, severityLabelZH(rep.Severity))
		verifyHint = "可点下方「查容器/虚拟化」实时拉取子机列表与内部进程。"
	default:
		headline = fmt.Sprintf("命中 %d 项规则（%d 分 · %s）。", active, rep.RiskScore, severityLabelZH(rep.Severity))
		verifyHint = "可点下方「深入取证」查看实时进程、监听端口、计划任务与登录记录。"
	}

	for _, f := range rep.Findings {
		if active > 0 && f.Score == 0 && !f.Exempted {
			continue
		}
		prefix := "- "
		if f.Exempted {
			prefix = "- [豁免] "
		}
		bullets = append(bullets, prefix+explainRulePlainly(f, s))
	}

	if s != nil {
		decoded := DecodeUniqueNATRules(s.NATSampleLines, 6)
		if len(decoded) > 0 {
			bullets = append(bullets, "- 转发抽样（已合并重复规则）：")
			for _, d := range decoded {
				bullets = append(bullets, "  "+d)
			}
		}
	}
	return headline, bullets, verifyHint
}

// FormatCustomerNotice produces a concise, factual ticket template for customers.
func FormatCustomerNotice(rep *AuditReport) string {
	if rep == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("实例合规核查通知\n")
	fmt.Fprintf(&b, "实例：%s（IP：%s，VMID：%d）\n", rep.Hostname, firstNonEmpty(rep.IPv4, "-"), rep.VMID)
	fmt.Fprintf(&b, "时间：%s\n\n", rep.ScannedAt)

	active := 0
	for _, f := range rep.Findings {
		if f.Score > 0 && !f.Exempted {
			active++
		}
	}
	if active == 0 {
		b.WriteString("本次例行巡检未发现异常项。\n")
		return b.String()
	}

	b.WriteString("巡检发现当前实例存在以下异常项：\n")
	idx := 0
	for _, f := range rep.Findings {
		if f.Score <= 0 || f.Exempted {
			continue
		}
		idx++
		fmt.Fprintf(&b, "%d. %s\n", idx, explainRulePlainly(f, rep.ProbeSnapshot))
		if idx >= 6 {
			break
		}
	}

	if rep.ProbeSnapshot != nil {
		decoded := DecodeUniqueNATRules(rep.ProbeSnapshot.NATSampleLines, 5)
		if len(decoded) > 0 {
			b.WriteString("\n端口映射抽样：\n")
			for _, d := range decoded {
				fmt.Fprintf(&b, "- %s\n", d)
			}
		}
	}

	b.WriteString("\n请及时清理相关违规环境；如业务已获授权，请回复工单说明以便登记白名单。\n")
	return clipRunes(b.String(), 4000)
}
