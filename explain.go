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
		return " [子机SSH远程登录]"
	case "3389":
		return " [远程桌面RDP]"
	case "80", "443":
		return " [Web服务]"
	case "25":
		return " [SMTP邮件]"
	case "53":
		return " [DNS]"
	default:
		return ""
	}
}

// HumanizeNATRule parses one nftables or iptables DNAT line into plain Chinese.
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
		line = fmt.Sprintf("公网 %s %s 端口 ──转发至──▶ 内部地址 %s%s", proto, extPort, dest, portPurposeLabel(dest))
		return key, line, true
	}
	if m := reIPTablesDNAT.FindStringSubmatch(t); len(m) == 4 {
		proto := strings.ToUpper(m[1])
		extPort := strings.ReplaceAll(m[2], ":", "-")
		dest := m[3]
		key = proto + "|" + extPort + "|" + dest
		line = fmt.Sprintf("公网 %s %s 端口 ──转发至──▶ 内部地址 %s%s", proto, extPort, dest, portPurposeLabel(dest))
		return key, line, true
	}
	if m := reForkproxy.FindStringSubmatch(t); len(m) == 5 {
		proto := strings.ToUpper(m[1])
		extPort := m[2]
		dest := m[4]
		key = proto + "|" + extPort + "|" + dest
		line = fmt.Sprintf("公网 %s %s 端口 ──转发至──▶ 内部地址 %s%s", proto, extPort, dest, portPurposeLabel(dest))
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
			return "检测到 IncuDal 容器分销被控端 /etc/incudal-agent，常见于自动化 NAT 小鸡售卖平台。"
		}
		if strings.Contains(f.Evidence, "/var/lib/incus/containers") {
			return "系统在客机硬盘上发现了 Incus（LXD 分支，常见于 OneClickVirt / NAT 开小鸡脚本）的独立系统容器目录，里面存放着多台独立子系统的文件系统。"
		}
		if strings.Contains(f.Evidence, "/var/lib/lxc") || strings.Contains(f.Evidence, "lxd/containers") {
			return "系统发现了 LXC / LXD 独立系统容器目录，表明该云主机被用来嵌套创建了多台小型独立系统。"
		}
		if strings.Contains(f.Evidence, "/var/lib/libvirt/images") {
			return "系统发现了 libvirt 虚拟机磁盘镜像目录，表明客机内部存在嵌套虚拟机镜像。"
		}
		return "系统在客机内检测到了虚拟机管理面板（如 PVE / Virtualizor / SolusVM / 魔方等）或子机目录，疑似用于二次切分售卖。"
	case "CONTAINER_NAT_RESELLING":
		if s != nil && len(s.ChildPIDNSInitProcs) > 0 && s.DNATSSHCount > 0 {
			return fmt.Sprintf("这台云主机内部同时运行着 %d 个相互隔离的完整子系统（每个子系统都有独立的 init 进程与独立 sshd 登录服务），并配置了 %d 条端口转发规则（其中约 %d 条映射到子机 22 号 SSH 端口，Incus/nftables 通常每条转发会生成内外网 2 条规则）。这与普通 Docker 部署网站/数据库完全不同，是典型的「NAT 开小鸡」架构。",
				s.ChildPIDNSCount, s.DNATCount, s.DNATSSHCount)
		}
		if s != nil && s.ChildPIDNSCount > 0 {
			return fmt.Sprintf("检测到 %d 个独立运行 init/sshd 的隔离容器，或开启了内核转发与批量端口映射，高度疑似在单台云主机内切分多台子机。", s.ChildPIDNSCount)
		}
		return "检测到隔离容器与批量 NAT 端口转发组合特征，疑似切分多台 NAT 子机。"
	case "NESTED_KVM_ACTIVE":
		return "客机内正直接运行 QEMU/KVM/Firecracker/VMware 等嵌套虚拟机进程，属于直接套娃开虚拟机。"
	case "LIBVIRT_DAEMON_ACTIVE":
		return "客机内已运行 libvirt 虚拟化管理守护进程（暂未看到开机子机，建议核实用途）。"
	case "NESTED_SYSTEM_CONTAINER_RUNTIME":
		return "客机内运行了 Sysbox 等系统容器运行时，可将容器伪装为独立 VPS 环境。"
	case "HIGH_CONTAINER_DENSITY":
		return "客机内运行的容器数量超过预设阈值，但未发现独立 init/sshd 特征；如属正常微服务集群可设置「容器/NAT」局部白名单。"
	case "MINER_PROCESS_DETECTED":
		return "客机内检测到明确的加密货币挖矿程序或矿池连接参数。"
	case "MINER_STRATUM_CONN":
		return "客机正在外连矿池常用端口，同时 CPU 占用明显偏高，高度疑似挖矿。"
	case "UNAUTHORIZED_IP_HIJACK":
		return "客机主网卡上私自绑定了未登记给该实例的同网段公网 IPv4 地址，可能导致同宿主机其他客户断网或流量被劫持。"
	case "UNAUTHORIZED_IP_BINDING":
		return "客机主网卡绑定了财务系统未登记的公网 IPv4 地址，建议核实是否为异常配置或盗用。"
	case "ARP_SPOOF_TOOL_ACTIVE":
		return "客机内正在运行 ARP 欺骗/二层中间人攻击工具，直接威胁同母鸡邻居实例网络安全。"
	case "DDOS_TOOL_ACTIVE":
		return "客机内正在运行 DDoS / 压力发包攻击工具。"
	case "SCAN_ATTACK_TOOL_ACTIVE":
		return "客机内正在运行端口扫描或密码爆破工具。"
	case "OUTBOUND_BRUTEFORCE_ACTIVE":
		return "客机正在向外网大量目标发起 SSH/Telnet/SMB/RDP/VNC 登录连接，高度疑似弱口令爆破或蠕虫感染。"
	case "SMTP_SPAM_SUSPECTED":
		return "客机正在直接向外网大量 25 端口发起邮件连接，极易导致整段母鸡 IP 被拉黑进 Spamhaus。"
	case "UDP_FLOOD_SUSPECTED":
		return "客机存在海量 UDP 并发套接字并伴随持续高出向带宽，疑似 UDP 放大/洪水发包。"
	case "SYN_FLOOD_OR_BRUTEFORCE":
		return "客机当前半开连接数或总连接追踪数异常飙升，疑似扫描/发包/爆破或遭洪水冲击。"
	case "TOR_RELAY_ACTIVE":
		return "客机正在运行 Tor 中继/出口节点并对外监听端口或承载大量连接，存在滥用与投诉风险。"
	case "P2P_TORRENT_ACTIVE":
		return "客机正在运行 BT/PT 下载客户端，可能长期占满带宽或触发版权投诉。"
	case "LKM_ROOTKIT_DETECTED":
		return "客机内核已加载已知 Rootkit 隐藏模块，说明系统可能已被深度入侵。"
	case "KERNEL_THREAD_MASQUERADE":
		return "检测到用户态程序伪装成 Linux 内核线程名称运行，属典型木马隐匿手法。"
	case "FILELESS_OR_SHM_EXEC":
		return "检测到从内存盘 /dev/shm、隐藏临时目录或已被删除文件运行的进程，属常见木马/无文件挖矿特征。"
	case "EXTRA_UID0_ACCOUNT":
		return "客机 /etc/passwd 中存在除 root/toor 之外的超级管理员（UID=0）账号，疑似留有后门。"
	case "PROCESS_HIDING_SUSPECTED":
		return "存在 /etc/ld.so.preload 劫持库或高负载却看不到占用进程的现象，高度疑似进程隐藏 Rootkit。"
	case "QGA_EXEC_BLOCKED":
		return "客机 QEMU Agent 虽存活，但显式禁用了 guest-exec 指令，无法读取内部安全状态（疑似刻意屏蔽审计）。"
	case "QGA_OFFLINE_HIGH_LOAD":
		return "运行中虚拟机 QGA 失联且伴随高资源占用，疑似关闭 Agent 逃避审计或机器卡死。"
	case "QGA_UNREACHABLE":
		return "运行中虚拟机 QGA 暂不可达，本次仅完成了宿主机 1 小时 RRD 性能指标检查。"
	case "CPU_SUSTAINED_HIGH":
		return "过去 1 小时平均 CPU 占用持续超过阈值（短时业务尖峰不会误报），请核查是否挖矿或死循环。"
	case "NET_OUT_SUSTAINED_HIGH":
		return "过去 1 小时平均出向带宽持续逼近或超过阈值，请核查是否大流量外发/代理/发包。"
	case "NET_IN_SUSTAINED_HIGH":
		return "过去 1 小时平均入向带宽持续偏高，请核查是否下载滥用或遭受入向攻击。"
	case "DISK_IO_SUSTAINED_HIGH":
		return "过去 1 小时平均磁盘读写吞吐持续过高，可能影响同宿主机其他客户硬盘性能。"
	case "GUEST_OVERLOAD_THRASHING":
		return "客机 5 分钟与 15 分钟平均负载持续过高或进程数异常膨胀，可能存在 Fork 炸弹或失控任务。"
	case "KVM_DEV_EXPOSED":
		return "提示信息（0 分，不算违规）：宿主机开启了 CPU 透传导致客机内可见 /dev/kvm，但当前并未运行任何嵌套虚拟化程序。"
	case "NORMAL_CONTAINERS_OBSERVED":
		return "提示信息（0 分，不算违规）：检测到普通应用容器（如 Docker 网站/数据库），无多租户 init/sshd 或批量 SSH 转发特征。"
	default:
		return f.Title
	}
}

// ExplainReportPlainly converts a forensic AuditReport into plain Chinese
// conclusion, itemized reasoning bullets, and recommended deep-check guidance.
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
		headline = "已配置白名单豁免，当前有效风险评分为 0 分。"
		verifyHint = "如需复查豁免前的原始证据，可展开下方「命中规则」或执行「实时深入取证」。"
	case active == 0:
		headline = "未发现违规行为，客机进程、网络与 1 小时资源指标均在正常基线内。"
		verifyHint = "如需二次人工抽检，仍可点击下方「一键全套深入取证」直看实时进程与端口。"
	case hasIncus && hasNAT && s != nil:
		headline = fmt.Sprintf("高度确认（非误报）：该实例内部使用 Incus 切分了 %d 台独立运行的 NAT 子机（每台自带独立 init 与 SSH 服务，并配置了 %d 条端口转发规则）。",
			s.ChildPIDNSCount, s.DNATCount)
		verifyHint = "点击下方「查小鸡/容器/虚拟机清单」可直接拉取每台子机的名称、系统版本、内部进程及完整公网→内网端口映射表，100% 复核。"
	case hasNested:
		headline = fmt.Sprintf("检测到明显的二次虚拟化 / 切分环境特征（当前有效风险评分 %d 分 · %s）。", rep.RiskScore, severityLabelZH(rep.Severity))
		verifyHint = "建议点击下方「查小鸡/容器/虚拟机清单」和「查完整进程与进程树」直采实时证据；如为合同授权客户，可设置「仅二次虚拟化」局部白名单。"
	default:
		headline = fmt.Sprintf("共命中 %d 项有效风险规则（风险评分 %d 分 · %s），请结合下方白话解读与实时深入取证复核。",
			active, rep.RiskScore, severityLabelZH(rep.Severity))
		verifyHint = "点击下方「一键全套深入取证」可实时读取客机完整进程树、监听端口、定时任务与 SSH 登录记录。"
	}

	for _, f := range rep.Findings {
		prefix := "• "
		if f.Exempted {
			prefix = "• [已豁免] "
		} else if f.Score == 0 {
			prefix = "• [提示] "
		} else {
			prefix = fmt.Sprintf("• [%s +%d分] ", severityLabelZH(f.Severity), f.Score)
		}
		bullets = append(bullets, prefix+explainRulePlainly(f, s))
	}

	if s != nil {
		decoded := DecodeUniqueNATRules(s.NATSampleLines, 6)
		if len(decoded) > 0 {
			bullets = append(bullets, fmt.Sprintf("• 端口转发抽样翻译（去重后展示前 %d 条，内外网 hairpin 规则已自动合并）：", len(decoded)))
			for _, d := range decoded {
				bullets = append(bullets, "   └ "+d)
			}
		}
		if rep.RRD.Samples > 0 && rep.RRD.AvgCPUPct < 20 && hasNested {
			bullets = append(bullets, fmt.Sprintf("• 补充说明：虽然当前 1 小时平均 CPU 只有 %.1f%%、出向仅 %.1f Mbps（小鸡目前较空闲），但虚拟化子机与端口转发规则已真实部署运行，不属于资源误报。",
				rep.RRD.AvgCPUPct, rep.RRD.AvgNetOutMbps))
		}
	}
	return headline, bullets, verifyHint
}

// FormatCustomerNotice produces a polite, jargon-free Chinese ticket/notice
// ready to copy and send directly to the customer.
func FormatCustomerNotice(rep *AuditReport) string {
	if rep == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("【云服务器安全与合规核查通知】\n")
	fmt.Fprintf(&b, "涉及实例：%s（IP：%s，VMID：%d）\n", rep.Hostname, firstNonEmpty(rep.IPv4, "-"), rep.VMID)
	fmt.Fprintf(&b, "检测时间：%s\n\n", rep.ScannedAt)

	active := 0
	for _, f := range rep.Findings {
		if f.Score > 0 && !f.Exempted {
			active++
		}
	}
	if active == 0 {
		b.WriteString("您好！本次例行安全巡检未发现该实例存在违规异常，可继续正常使用。\n")
		return b.String()
	}

	b.WriteString("您好！系统在常规合规安全巡检中发现上述实例存在以下需核实/整改的情况：\n")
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
			b.WriteString("\n检测到的端口转发示例：\n")
			for _, d := range decoded {
				fmt.Fprintf(&b, "  - %s\n", d)
			}
		}
	}

	b.WriteString("\n请您于收到本通知后及时核查并清理相关违规程序/子系统（如确有合法业务授权需求，请回复工单说明用途以便管理员登记白名单豁免）。感谢您的理解与配合！\n")
	return clipRunes(b.String(), 4000)
}
