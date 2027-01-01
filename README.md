# idc_vm_audit — PVE 虚拟机安全与合规审计插件（管理员专用）

面向 `idc-Billing` 插件端点平台（ABI v1，WASM 沙箱）的**纯管理员**安全审计插件。基于 **PVE QGA 单次只读探针** + **PVE 1 小时 RRD 性能指标** 交叉印证，自动识别二次虚拟化售卖、恶意挖矿、发包扫描、BT/PT 滥用、资源持续异常与 QGA 逃逸行为。

## 核心特性

1. **严格仅限管理员访问**
   - `plugin.json` 仅申报 `admin_page`、`admin_service_panel` 与 `scope=admin` 的 JSON API；**不申报**任何客户面板/客户页/Webhook。
   - 插件入口顶层实施纵深防御：遇到 `actor.type == "customer"` 或客户表面请求直接返回 `Hidden: true, Error: "admin-only plugin"`。
2. **五大风控维度（交叉印证，降低误报）**
   - **二次虚拟化与切分售卖 (`nested_virt`)**：检测活跃 `qemu-system-*` / `firecracker` / `vboxheadless`、`libvirtd` / `virtqemud` 守护进程、`PVE / Virtualizor / SolusVM / VirtFusion / NoKVM / OneClickVirt` 面板与 `LXC/LXD/Incus` 客机目录、非根 PID 命名空间内运行 `systemd/init/sshd/dropbear` 的多租户容器特征以及批量 `DNAT` / SSH 端口转发（面板端口仅作佐证不单独告警，探针采用四层防自匹配保护）。
     - **零误报设计**：少量普通 Docker 应用容器（无子命名空间 `init/sshd`、无批量 `:22` DNAT、未达阈值）及宿主机 `cpu: host` 透传但未运行嵌套虚拟化进程的 `/dev/kvm` 仅记录 `info` 提示，**风险评分为 0**。
   - **恶意挖矿 (`crypto_mining`)**：匹配 `xmrig`、`cpuminer`、`nbminer`、`kdevtmpfsi`、`kinsing`、`stratum+tcp` 等进程/参数，及矿池常用端口外连（3333/4444/5555/7777/14444/14433）。
   - **发包扫描与网络滥用 (`network_abuse`)**：检测 `masscan`/`zmap`/`zgrab`/`hping3`/`hydra`/`rustscan`、高 `SYN_SENT`/高 `conntrack` 以及可选的 BT/PT 客户端（`qbittorrent-nox`、`transmission-daemon`、`deluged`、`rtorrent`、`aria2c`）。
   - **持续资源异常 (`resource_abuse`)**：基于 PVE RRD 最近 1 小时均值/峰值/高占比判定持续 CPU、出向带宽（同时参考套餐带宽 85%）与磁盘 IO 过载，短时业务尖峰不误报。
   - **QGA 失联与对抗逃逸 (`qga_evasion`)**：运行中 Linux VM 若 QGA 超时失联且 RRD 持续高负载，立即升级为 `QGA_OFFLINE_HIGH_LOAD` 高危告警；同时检测 `/etc/ld.so.preload` 非空及高负载但 `ps` 可见 CPU 极低的进程隐藏特征。
3. **多阶段异步巡检 & 自动告警**
   - 批量巡检采用 `job.enqueue` + `RequeueAfter` 多阶段状态机（每阶段最多 6 台或 40s），不触发宿主超时或内存压力。
   - 默认每 4 小时定时巡检（`auto_patrol`），新开通机器 10 分钟后自动执行首次基线审计。
   - 告警通过 `notify.staff_alert`（`ops` 或 `admin` 通道）推送，内置冷却时间防刷屏，支持 `service.terminated` 自动清理历史 KV。
4. **一键取证与人工止损**
   - 内嵌 1 小时 RRD 趋势图、一键复制取证报告（工单/滥用通知）、细粒度白名单豁免（`nested_virt` / `containers` / `resource_abuse` / `all`）。
   - 关机与强制断电（`ConfirmInput: "STOP"`）仅允许管理员在前台交互界面触发，绝不在后台任务中自动执行。

## 安装与启用

1. 从 [Releases](https://github.com/wanlilili/idc_vm_audit/releases) 下载 `idc_vm_audit.zip`（或自行按下方脚本构建）。
2. 登录 `idc-Billing` 管理后台 → **插件** → 上传 `idc_vm_audit.zip`。
3. 核对权限清单（包含 `guest.exec` 与 `services.power` 两项 L3 高危权限）并通过管理员 **Step-Up** 二次验证启用插件。
4. 在插件设置中按需调整审计节点、豁免套餐、告警通道与阈值；保存配置后会自动同步 `auto_patrol` 定时任务。
5. 进入后台 **插件 → VM 安全审计**，点击「立即全量巡检」。

## 管理员 JSON API

全部端点均限定 `scope: "admin"`（路径 `/api/v1/admin/plugins/idc_vm_audit/api/<endpoint>`）：

| Method | 端点 | 参数 | 说明 |
|---|---|---|---|
| `GET` | `overview` | 无 | 汇总纳管实例数、已审计数、各风险等级分布与最近巡检状态 |
| `GET` | `findings` | `min_level` / `category` / `node_id` | 过滤并返回 `AuditSummary` 列表 |
| `GET` | `report` | `service_id` | 获取单台实例的完整取证报告 |
| `POST` | `scan` | `service_id` 或 `mode=all\|risky` | 同步执行单机审计或排队后台多阶段批量巡检 |

## 本地构建

```powershell
# Windows PowerShell
powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

```bash
# Linux / macOS
./scripts/build.sh
```

> 说明：本仓库 vendored 了 `idc-Billing` 的纯标准库 `pkg/pluginsdk`（无外部依赖），可直接独立克隆与构建。
