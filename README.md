# fm10k-controlpanel

面向 **Silicom PE31625G24DiRA / Intel FM10840** 交换板卡的 **Debian 13 amd64** 管理面与原生控制面整合方案，提供中文 Web 控制台、事务化二层交换配置、双 OBT 端口与光学诊断、硬件温控以及带检查点回退的 GitHub 在线升级。

## 目标硬件与运行架构

- **目标板卡**：Silicom PE31625G24DiRA（Intel FM10840，`8086:15a4 / 1374:01d0`，支持 B0 / A11 修订，6 个 EPL / 24 个固定逻辑槽位 / 双 OBT 模块）
- **目标系统**：Debian 13（trixie）amd64、Linux 6.12 系列内核、独立管理网卡与 systemd
- **控制面分工**：`configd` 管理活动配置与事务回读，`switchd` 独占 ASIC / IES SDK / I²C 访问，Web 后端通过受限本机 IPC 通信；真实硬件请求失败时明确报错，不会降级伪装为模拟成功。请勿与旧 TestPoint / NetFab 栈同时运行。

## 核心能力

- **端口与 OBT 管理**：6 个 EPL、24 个固定逻辑槽位，支持 10G / 25G 拆分与 40G / 100G 合口，合口/拆分联动 VLAN 并保留可恢复备份，支持双 OBT 12-bit TX 掩码控制。
- **二层交换协议**：802.1Q VLAN、静态/动态 MAC 地址表与清理、静态 LAG / LACP、RSTP（含运行态面板与 BPDU Guard 解除入口）、LLDP 邻居发现、IGMPv1/v2 Snooping（含 IGMPv3 忽略计数提示）与本地端口镜像（SPAN）。
- **QoS 与无损 RoCEv2**：802.1p / DSCP 分类、队列映射与 DRR/SP 调度、入/出方向限速与三类风暴抑制；静态 PFC（TC3 / SMP1 无损分区与实机水位同步）、CNP 优先队列（TC7）、IEEE DCBX（non-willing 通告与对端核对）以及默认关闭的 PFC watchdog。
- **光学诊断与温控**：CXP 资质核验后的 RX 光功率、PHY / Lane 状态、受限二维接收眼图采集与微码恢复；板卡/主机温度监测、PWM / RPM 测速、12 点风扇 LUT 曲线与限时手动温控保护。
- **安全与运维**：事务化配置预览、版本校验、限时确认与自动回滚、配置备份恢复；管理员账户与 HTTPS、受限 `systemd-timesyncd` NTP 时间同步、审计日志轮转及带检查点回退的 GitHub 在线升级（OTA）。

## 硬件与能力边界

- **ECN 硬件限制**：Intel FM10840 ASIC **不支持本机队列拥塞驱动的 ECN（CE）标记**，界面的 PFC+ECN / ECN-only 模式不开放；**静态 PFC** 是当前已验证的本机无损模式。仓库单独提供独立于 ASIC 数据面的 [Linux 软件 ECN 实验通道](docs/ECN-MARKING.md) 与 [外部软件标记节点](docs/ECN-PHYSICAL-GATEWAY.md)，用于协议与端点反馈实验，不赋予 ASIC 本机 ECN 能力。
- **二层与协议边界**：不支持 RoCE over LAG，LAG 物理成员不支持独立 RSTP/IGMP/PFC 配置；IGMP 仅支持 v1/v2（收到的 IGMPv3 报告会被忽略并计数）；三层配置写请求明确拒绝、尚未开放。
- **模拟模式与外部输入**：单独运行或仅安装 Web 包时默认启用模拟后端，模拟结果不代表真实报文转发或硬件验收。原生硬件控制需要操作者本地合法提供匹配的 IES 4.3.2 SDK、对应修订的原厂平台配置（及可选眼图参考微码），这些专有材料不随仓库或 Release 分发。
- **验收声明**：端口标称速率不是实测吞吐或无损承诺；每次实板部署均应按 [硬件验收方法](docs/HARDWARE_ACCEPTANCE.md) 独立完成功能、温控与流量验收。完整能力与边界对照见 [功能范围](docs/CAPABILITY_MATRIX.md)。

## 快速开始

### 1. Release 自动安装与 OTA（`v0.2.5`）

从 [GitHub Releases](https://github.com/AAA404/fm10k-controlpanel-public/releases) 下载 `fm10k-controlpanel-0.2.5.tar.gz`、配套 `.deb`、`release-manifest.json` 和 `SHA256SUMS`。目标为全新 Debian 13 amd64、6.12 内核、唯一受支持板卡及独立管理网卡，并在本地备好 IES SDK 与原厂平台文件：

```sh
sha256sum -c SHA256SUMS
tar -xzf fm10k-controlpanel-0.2.5.tar.gz
cd fm10k-controlpanel-0.2.5
sudo ./install.sh check --sdk /path/to/ies --platform /path/to/licensed-platform.cfg \
  --management-interface mgmt0 --management-ip 192.0.2.10
```

`check` 为只读准入检查，不安装软件、不加载驱动、不启动交换服务。确认全部检查通过并安排好维护窗口后，将 `check` 改为 `install` 执行完整安装：初始数据口保持关闭，随机管理员密码写入 root 专属文件（首次改密后自动清理明文文件）。安装完成后，可在 Web 界面 **系统与维护 → GitHub 在线升级** 检查后续稳定版本并执行带检查点回退的配套升级。详见 [Release 自动安装](docs/INSTALL.md) 与 [GitHub 在线升级](docs/OTA.md)。

### 2. 本地开发与验证（模拟模式）

需要 Python 3.11+、Node.js 22.12+、C 编译器和 OpenSSL：

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.lock
.venv/bin/python -m pip install -e . --no-deps
npm --prefix frontend ci
npm --prefix frontend run build
.venv/bin/python -m fm10k_controlpanel
```

打开 <http://127.0.0.1:8080> 创建管理员。本地模拟状态写入被 Git 忽略的 `local-state/`，启用数据口前需先配置业务 VLAN。运行本地测试与公共发布检查：

```sh
.venv/bin/python -m pytest -q
npm --prefix frontend exec -- playwright install chromium
FM10K_PYTHON=.venv/bin/python node scripts/ui_smoke.cjs
bash scripts/verify_debian.sh
```

浏览器测试使用隔离模拟状态；`scripts/verify_debian.sh` 在一次性 Debian 13 容器内构建并校验公共控制面、驱动和 Web 包，无需原厂平台文件或 SDK。

## 文档索引

| 主题 | 文档 |
|---|---|
| 版本与范围 | [更新说明](docs/RELEASE_NOTES.md) · [功能范围](docs/CAPABILITY_MATRIX.md) |
| 安装与运维 | [Release 自动安装](docs/INSTALL.md) · [安装、HTTPS、升级和恢复](docs/DEPLOYMENT.md) · [GitHub 在线升级](docs/OTA.md) · [系统时间](docs/TIME_SYNC.md) |
| 构建与架构 | [构建与外部输入](docs/BUILD.md) · [原生控制面与板级映射](docs/NATIVE_INTEGRATION.md) · [确认窗口与协议计时](docs/NATIVE_TIMERS.md) |
| RDMA / RoCE 与 ECN | [RDMA / RoCE](docs/ROCE.md) · [RoCE 页面与接口](docs/ROCE-UI.md) · [RDMA 分类与 DCBX](docs/RDMA-EXTENSIONS.md) · [PFC watchdog](docs/PFC-WATCHDOG.md) · [软件 ECN 实验](docs/ECN-MARKING.md) · [外部 ECN 节点实验](docs/ECN-PHYSICAL-GATEWAY.md) |
| 光学、验收与许可 | [光模块与眼图](docs/OPTICS.md) · [硬件验收方法](docs/HARDWARE_ACCEPTANCE.md) · [第三方声明](docs/THIRD_PARTY_NOTICES.md) |

## 源码结构与许可

- `backend/`：FastAPI 管理面服务、配置模型、编解码、安装器与 OTA 引擎
- `frontend/`：Vue 3 / TypeScript 中文 Web 控制台
- `hardware/native/`：板级温控、光模块监测与二维眼图算法
- `vendor/netlab/`：保留原始来源和许可的原生控制面守护进程（`configd` / `switchd` / `l2d` / `stpd` / `ifd` / `mgmtd` / `chassisd` 等）
- `deploy/`、`scripts/`、`tests/`：Debian 打包、systemd 单元、发布门禁脚本与全栈回归用例

项目自有代码采用 [Apache-2.0](LICENSE) 许可。Linux 驱动及 Avago 适配代码保留各自许可，详见 [NOTICE](NOTICE) 与 [第三方声明](docs/THIRD_PARTY_NOTICES.md)。`SOURCE_MANIFEST.json` 记录导入源码的原始摘要及外部输入；原厂配置、IES SDK、参考微码和设备运行状态不随源码分发。
