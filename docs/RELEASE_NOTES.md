# 更新说明

当前源码版本：`0.2.5`，以仓库根目录的 `VERSION` 为准。

## v0.2.5 PFC 无损缓冲、控制面可靠性与运维加固

### PFC / QoS / 无损缓冲修复

- 修复 `FM_MTU_LIST`（`FM10000_MTU_TABLE[0..7]`）在启动后停留在 IES 4.3.2 默认 `16383 B` 导致无损共享水位线被压缩的问题：在启动初始化、端口 MTU 变更、`L2_PLAN` 应用/回滚及 TC/PFC 启用路径按实际用户口最大帧长同步 `FM_MTU_LIST`（`hal_qos_sync_mtu_table()`），在 1518 B MTU 下释放 434.8 KiB 无损缓冲余量；同步扩展 `buffer_budget()` 与实机 SMP1 共享水位（`operational_shared_pause_on_bytes` / `operational_shared_pause_off_bytes`）读回，并在端口模式、速率、MTU 变更及强制重同步时联动重算自动暂停水位。
- `l2_hw_qos_pfc_mismatch()` 补检 `pc3-smp` 与 `rx-class-mask-hardware`（兼容 PFC watchdog 恢复租约期间的暂存掩码），防止硬件实际队列映射或 RX 暂停掩码漂移被漏报。
- DSCP 信任模式（`HAL_QOS_TRUST_DSCP`）在物理口与聚合口路径移除 `FM_PORT_SWPRI_VPRI1` 优先级来源，避免非 IP 帧经 PCP 泄漏进无损 TC3 或 CNP TC7 队列；同步修正 `preflight()` 在 DSCP 模式下的信任配置建议。
- 规避 IES 4.3.2 `FM_QOS_SHARED_PAUSE_ENABLE` 在逻辑口与物理口编号不一致时按逻辑口移位读回的缺陷，`qos_shared_pause_enable_get()` 改为按物理口直读 `CM_SHARED_SMP_PAUSE_CFG`。
- `l2_validate.c` 禁止在 LAG 物理成员上配置 PFC，并将单口 PFC 约束为全关（`0`）或受支持的 TC3/SMP1（`rx=8 tx=8 lossless=2 shared=2`）合法掩码组合。
- 前端 RoCE 诊断表补齐 802.3x Pause 收/发计数、发送暂停 SMP 掩码、`PC3 → SMP` 及硬件 RX 暂停掩码列，并提示普通 802.3x Pause 对 TC3 及 watchdog 计时的影响；`RoceSettings.vue` 的 `addVlan()` 增加 PVID 冲突防护（已将该 VLAN 设为 PVID 的端口保持 Untagged 并提示，不重复加入 Tagged）；配置预览补全 PFC watchdog 嵌套字段中文标签。

### 二层协议与控制面可靠性

- `switchd` 完善 STP 入口准入（`hal_rpc_admit()`）与 bind 后快照缓存保护：协议运行时、L2 计划应用/回滚等被拒绝的 RPC 不再误清空有效的 STP 快照缓存。
- 新增 Web RSTP 运行态面板（展示桥 ID、根桥、根端口与路径开销、逐端口角色/转发状态/BPDU 计数与阻断原因）及 `POST /api/v1/operational/rstp/clear-bpdu-guard` 解除入口；`mgmtd` 路由白名单与 `stpd` 严校验请求负载并在存在协议层阻塞时不误放行转发。
- 按 IEEE 802.1w 32-bit 标准更新 `platform_config.py` 与 `stpd` 端口、合口及聚合默认路径开销；在配置模型层禁止为 LAG 物理成员单独配置 RSTP 边缘端口、BPDU 保护、路径开销或端口优先级，避免参数静默丢失。
- 修复 IGMP Snooping 与 LAG 组合的校验及编译冲突（拒绝将 LAG 成员配置为 IGMP 路由器口、fast-leave 口或静态组播成员，`netlab_codec.py` 编译时跳过 LAG 成员）；`l2d` 新增 `igmpv3-ignored` 计数与首次告警日志，并在 API 与 Web IGMP 面板展示协议报文统计及 IGMPv3 忽略提示。
- 补齐端口出方向限速（`egress_kbps`）与入方向一致的硬件下限校验（`0` 关闭或 `>= 22000 kbps`）与前端提示，并统一板卡内部调度预留计算接口（`internal_reserved_gbps()`）。

### 系统运维、OTA 与稳定性加固

- `mgmtd-audit.log` 排除高频只读查询（成功的 `MGMTD_ACCESS_VIEW` 请求），以 `O_NOFOLLOW` 和 `0600` 权限打开并内置 5 MiB 自动轮转（`.1`）；OTA 检查点备份排除 `mgmtd-audit.log*`、`*.log` 与 `initial-admin.json`，防止日志膨胀拖慢回滚或将初始明文凭据带入快照。
- 首次安装生成的 nginx drop-in 补齐 `StartLimitIntervalSec=0`、`Restart=on-failure`、`RestartSec=5s`，应对管理接口地址延迟就绪；`time_helper.py` 写配置前自动创建父目录。
- OTA 与部署门禁加固：眼图活跃态门禁补齐 `preparing` 与 `reading` 状态（同步保护配置提交、OTA 升级与 RoCE 部署）；`fm10k-update-worker.service` 调整为 `After=local-fs.target` 且 `Before=fm10k-switch.target fm10k-switchd.service fm10k-panel.service`，确保断电中断后先恢复检查点再拉起交换服务；GitHub 检查更新收敛至 26 秒总超时预算并优化退避，避免触及上层超时且不在请求结束前误清状态；worker 启动失败自动解除维护锁，异常早退清理临时 `.stage-*`/`.rollback-*` 目录，并通过 `prune_artifacts()` 按有效 `rollback.deb` 保留最新可用回滚检查点并回收旧暂存与下载目录。
- 清理 `chassisd`、`ifd`、`l2d`、`switchd`（`sdk_init.c`、`fm10k_eye.c`）、`fm10k_eye_scan.c` 及后端 `service.py` 遥测新鲜度与草稿有效期中的 6 类墙钟（`CLOCK_REALTIME`）定时器依赖，改用单调时钟，避免 NTP 校时跳变触发误超时或数据误判过期。
- 消除 `chassisd` 在 FM10K 原生模式及接口不支持时的无效旧传感器 RPC 轮询报错；非 ASIC 原生守护进程（除 `switchd` 外）启用受限 `Restart=on-failure`（`RestartSec=3s`、`StartLimitIntervalSec=60`、`StartLimitBurst=5`）；放宽 `fm10k_eye_preempt()` 等待列排空与微码恢复上限至 20 秒；`fm10k_monitor.c` 增加 `rx_power_qualification_reason` 明确报告未验证光模块料号的拒绝原因并保持 fail-closed。
- 后端并发与安全加固：确认/回滚使用 `OwnerQueue` 125 秒超时并统一映射 `TimeoutError` 为 `HTTP 504`；作业快照 `deepcopy` 收敛至持锁区间消除并发竞争；OTA 安装请求在完成忙状态检查后释放锁再转发 worker 避免阻塞只读接口；`netlab.py` 缓存动态加载的 `bin/cli/session.py` IPC 客户端模块；`audit.jsonl` 以 `0600` 创建且读取接口跳过损坏行并报告 `malformed_lines`；管理员改密后及 OTA 提交后自动清理明文 `initial-admin.json`。
- 修复 `tests/native_scope_test.c` 时钟节拍相等导致的并发测试竞态，并新增覆盖原生 STP 准入、核心守护进程、PFC/QoS、OTA 清理及前后端交互的回归用例。

### 前端体验与交互修复

- 流量管理页将「802.1p 优先级 → 队列（TC）映射」与「队列（TC）DRR 权重」拆分为独立双表，RoCE 启用时即便全局调度为严格优先级也解锁 DRR 权重编辑并明确标注保留队列语义。
- 链路聚合列表改用稳定对象 key（`lagKey`）修复修改聚合名称时输入框失焦问题，并补齐 LAG、RSTP、LLDP、IGMP 运行态手动刷新按钮与加载/错误反馈。
- `numbers()` 与 `tagged()` 改为 `parsePositiveIntList()` 过滤非法输入和脏数据并规范回写；MAC 清理、RSTP 与端口镜像端口列表改由草稿配置 `draftActivePorts` 推导，合口/拆分草稿未提交前即可同步联动。
- `EyeDiagram.vue` 增加非 HTTPS 环境下 `crypto.randomUUID` 降级兼容，并修复启动/取消失败时的错误提示与误轮询问题。
- `OtaUpdates.vue` 动态展示后端返回的仓库名称（公开默认回退 `AAA404/fm10k-controlpanel-public`）；`inactiveReferences()` 补全子口 `RoCE`、`MTU`、`LLDP`、`RSTP`（含 `port_priority !== 128`）及 `IGMP`（含 `direct_receiver`）引用检查。

本版本完成后端、原生 C、前端构建、脚本及公开发布门禁自动化回归；具体板卡的端口转发、无损拥塞与长期稳定性仍须由部署者按 `docs/HARDWARE_ACCEPTANCE.md` 独立验收。

## v0.2.4 实板在线升级恢复

- 修复 IGMP 运行态恢复对暂停时长和成员到期时间的错误上限。跨重启的端口暂停时长可能大于本次开机时长；旧规则会拒绝有效的持久记录，使 `l2d` 启动失败并触发 OTA 回退。
- 增加跨重启长暂停场景的原生进程恢复回归测试。
- 保留 v0.2.3 的在线升级按钮稳定性和统一样式修复。

## v0.2.3 在线升级界面修复

- 后台每 4 秒读取更新状态时保持按钮状态稳定；只有手动刷新和提交请求期间显示相应按钮的忙碌状态。
- 后台单次读取失败不再立即禁用安装操作；连续读取失败时提示连接问题，读取恢复后自动清除提示。
- “安装”使用主按钮样式，“检查更新”和“刷新状态”使用统一的次按钮样式。
- 浏览器回归覆盖后台读取挂起时的按钮可用性、操作样式、服务重启后的状态恢复及移动布局。

## v0.2.2 OTA 修复记录

- 修复进入维护模式时的配置修订号误判。configd 对面板报告的修订号比持久提交指针大 1；更新器现在使用相同的编号规则比较，仍会拒绝维护窗口中的真实并发配置提交。
- GitHub Release 连接在 DNS、TLS 或连接中断等临时网络错误后最多重试两次；HTTP 拒绝、权限与清单校验错误仍立即失败，不跳过资产摘要校验。
- 更新安装与 Release 传输测试覆盖上述两种情况。

在 Debian 13、6.12 内核的 A11 实板上，使用本地修补的旧版更新器完成了 v0.2.0 到 v0.2.1 的在线升级：新版原生服务、Web、受信任 HTTPS、配置回读及版本检查通过，配置摘要与升级前一致。一次硬件 mux 访问失败触发自动回退，旧版与配置均恢复；再次升级成功。该偶发硬件访问失败尚未定位，业务流量未验收。已安装的 v0.2.1 包本身仍含上述 OTA 问题，升级前需按维护方案修补更新器或使用离线迁移；本版将修复纳入正式制品。

## v0.2.1 修复记录

- 安装检查提前核验 PCI BAR0（至少 1 MiB）和 BAR4 已分配。缺少寄存器映射资源时，会在修改系统前停止安装。对于确认由 Linux 重新分配桥资源引起的板卡，安装文档记录了 `pci=realloc=off` 的诊断与重启核验方法；安装器不自动修改主机启动参数。
- 修复原生程序构建目录权限：以受控 umask 构建并清除组与其他用户的写权限，避免守护进程的启动保护拒绝执行。
- 修复 Debian 包在 `FM10K_PACKAGE_NO_START=1` 时仍启用服务的问题。首次安装仅在原生回读、Web 与受信任 HTTPS 健康检查通过后启用开机服务；失败时记录失败状态并清理已启用的单元。
- 修复包含 SDK 内部端口的 STP 快照枚举，内部端口不再占用 24 个用户端口预算，同时保留枚举步数上限。
- 修复 DHCP 管理地址在 nginx 启动后才出现时的开机绑定失败：生成的 nginx 配置会等待指定接口取得指定地址，HTTPS 健康检查覆盖实际管理入口。

这些修复的本地预览曾在 Debian 13、6.12 内核的 A11 实板安装并重启验证：PCI BAR、UIO、13 个原生服务、面板、nginx 和 HTTPS 恢复正常，配置回读为同步状态。正式 v0.2.1 制品仍应由部署者在自己的板卡上验证端口与流量；本次未做业务转发验收。

## v0.2.0 功能概览

## 安装与 GitHub 更新

- 完整 Release 压缩包、Debian Web 包、版本化清单和 SHA-256 文件；逐文件清单校验并限制解压内容。
- 全新 Debian 13 amd64 的只读准入与显式自动安装：系统、内核、板卡 PCI/VPD 修订、管理接口、SDK/平台文件、驱动/UIO 和旧栈冲突检查。
- 本地构建原生交换程序及 DKMS 驱动，生成关闭数据口的初始配置、HTTPS 与随机管理员凭据。
- GitHub 稳定版本检查、原生/Web 配套升级、维护期间写入锁定、配置与账户保留、失败回退及中断恢复。
- 公开仓库免令牌，私有仓库可使用 root 专属只读凭据；不会自动检查或安装，也不会在模拟模式访问板卡。
- 发布工作流通过公共 CI 和容器包安装后创建草稿供审核，不改变仓库可见性。

## 控制面

- 配置预览、限时确认、回滚、控制恢复及持久事务结果。
- EPL 合口/拆分联动 VLAN，保留可恢复的拆分配置；端口详情支持缩放和按需诊断。
- 账户轮换保留替换后的会话，异步操作明确显示提交、回读及恢复状态。
- 协议、维护暂停、登录和确认窗口使用单调计时；系统时间由受限 NTP helper 管理。

## RDMA 与光学

- PCP/DSCP 静态 PFC、CNP 队列、IEEE DCBX、暂停诊断及默认关闭的 watchdog。
- PFC 生成映射与事务回滚、拥塞丢弃统计按本型号接口处理。
- RX 功率、二维接收眼图、取消和原生状态恢复；外部固件单独提供。
- Linux 软件 ECN 工具独立于 ASIC 数据面，保留真实能力限制。

## 源码分发

- 自有代码采用 Apache-2.0，第三方许可单独保留。
- 原厂平台配置、SDK 和参考固件由操作者本地提供，生产摘要校验保持启用。
- API 和诊断导出保留兼容字段，但不预置历史现场测试结果。
- Debian 包按显式文档白名单构建，公共 CI 使用人工平台样例。
