<div align="center">

# OnePlus 6/6T BakaSU + SUSFS

基于 LineageOS Linux 4.9.337 的可复现 AnyKernel3 自动构建项目

[![Build AK3](https://github.com/chorusfruit-233/OnePlus_SDM845_BakaSU_SUSFS/actions/workflows/build-ak3.yml/badge.svg)](https://github.com/chorusfruit-233/OnePlus_SDM845_BakaSU_SUSFS/actions/workflows/build-ak3.yml)
[![Kernel](https://img.shields.io/badge/kernel-4.9.337-informational)](https://github.com/LineageOS/android_kernel_oneplus_sdm845)
[![BakaSU](https://img.shields.io/badge/BakaSU-integrated-success)](https://github.com/Baka-SU/BakaSU)
[![SUSFS](https://img.shields.io/badge/SUSFS-v2.4.0_inline_hook-orange)](https://github.com/JackA1ltman/NonGKI_Kernel_Build_2nd)
[![Devices](https://img.shields.io/badge/devices-OnePlus_6%20%7C%206T-blue)](#兼容性)
[![License](https://img.shields.io/badge/license-GPL--3.0-blue)](#许可证)

</div>

本仓库不是 kernel 源码仓库，而是一套独立的拉取、移植、编译、验证和打包流程。

主分支 `main` 已合入 Mihomo 热点下联 `packet_rewrite`
和本机 cgroup socket-address 的 BPF 回移，以及 TC `socket_assign` 的
direct lookup 与隔离网络命名空间路径。
新版 Mihomo 可通过网络命名空间标识区分同一 cgroup 中的连接，
避免将使用独立网络的容器连接重定向到宿主监听端口。
隔离 TC 模式还支持单独设置专用网络的 TCP TIME_WAIT 上限，不改变手机主网络的设置。
范围、源码版本及 QEMU/真机验证方法见
[Mihomo eBPF 实验说明](docs/mihomo-ebpf-backport.md)。

主分支同时集成 cgroup v2 freezer 和标准 Binder 冻结接口，供 NoActive
试用，ZIP 带有 `TC-eBPF-FreezerV2-Binder-experimental` 标记。
机制、验证范围与真机测试方法见 [V2 冻结回移说明](docs/cgroup-v2-freezer-backport.md)
和 [Binder 冻结回移说明](docs/binder-freezer-backport.md)。

每次有效构建都会从固定的 LineageOS 4.9 最新基线开始，解析各上游项目的实际提交，
应用本仓库维护的 4.9 适配补丁（SUSFS 以自包含补丁形式 vendored 在仓库内），
最终输出可刷入的 AnyKernel3 ZIP。

> [!WARNING]
> 刷写自定义内核存在无法开机、数据损坏或需要恢复原厂 `boot` 的风险。请先备份当前
> `boot.img`，确认 bootloader 已解锁并准备好可用的恢复手段。你需要自行承担刷写风险。

## 兼容性

| 项目 | 支持情况 |
| --- | --- |
| 设备 | OnePlus 6 / 6T |
| Codename | `enchilada` / `fajita` |
| AK3 设备名 | `enchilada`、`fajita`、`OnePlus6`、`OnePlus6T` |
| Android | Android 15 |
| Kernel | LineageOS 4.9.337，`lineage-22.2` |
| 架构 | ARM64 |
| 分区 | A/B `boot` 分区 |

构建固定在配置文件记录的 kernel commit（当前为 `228c16bfcd25`）。其他 ROM 即使使用相同设备，也可能因
ramdisk、内核模块或 vendor 接口差异而不兼容。不要在未备份原始 `boot.img` 的情况下
跨 ROM 盲刷。

## 已集成功能

### BakaSU 与 SUSFS

- BakaSU 默认跟踪 `main`，每次构建先解析并记录实际提交。
  已核对至 `fb554f32da61`，本次复核了回调清理、策略备份引用和旧内核接口探测。
  上游改动已审阅的文件时，构建会要求重新核对。
- 已审查 `main @ 896e8981` 的 32 位用户空间兼容更新：保留 SUSFS inline hooks，
  使用上游系统调用号生成器。CI 同时检查
  原生/32 位寄存器、指针及系统调用号处理；设备端兼容行为仍需真机验证；
- 已适配 `main @ d5e9e025` 的 UAPI v6、模块预初始化及模块黑名单接口。
  包含关闭 KSU 时跳过代码生成器的构建修复。
  补齐 SUSFS exec 前后调用、可恢复错误时重试原 init、fd 0 清理、4.9 模块
  路径检测及私有符号重名处理；CI 实际运行手机内核中嵌入的 preinit ELF，
  验证模块动作、失败/超时处理及返回 init。范围与真机测试见
  [最新 BakaSU 适配记录](docs/bakasu-main-20261024.md)；
- 已适配 `main @ 7752a11d` 的系统调用参数和 preinit 链接规则，采用上游修复后的模块黑名单符号。
  此前 `516d3e87` 新增了 SELinux inode/BTF 层，4.9 内建模式沿用
  旧 inode 安全上下文接口，不启用依赖新内核 BTF 的模块路径；审阅检查覆盖新增文件，
  镜像检查确认 `ksu_selinux_inode` 已链接。继续跟踪 `main`；
- 使用 BakaSU 管理器；当前上游在 `CONFIG_KSU_MULTI_MANAGER_SUPPORT=y` 时还支持
  官方 KernelSU 与 KOWSU 管理器，已移除 MKSU、RKSU 和 SukiSU-Ultra 的签名支持；
- BakaSU 用户空间向模块脚本提供 `BAKASU=true`，取代旧的 `KSU_SUKISU=true`；
  依赖旧变量判断分支的模块需同步更新；
- SUSFS **v2.4.0** 以自包含补丁形式 vendored（`patches/lineage-4.9/susfs-4.9.patch`，
  基于 [JackA1ltman/NonGKI_Kernel_Build_2nd](https://github.com/JackA1ltman/NonGKI_Kernel_Build_2nd)
  的 `susfs_patch_to_4.9.patch` 移植，已核对官方
  `gki-android14-6.1 @ 69fe0a8d6ada` 与 4.9 移植 `81a59e93d314`）。
  路径过滤沿用 4.9 移植版的 seccomp 模式判断。未启用 seccomp 的进程可见原路径。
  该判断只读取当前进程的模式，不修改 seccomp 策略。保留原有的短缓冲区处理和 kallsyms 构建流程。
  新增路径 UID 允许列表，并保留应用 UID 优先级过滤、四个 priority/ioprio 系统调用钩子，以及
  `clone_mnt()` 的 unshared mount ID 标记修复；版本号仍为官方 v2.4.0。
  BakaSU 已补齐控制命令与安装/卸载应用后的 UID 刷新，4.9 使用私有分配兼容层、
  释放旧位图前的空指针检查，并阻止过期后台刷新覆盖新配置。
  配置的应用 UID 可见标记路径，隔离 UID 按新版官方规则处理。
  使用新功能需更新支持 v2.4.0 的官方 SUSFS 用户态工具。
  同步 `ec069a4e` 的 4.9 移植：UID 查询改读 `packages.list` 并使用 `O_NOATIME`，
  适配旧 `kernel_read`、短读与大小上限，保留错误回滚、刷新代次和空指针保护。
  同步 4.9 移植 `6b99f910` 对重定向文件引用、readlink 错误传播和大块分配的修复。保留 sdcardfs 跨视图标记与所有者访问。
  `CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER=y` 默认启用，关闭时调用端也同步禁用。
  官方 GKI 手动 SELinux hooks 在本树由以下 NonGKI 自动接入替代；
- 使用 SUSFS 官方 inline hook 方式（`scripts/susfs-inline-hook.sh`）替换 KernelSU
  的 kprobe 钩子，覆盖 exec、faccessat、stat/fstat、read、input、reboot、
  setresuid 与 selinux 路径，构建产物无 kprobe 依赖；
- 同步 KSTAT 的 statfs、inotify fdinfo 与普通 fdinfo 处理、cmdline 快照读取、
  KSTAT 更新失败释放与 enabled-features 分配失败处理；exec 后置 hook 仅在
  exec 成功后安装 su fd，避免提前安装；
- 启用 SUS_PATH、SUS_MOUNT、SUS_KSTAT、SPOOF_UNAME、SUS_MAP、cmdline spoof、
  符号隐藏与 **OPEN_REDIRECT**；
- SUS_PATH 覆盖 open、stat、access、readlink、getdents64、unlink、rename、
  `O_PATH` 与 `O_TRUNC`，open redirect 覆盖普通 open、`O_PATH`、`O_TMPFILE`、
  readlink、`/proc/self/fd`、maps/smaps 与 statfs。

本轮所有集成组件的来源、4.9 修复和已通过的 CI #133 结果，见
[组件更新记录](docs/components-update-20261024.md)。

### Linux 4.9 SELinux 接入

`patches/lineage-4.9/bakasu-selinux-4.9.patch` 保留新版 BakaSU 的 NonGKI
自动 SELinux hooks 和双策略/SID 转换，不向本树添加 GKI 6.1 的 `fake_state`
手动接入。旧内核没有带 `policydb` 参数的 AV/MLS 接口，因此配套适配必须显式
使用备份策略，避免查询落回已经修改的全局策略。

准备源码时对 BakaSU 当前提交的 SELinux、sucompat、初始化、兼容层和代码生成器做内容检查，
再应用补丁并运行 `scripts/check-susfs-4.9.sh`，核对固定内核、完整补丁、
四参数 `setprocattr` ABI 和 inline hooks。与这些实现无关的 `main` 更新可以继续
构建；相关实现变更时明确报错，需要重新适配和验证，而不是按整个提交 SHA 阻止更新。
构建放行仍仅限 Linux 4.9 / ARM64 / KALLSYMS_ALL / SUSFS v2.4.0 自动接入。

CI 在编译前执行 `tests/host/test-selinux-cleanup.py`，从已准备的 BakaSU 源码
提取真实清理/切换函数，注入回调恢复失败，检查原回调、备份资源、错误状态和重试。
同时覆盖开机完成后启用返回 `-EAGAIN` 时的保存语义：保留待重启启用的请求，
由管理器的 `feature save` 保存为 `1`，下次启动再恢复。此前补丁误将这一情况
保存为 `0`；修复说明见 [SELinux 隐藏开关持久化](docs/selinux-hide-persistence-20261025.md)。
源码检查、主机回归和编译成功均不能证明真机 SELinux hide 的行为或时间特性。
`device-tests/selinux_hide_test` 用于从真实普通应用 UID/SELinux 域采集接口语义与
重复时延；root 或 adb shell 不能代替该验证。测试说明和两次运行的对比方法见
[`tests/device/README.md`](tests/device/README.md)。测试不修改 SELinux 策略，也不
将未覆盖的接口或统计结果自动宣称为修复成功。

本次全部上游核对结果及适配边界见 [2027-01-02 更新记录](docs/upstream-update-20270102.md)。

### lineage_hide（内建）

按 [SM8250 参考实现](https://github.com/3515615107/android_kernel_oneplus_sm8250/tree/d4c2d08ef989ed96248c59087cf900a1ef6d1b19)
适配 Linux 4.9。读取者的实际 UID ≥ 10000 时，`/proc/<pid>/fd`、`map_files`
的链接文本和 `maps`、`smaps` 的文件路径会对以下名称做大小写无关的等长替换，
将每次匹配的末字符改成 `x`：

`lineage`、`crdroid`、`aospa`、`pixelexperience`、`omnirom`、`protonaosp`。

匹配范围包括普通文件名。应用若将显示文本当作真实路径重新打开，可能查找失败。
原路径、文件描述符和权限检查沿用内核原有行为。版本号继续来自已提交的构建源码，
由打包流程检查 `-dirty`。

### Hybrid Mount VFS（内建）

- [Hybrid-Mount/meta-hybrid_mount](https://github.com/Hybrid-Mount/meta-hybrid_mount)
  的内建 VFS 驱动已核对到 `dev @ 51ebebf0ba72`。补丁位于
  `patches/lineage-4.9/hybridmount-4.9.patch`。本次驱动源码未变，保留路径校验、目录遍历和定位、
  写入及截断后的大小刷新、错误返回和链接操作修复。保留本地控制请求副本保护。
- 同步 inode/RCU 引用、规则替换缓存、按 UID 区分的同名子项、父目录转换、
  seqcount 写侧与分配失败回滚修复；内建 ext4 export encoder 防护覆盖
  fabricated inode 的 inotify fdinfo 路径。协议仍为 `hm1`；
- 启用 `CONFIG_HYBRIDMOUNT=y` 和 `CONFIG_KEYS=y`，驱动内建到内核镜像，
  使用 `hybridmount` keyring 接口与 **hm1** 协议；支持路径注入、重定向、
  whiteout、opaque 目录与 UID 隔离；
- 已移除 NoMount 驱动、配置和补丁。两个驱动均劫持 inode 操作，不能共存；
  NoMount 的模块、`nm` 工具和旧规则不能直接控制 Hybrid Mount；
- 4.9 适配保留上游 gnu11，并处理本树回移的四参数 statx/getattr ABI 和旧版
  `name_snapshot` 字符串结构；保留上游的目录引用与 RCU/SRCU 生命周期逻辑；
- 刷入内核后仍需安装 Hybrid Mount 元模块，选择 VFS 后端，或在其配置中设置
  `default_mode = "vfs"`。本仓库不打包元模块或用户态程序；
- 安装后以 root 执行 `/data/adb/modules/hybrid_mount/hybrid-mount vfs-doctor`
  和 `/data/adb/modules/hybrid_mount/hybrid-mount vfs version`，应确认内建
  provider 可用且协议为 `hm1`；上游通过 keyring 探测内建 provider，无需加载 `.ko`。

### USB Wi-Fi（Kali/渗透测试）

- 启用 Linux 4.9 树内已有的 USB Wi-Fi 驱动：
  `ath9k_htc`（AR9271）、`rt2800usb`（RT3070/5370/5572，含 5GHz）、
  `mt7601u`、`carl9170`、`ar5523`、`rt2500usb`、`rt73usb`、`rtl8xxxu`；
- 额外集成树外驱动 [aircrack-ng/rtl8812au](https://github.com/aircrack-ng/rtl8812au)
  （固定 `v5.6.4.2`），支持 **RTL8812AU / RTL8821AU / RTL8814AU** USB 网卡
  （monitor 模式与注入，Kali/aircrack-ng 常用芯片）。构建时克隆到
  `drivers/net/wireless/realtek/rtl8812au/`，由
  `patches/lineage-4.9/rtl8812au-4.9-adaptation.patch` 适配本树回移的
  cfg80211 ABI（新 `cfg80211_roamed`/`cfg80211_connect_bss` 签名）并以
  `CONFIG_88XXAU=y` 内建进 `Image.gz-dtb`（无需打包 `.ko`，镜像约 +0.9MB）；
- 固件通过 `CONFIG_EXTRA_FIRMWARE` 内嵌进内核镜像（`htc_9271.fw`、
  `rt2870.bin`、`mt7601u.bin`，构建时按 linux-firmware 提交下载并校验 SHA-256），不依赖
  `/vendor` 固件目录；
- `patches/lineage-4.9/ath9k-htc-symbols.patch` 将 ath9k 的 HTC 协议符号
  加上 `ath9k_htc_hst_` 前缀，避免与 OnePlus 内置 `qcacld-3.0` WLAN 的
  同名 `htc_*` 符号冲突（两者需同时编入内核）；
- 驱动与固件全部 `=y` 编入 `Image.gz-dtb`，无需打包 `.ko`。

### KPM（KPatch-Next）

- 内核启用 `CONFIG_KALLSYMS=y` + `CONFIG_KALLSYMS_ALL=y`（BakaSU 自动
  select），满足 [KPatch-Next](https://github.com/KernelSU-Next/KPatch-Next)
  的镜像静态 patch 要求 —— KPatch-Next 直接 patch 编译好的内核镜像，
  **不需要任何内核源码补丁**；
- 与 SUSFS 符号隐藏兼容：隐藏只作用于 `/proc/kallsyms` 输出，不影响镜像内
  编译生成的 kallsyms 符号表；
- 使用方式：刷入 [KPatch-Next-Module](https://github.com/KernelSU-Next/KPatch-Next-Module)
  （Magisk/KernelSU 通用模块，自带 kpatch/kpimg 与 WebUI），用其管理 KPM
  模块即可；本仓库的内核无需额外配置；
- Actions 会检查 `CONFIG_KALLSYMS`/`CONFIG_KALLSYMS_ALL`，缺失即终止构建。

### Re:Kernel

- [Sakion-Team/Re-Kernel](https://github.com/Sakion-Team/Re-Kernel) 的 Non-GKI
  集成已核对至 `main @ ac08296174d7`，以自包含补丁 vendored
  （`patches/lineage-4.9/rekernel-4.9.patch`）；
- 当前 Non-GKI 源码与此前快照一致；外置模块的 v11.7 版本号不适用于本集成。
  保留本仓库的 V2 freezer 判断与 Binder 事务计数适配；
- 新增 `drivers/rekernel/`（netlink 上报模块，`CONFIG_REKERNEL=y`，
  `CONFIG_REKERNEL_NETWORK=y`）；
- `drivers/android/binder.c`：移植冻结进程的 async 事务合并处理
  （`binder_can_update_transaction`/`binder_find_outdated_transaction_ilocked`，
  4.9 变体不含 `binder_buffer->pid` 与 `proc->outstanding_txns`）+ 事务上报
  hook；`kernel/signal.c`：SIGKILL/SIGTERM/SIGABRT/SIGQUIT 上报；
- V2 实验分支使用回移的 `JOBCTL_TRAP_FREEZE` 识别冻结任务；按功能宏判断，
  避免 4.9 版本号让检测落回仅适用于旧 freezer 的路径；v1 检测继续保留；
- 启用 IPv4/IPv6 入站 TCP 网络事件上报，通过 netlink 向 ReKernel 用户态
  发送应用 UID、IP 版本与数据长度；纯 ACK 等无数据且无 SYN/FIN/RST 的包不触发上报；
- 配合 ReKernel 用户态（tombstone 冻结优化）使用；Actions 检查
  `CONFIG_REKERNEL` 与 `CONFIG_REKERNEL_NETWORK`。

### 网络与容器

- zram 支持 LZO、LZ4 与 Zstd，LZ4/Zstd 压缩与解压后端内置于内核；默认算法仍为 LZO，
  ROM 或管理工具可在 zram 初始化前通过 `/sys/block/zram0/comp_algorithm`
  选择 `lz4` 或 `zstd`；该节点也可用于查看可用算法及当前算法（方括号标记）；
- PSI 压力监测默认启用，提供 `/proc/pressure/cpu`、`memory`、`io` 统计及
  poll 触发器；Android LMKD 是否使用 PSI 还取决于 ROM 的配置与运行状态；

- BBRv1 与 BBRv3，可在运行时保留 BBRv1 作为回退；
- CAKE 更新到 `dtaht/sch_cake @ 53ff94d4b580`，同步现代 netlink 参数/统计
  接口及旧内核兼容层，包含 TCP options 解析越界修复；保留 FQ、FQ_CODEL 与 PIE；
- TTL/HL target、IPSet、IPv6 NAT；
- 对照 Droidspaces **v8.1.0** 和主线要求（`afbc8de7c473`）启用
  namespaces、cgroups、seccomp、veth、bridge、IPv4/IPv6 NAT、macvlan、
  overlayfs、TMPFS XATTR/POSIX ACL、CPU 使用统计、内存和进程数限额；
- 补齐 macvlan 与 UFW/Fail2Ban 使用的 `xt_recent`；4.9 的 netfilter 旧配置名
  记录在 `configs/droidspaces.json`，不加入本树不存在的通用选项；
- 启用 `CONFIG_MEMCG_SWAP=y` / `CONFIG_MEMCG_SWAP_ENABLED=y`，默认开启
  swap 记账，支持 Droidspaces 的容器 swap 限制；无需增加 `swapaccount=1`，
  真机启动参数仍不能包含 `swapaccount=0`；
- 保留 Qualcomm WALT。该树的 `CONFIG_CFS_BANDWIDTH` 依赖 `!SCHED_WALT`，
  所以 Droidspaces 的 `--cpus` 配额不可用，支持 CPU 使用统计与 `--cpuset-cpus` 绑核。
- Droidspaces v8 的 `:owner` 绑定挂载需要内核 5.12 及以上。在本内核上，
  后端会提示并退回普通绑定挂载，容器内的用户可能没有该目录的访问权限。
  真机需挂载 cpuset 控制器，启动参数不能含 `cgroup_disable=cpuset`；
- 官方 NonGKI cgroup 前缀修复已在基础补丁内适配；本基线没有 `xt_qtaguid.c`，
  对它的 panic 修复不适用。4.9 没有压缩固件加载器，使用未压缩固件；
- CI 运行 `scripts/check-droidspaces-config.py`，核对 v8 配置和资源控制器，
  保存 `droidspaces-config-check.json` 并将要求来源记录到 `build-info.txt`。

已集成 [Droidspaces 系统调用回移](https://github.com/Droidspaces/droidspaces-backports)
`20b71baa54ea`，补齐 systemd 258–262 所需的 pidfd waitid、statx 挂载 ID/挂载根、
faccessat2、close_range、网络选项、namespace ioctl 和 PTY 接口。保留原有完整
statx、真实 V2 freezer 及 WALT；补丁来源和取舍见 `configs/droidspaces-backports.json`。
另修正 PTY 的错误指针访问、返回 fd 的 CLOEXEC 和 32 位 ioctl 转发。

现代 systemd 还需要 Droidspaces 包含运行时修复
[`3132cc93`](https://github.com/ravindu644/Droidspaces-OSS/commit/3132cc9311c5e2582a9c47c40476925b3a9a2c57)，
v7.1.0 及更早版本不够；new mount API 的兼容由该运行时处理。nexthop 仅提供空枚举，
不支持创建对象；close_range 当前仅支持 flags=0。CI 在 4.9 QEMU 中执行 ARM64/ARM32
各 14 组实际调用测试，包含错误路径、串口 ioctl 分发和原始套接字的权限边界。
IPv4/IPv6 原始套接字要求在网络命名空间所属的用户命名空间中具备 `CAP_NET_RAW`。
容器自身的权限不适用于宿主网络。真机容器启动仍需单独验证。

`TIOCGPTPEER` 与高通 UART 的 `TIOCPMGET` 共用 `0x5441`，因此只在 PTY
设备上处理前者，串口请求继续传递给驱动。这样保留 systemd 的 PTY 功能，
同时避免拦截蓝牙 HAL 的 UART 时钟开启请求。
刷入后的实际能力用 v8 后端的 `droidspaces --json check` 检查，操作见
[`tests/device/README.md`](tests/device/README.md)。配置检查不代表真机已经启动容器。

### 安全与通用优化

- Baseband Guard 通过 Linux 4.9 旧式 LSM/SELinux 路径接入；
- 默认不阻止 boot/recovery 写入，避免干扰正常刷写和救砖流程；
- `bbg-slot-allow.patch`（构建时应用到 Baseband Guard）修复 A/B 槽位放行
  缺陷：原版在内核 cmdline 存在 `androidboot.slot_suffix` 时只放行当前槽
  分区，导致 root 工具无法刷写 **inactive 槽**（OTA/手动更新另一槽内核时报
  EPERM）；修复后 allowlist 分区（boot/dtbo/vbmeta 等）的 `_a`/`_b` 两个槽
  均可写。
- 可选的 CPUfreq `scaling_min_freq_limit`；
- arm64 copy prefetch、页面与 `struct file` 对齐、VFS cache pressure 调整；
- F2FS urgent GC 间隔和 alarmtimer 精确唤醒窗口优化。

## 获取构建产物

1. 打开 [Actions 页面](https://github.com/chorusfruit-233/OnePlus_SDM845_BakaSU_SUSFS/actions/workflows/build-ak3.yml)。
2. 选择最近一次成功且实际执行了 `build` job 的运行。
3. 在页面底部下载 `OnePlus6-6T-lineage-4.9-ak3` artifact。
4. 解压 artifact，核对 `SHA256SUMS` 后再使用其中的 AK3 ZIP。

artifact 包含：

| 文件 | 用途 |
| --- | --- |
| `OnePlus6-6T-BakaSU-*-SUSFS-*-AK3.zip` | 可刷入的 AnyKernel3 包 |
| `Image.gz-dtb` | 编译得到的内核镜像 |
| `SHA256SUMS` | AK3 ZIP 的 SHA256 校验值 |
| `build-info.txt` | 本次构建使用的上游与本地适配 commit |
| `source-revisions.json` | 内核、BakaSU、Baseband Guard 的上游提交、适配提交及源码 tree |
| `droidspaces-backports.json` | systemd 接口补丁来源、校验值和运行时要求 |
| `device-tests/` | AArch64 SUSFS syscall 与 SELinux 行为/时延真机回归工具 |

> [!NOTE]
> Actions artifact 是一个下载容器。刷入前需要先解压 artifact，再刷其中名称以
> `-AK3.zip` 结尾的文件，不要直接刷 artifact 外层压缩包。

## 刷入

推荐使用支持 AnyKernel3 的内核刷写工具或自定义 recovery：

安装器使用 AnyKernel3 的 `split_boot` / `flash_boot` 流程，仅替换内核及其附带
DTB，保留原 ROM 的 ramdisk CPIO。安装过程无需 `mkbootfs`，避免不同刷写工具
重建 ramdisk 时引入额外变化。CI 使用模拟 boot 镜像验证内容保留，不代替真机启动。

1. 备份当前可正常启动的 `boot.img`；
2. 确认下载的包与设备、Android 版本和当前 ROM 匹配；
3. 用 `SHA256SUMS` 校验 AK3 ZIP；
4. 刷入 `*-AK3.zip`；
5. 重启后检查内核版本、BakaSU 管理器状态和基本网络功能。

出现 bootloop 时，刷回备份的原始 `boot.img`。本项目不会修改 system/vendor 分区，
但这并不能替代可靠的 boot 备份。

若原有 boot 已损坏，须先恢复当前 ROM/槽位对应的可开机 boot，再测试新包；
保留 ramdisk 的安装方式不会修复已经损坏的 ramdisk。启动故障请同时保存刷写日志
和 recovery 中的 `/sys/fs/pstore/`（若存在），以区分刷写和内核运行问题。

## 手动构建

在 Actions 页面选择 **Run workflow**。可用输入如下：

| 输入 | 默认值 | 说明 |
| --- | --- | --- |
| `bakasu_ref` | `main` | BakaSU branch、tag 或完整 commit；相关实现须通过兼容检查 |
| `bbg_ref` | `main` | Baseband Guard branch、tag 或完整 commit |
| `kernel_patches_ref` | `main` | WildKernels patches branch、tag 或完整 commit |
| `anykernel_ref` | `master` | AnyKernel3 branch、tag 或完整 commit |
| `force_rebuild` | `false` | 忽略无变化标记并强制完整构建 |

推送 `main` 的构建配置、补丁、脚本或测试改动后自动运行 CI。
定时任务每天在 `18:17 UTC`（北京时间次日 `02:17`）检查一次上游。workflow 会先将
branch/tag 解析成不可变 commit，再把 kernel 基线、builder、补丁（含 vendored
SUSFS 补丁的哈希）和所有上游 commit 共同组成 build key：

- build key 未变化时，只运行约数秒的解析 job，跳过内核编译；
- 输入变化时恢复最多 2 GiB 的 `ccache`，只重编译受影响对象；
- `force_rebuild=true` 可绕过无变化跳过，但仍会使用编译缓存。

## 构建来源

| 组件 | 上游 | 策略 |
| --- | --- | --- |
| Kernel | [LineageOS/android_kernel_oneplus_sdm845](https://github.com/LineageOS/android_kernel_oneplus_sdm845) | 固定基线 commit |
| BakaSU | [Baka-SU/BakaSU](https://github.com/Baka-SU/BakaSU) | 默认跟踪 `main`，校验配套实现 |
| SUSFS v2.4.0 | 自包含补丁（源自 [JackA1ltman/NonGKI_Kernel_Build_2nd](https://github.com/JackA1ltman/NonGKI_Kernel_Build_2nd)） | vendored，随仓库版本变化 |
| Hybrid Mount VFS | [Hybrid-Mount/meta-hybrid_mount](https://github.com/Hybrid-Mount/meta-hybrid_mount)（dev 分支） | vendored，核对到 `51ebebf0ba72`，内建 hm1 provider |
| RTL8812AU/8821AU/8814AU | [aircrack-ng/rtl8812au](https://github.com/aircrack-ng/rtl8812au) | 默认跟踪 `v5.6.4.2`（构建时克隆 + 适配补丁） |
| CAKE | [dtaht/sch_cake](https://github.com/dtaht/sch_cake) | 固定最新 `53ff94d4b580`，同步 4.9 兼容层和 UAPI |
| BBRv3 patches | [WildKernels/kernel_patches](https://github.com/WildKernels/kernel_patches) | 稀疏拉取 `common/bbrv3` |
| Baseband Guard | [vc-teahouse/Baseband-guard](https://github.com/vc-teahouse/Baseband-guard) | 默认跟踪 `main` |
| AnyKernel3 | [osm0sis/AnyKernel3](https://github.com/osm0sis/AnyKernel3) | 默认跟踪 `master` |

vendored 组件的确切来源记录在 `configs/vendored-upstreams.json`。SUSFS 官方来源、
4.9 移植来源和 Hybrid Mount VFS 均固定到提交；同一 SUSFS 版本号内也可能存在源码差异。
每次构建的确切版本以 artifact 内的 `build-info.txt` 为准，不应只根据 branch 名推断。

打完补丁后，构建流程会分别在临时的 BakaSU、Baseband Guard 和内核仓库创建
本地适配提交，因此驱动和内核版本对应实际编译源码，不再带预期补丁产生的
`-dirty`。相同上游及相同源码生成相同适配提交；这些提交仅用于构建，不推送
到各组件的上游。BakaSU 继续跟踪 `main`，兼容检查仍针对原始上游提交。
包名中的 BakaSU 短 SHA 改为本地适配提交，原始上游 SHA 同时记录在
`build-info.txt` 的 `bakasu_upstream` 和 `source-revisions.json` 中。
这一个本地提交也会计入 BakaSU 原有的版本码计算。
编译后会检查源码状态及镜像版本，发现后续修改或 `-dirty` 时中止打包。

## 真机回归测试

`device-tests/` 中包含静态链接的 ARM64 测试程序和执行脚本。推送到已 root 的设备：

```sh
adb push device-tests/susfs_syscall_test /data/local/tmp/
adb push device-tests/run-susfs-regression.sh /data/local/tmp/
adb shell su -c 'chmod 0755 /data/local/tmp/susfs_syscall_test /data/local/tmp/run-susfs-regression.sh'
adb shell su -c '/data/local/tmp/run-susfs-regression.sh'
```

需要验证已标记的 SUS_PATH 时，在对应 SUSFS 隐藏身份/namespace 中运行：

```sh
adb shell su -c '/data/local/tmp/run-susfs-regression.sh \
  /data/local/tmp/susfs_syscall_test --hidden /path/to/marked-entry'
```

测试覆盖 `stat/statx/open/access/readlink/getdents64/unlink/rename/O_PATH/O_TRUNC`，
以及 SUS_MOUNT 的 `/proc/self/mountinfo` 和 fdinfo。`--kstat` 可检查伪装 inode 在
stat、fstat、statx、普通 fdinfo 和 inotify fdinfo 中的一致性。完整参数见
[`tests/device/README.md`](tests/device/README.md)。

## 已知限制

- LTO 未启用。该 4.9 树需要可用的 AArch64 GNU gold/LLVMgold 组合；GitHub runner
  默认的主机 gold 不能链接 AArch64 kernel；
- BBRv3 的 ECN-low、PLB 和逐丢包回调依赖较新的 TCP/route ABI，本 backport 不提供；
- CAKE 固定在 `15f1f6c` 兼容基线，当前 upstream `master` 依赖新版 `tcf_block` 和
  extack API，不能直接放入 4.9；
- 编译成功不等于所有 ROM 上均已完成启动、基带、网络和容器稳定性验证；
- `kernel_base` 变化后必须重新生成并验证 `kernel-4.9-adaptation.patch` 和
  `susfs-4.9.patch`，不能只修改配置中的 commit 绕过基线检查；
- `susfs-4.9.patch` 内嵌 SUSFS v2.4.0 源码；升级 SUSFS 版本时需要重新移植
  `fs/susfs.c`、`include/linux/susfs.h`、`include/linux/susfs_def.h` 及内核钩子，
  并同步更新 `scripts/susfs-inline-hook.sh` 的版本说明；
- `hybridmount-4.9.patch` 内嵌 Hybrid Mount VFS `dev` 分支快照；元模块需要从
  [Hybrid Mount Releases](https://github.com/Hybrid-Mount/meta-hybrid_mount/releases)
  单独获取。升级驱动时需核对其用户态协议及 4.9 ABI 适配；
- USB Wi-Fi 覆盖 4.9 树内驱动（AR9271/RT3070/5370/5572/MT7601U 等）与树外的
  rtl8812au/8821au/8814au；RTL8188EUS、MT76x2U、MT7921U、RTW88/RTW89 等仍需
  各自第三方驱动或较新内核，不在支持范围；
- `ath9k-htc-symbols.patch` 只改动了 ath9k 私有 HTC 协议符号名，不影响
  `qcacld-3.0`；若上游 ath9k 代码大幅重构，需要重新生成该补丁。

## 仓库结构

```text
.github/workflows/   GitHub Actions 构建流程
ak3/                 OnePlus 6/6T AnyKernel3 模板
configs/             设备、kernel 和上游配置
patches/lineage-4.9/ Linux 4.9 主补丁及 SUSFS/CAKE/BBRv3 适配
scripts/             动态拉取上游、SUSFS inline hook 与 AK3 打包脚本
tests/device/        SUSFS 设备端 syscall 回归测试
```

这个边界是有意保留的：kernel 源码负责内核实现，本仓库负责可复现构建、动态上游追踪
和产物发布。不要把 workflow、构建缓存或外部源码 checkout 复制回 kernel 仓库。

## 许可证

本仓库（构建脚本、workflow 与 4.9 适配补丁）以 [GPL-3.0](LICENSE) 发布。
集成的各上游组件（内核基线、BakaSU、SUSFS、Hybrid Mount VFS、AnyKernel3、Baseband
Guard、CAKE、BBRv3 补丁等）的许可证以**各自上游仓库声明为准**，本仓库不代为
声明。

刷写和使用本构建产物前，请确保你所在地区与用途允许修改和分发内核二进制。

## 问题反馈

提交 issue 时请至少附上：

- 设备型号与 codename；
- ROM 名称、Android 版本和构建日期；
- Actions run 链接及 artifact 中的 `build-info.txt`；
- 刷写方式、是否能进入 fastboot/recovery；
- `dmesg`、`logcat` 或明确的复现步骤。

只有“无法启动”而没有 ROM、构建 commit 和日志的信息，通常不足以定位 4.9 backport
或 ramdisk 兼容问题。

## 致谢

- [BakaSU Team](https://github.com/Baka-SU/BakaSU)
- [simonpunk / SUSFS](https://gitlab.com/simonpunk/susfs4ksu)
- [LineageOS](https://github.com/LineageOS)
- [WildKernels](https://github.com/WildKernels)
- [vc-teahouse / Baseband Guard](https://github.com/vc-teahouse/Baseband-guard)
- [dtaht / sch_cake](https://github.com/dtaht/sch_cake)
- [osm0sis / AnyKernel3](https://github.com/osm0sis/AnyKernel3)
- [ravindu644 / Droidspaces](https://github.com/ravindu644/Droidspaces-OSS)
- [huangdihd / OnePlus_ReSukiSU_SUSFS](https://github.com/huangdihd/OnePlus_ReSukiSU_SUSFS)
- [JackA1ltman / NonGKI_Kernel_Build_2nd](https://github.com/JackA1ltman/NonGKI_Kernel_Build_2nd)
- [Hybrid-Mount / Hybrid Mount](https://github.com/Hybrid-Mount/meta-hybrid_mount)
- [maxsteeel / NoMount](https://github.com/maxsteeel/nomount)（Hybrid Mount VFS 原始来源）
