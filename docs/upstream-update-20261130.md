# OnePlus 6 / 6T 上游同步 · 2026-11-30

适用于 Android 15 / LineageOS 22.2 的 OnePlus 6（enchilada）与 6T（fajita）。Release 中的 AK3.zip 是刷机包，SHA256SUMS 可用于校验下载内容。

定时 CI #192 在源码准备阶段失败。BakaSU main 新增了 SELinux 策略类型兼容入口 `ksu_advance_original_types()`，触发 4.9 源码审阅检查。已核对新实现及三份本地兼容补丁，更新对应源码摘要。常规构建继续跟踪 main。

| 部件 | 本次核对的提交 | 本次更新 |
| --- | --- | --- |
| BakaSU | main · 6a9851e06ef5 | 同步内核来源，复用当前 4.9 兼容补丁 |
| SUSFS 官方 / 4.9 移植 | v2.4.0 · 795ea7abd104 / e2778a3083ec | 同步隔离 UID 的路径允许列表逻辑、32 位目录读取、挂载及设备 ID 分配、fdinfo、smaps 汇总和 SELinux 审计内存释放 |
| HybridMount | dev · dad27ea2481e | 同步源码出处记录，内建驱动、协议头及内核测试文件逐字节一致 |
| linux-firmware | main · 45a6ea8a2bf1 | 更新下载提交，三份内建 USB Wi-Fi 固件逐字节一致 |
| cgroup freezer 测试来源 | Linux 5.10.275 · 99112ea818e3 | 更新测试来源，五份测试文件逐字节一致 |
| LineageOS | lineage-22.2 · 228c16bfcd25 | 核对了 4.9.337 基线 |
| Baseband Guard / ReKernel | 48d9fdea643b / ac08296174d7 | 核对了所用分支 |
| Droidspaces | main · 77e63323c937 / v7.2.0 · cdadb9eb5d0f | 核对了最新正式版和内核要求 |
| Droidspaces backports / Mihomo Alpha | be24159e5cc2 / 574c6db4a5db | 核对了所用分支 |
| WildKernels / CAKE / RTL8812AU | 70c394f16d82 / 53ff94d4b580 / 734485506a30 | 核对了所用分支 |
| AnyKernel3 | master · 41f04bdb4ee3 | 核对了打包来源 |
| Binder freezer 参考来源 | android13-5.10 · 9536d991bb59 | 核对了所用分支 |

SUSFS 继续使用这棵 4.9 树的 inode 状态位、BakaSU 自动 SELinux 接入和 sdcardfs 所有者访问规则。目录读取共用 inode 检查，在跳过条目时保留缓冲区的偏移和错误状态。构建包含 WALT、V2 freezer、Binder freezer、蓝牙 UART 兼容修复及现有十个安全修复和加固补丁。Go 1.27.4 和 GitHub Actions 构建依赖也已核对。

实际构建提交见 build-info.txt、source-revisions.json 和 vendored-upstreams.json。真机开机、蓝牙连接和 Android 存储行为仍待验证。
