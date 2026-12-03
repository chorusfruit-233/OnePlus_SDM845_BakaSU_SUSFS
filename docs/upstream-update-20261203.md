# OnePlus 6 / 6T 上游同步 · 2026-12-03

适用于 Android 15 / LineageOS 22.2 的 OnePlus 6（enchilada）和 6T（fajita）。Release 提供 AK3 刷机包、SHA256SUMS 和实际构建提交记录。

定时 CI #195 和 #196 在源码准备阶段失败。BakaSU main 更新了 4.9 构建会检查的文件。模块黑名单已由上游修复符号重名，本地重复补丁已移除。preinit 兼容补丁重基到新版链接器选择逻辑，继续检查目标 UAPI 头文件。常规构建继续跟踪 main。

| 部件 | 本次核对的提交 | 本次更新 |
| --- | --- | --- |
| BakaSU | main · 7752a11d391a | 同步 preinit 构建、模块黑名单符号和系统调用参数更新 |
| SUSFS 官方 / 4.9 移植 | v2.4.0 · 662d50f09ab7 / 6b99f9104903 | 同步哈希键匹配、重定向文件的引用管理、readlink 错误传播和大块分配回退 |
| HybridMount | dev · 92464a422200 | 更新来源提交，内建驱动树与内核测试目录逐字节一致 |
| linux-firmware | main · 5ae5dd3d6a31 | 更新来源提交，三份内建 USB Wi-Fi 固件的 SHA-256 一致 |
| Droidspaces | main · cddfb8c09931 / v7.2.0 · cdadb9eb5d0f | 同步主线来源。内核配置要求和最新正式版保持原版本 |
| LineageOS | lineage-22.2 · 228c16bfcd25 | 核对了 4.9.337 基线 |
| Baseband Guard / ReKernel | 48d9fdea643b / ac08296174d7 | 核对了所用分支 |
| Droidspaces backports / Mihomo Alpha | be24159e5cc2 / 574c6db4a5db | 核对了所用分支 |
| WildKernels / CAKE / RTL8812AU | 70c394f16d82 / 53ff94d4b580 / 734485506a30 | 核对了所用分支 |
| AnyKernel3 | master · 41f04bdb4ee3 | 核对了打包来源 |
| cgroup freezer / Binder freezer 参考来源 | Linux 5.10.275 · 99112ea818e3 / android13-5.10 · 9536d991bb59 | 核对了测试和回移植参考 |

SUSFS 沿用 4.9 的 inode 状态位和 BakaSU 自动 SELinux 接入。构建包含 WALT、cgroup V2 freezer、Binder freezer、蓝牙 UART 兼容修复和既有的十项安全修复与加固补丁。Go 1.27.4 和 GitHub Actions 构建依赖也已核对。

实际构建提交见 build-info.txt、source-revisions.json 和 vendored-upstreams.json。真机开机、蓝牙连接及存储行为仍待验证。
