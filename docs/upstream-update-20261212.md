# OnePlus 6 / 6T 上游同步 · 2026-12-12

恢复维护后的首个版本，面向运行 LineageOS 22.2（Android 15）的 OnePlus 6（enchilada）和 6T（fajita）。刷机包文件名以 `-AK3.zip` 结尾，下载后请对照 `SHA256SUMS` 校验。

- BakaSU 继续跟踪 `main`，此次核对至 `ee6f4c6d95ac`。本内核已提供新版所需的 `strscpy` 和 `strscpy_pad`。
- Droidspaces 更新至 v7.3.0（`7bf4efabf8b8`），内核要求核对至 `7103b9f8aa9f`。CI 增加 cpuset 启动参数检查，设备脚本兼容新旧 JSON 参数。使用 `--cpuset-cpus` 绑核需要系统挂载 cpuset 控制器。保留 WALT，`--cpus` 的 CFS 配额不可用。
- SUSFS v2.4.0 核对至官方 `84b95fd9aa1e` 和 4.9 移植 `416495e9adb2`。官方核心文件与上版一致，BakaSU 已使用 `current_cred()`，本地已包含移植版的哈希键比较修复。为保留内核诊断所需的完整符号表，本版沿用 4.9 的 kallsyms 构建流程，未引入上游编译期符号裁剪。
- HybridMount 追踪至 `dev @ 37f468d2b69c`，内建 VFS 驱动和对应测试均与上版一致。linux-firmware 更新至 `7d1d3d659ed5`，三份内建 USB Wi-Fi 固件的 SHA-256 与上版一致。
- cgroup freezer 自测来源更新至 Linux 5.10.276（`07cb8213d114`），五个测试文件与上版一致。Mihomo eBPF 测试使用 Go 1.27.5。

| 其余核对项目 | 本次使用的提交 |
| --- | --- |
| LineageOS 4.9.337 · lineage-22.2 | `228c16bfcd25` |
| Baseband Guard / ReKernel | `48d9fdea643b` / `ac08296174d7` |
| Droidspaces backports / Mihomo Alpha | `be24159e5cc2` / `574c6db4a5db` |
| WildKernels / CAKE / RTL8812AU | `70c394f16d82` / `53ff94d4b580` / `734485506a30` |
| Binder freezer 参考源码 / AnyKernel3 | `9536d991bb59` / `41f04bdb4ee3` |

实际构建提交和补丁信息见 `build-info.txt`、`source-revisions.json` 和 `vendored-upstreams.json`。本版尚未在一加 6 / 6T 上验证开机、充电、蓝牙和容器运行。
