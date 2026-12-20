# OnePlus 6 / 6T 上游同步 · 2026-12-20

适用于 LineageOS 22.2（Android 15）的一加 6（enchilada）和 6T（fajita）。请备份当前 boot，下载文件名以 `-AK3.zip` 结尾的刷机包并核对 `SHA256SUMS`。

## 本版变化

- 合入 `lineage-hide-4.9`（`698f897`）。实际 UID ≥ 10000 的读取者在部分 proc 链接和内存映射路径中会看到替换后的 ROM 名称。真实路径与访问权限保持原样。应用若用显示文本重新打开文件，可能找不到文件。
- BakaSU 继续跟踪 `main`，本版核对至 `fa2d5e6d9b12`。按新版源码重新应用 4.9 适配，更新 UID 策略、系统调用和启动相关文件的兼容性检查，修复 12 月 19 日定时构建失败。
- SUSFS v2.4.0 同步官方 `a660a45bb3c4` 和 4.9 移植 `9cf4a5cf8598` 的相关改动。统一 fsnotify 命名，修正 proc readlink 使用短缓冲区时的长度处理。保留本地文件引用管理和 4.9 的 kallsyms 构建流程。
- Droidspaces 更新至 v7.6.0（`863eed3ccdef`），配置要求核对至 `0595f961392f`。回移补丁更新至 `20b71baa54ea`，新增 IPv4/IPv6 原始套接字权限测试。容器在自有网络中可使用对应的 `CAP_NET_RAW`，宿主网络仍要求宿主权限。保留 WALT，无法使用 CFS CPU 配额。
- Mihomo Alpha 回归测试更新至 `b2e3578838a0`。Hybrid Mount 核对到 `dev @ f98a2dc30545`，内建 VFS 源码无变化。linux-firmware 更新至 `8ac1360fee2a`，三份内建 Wi-Fi 固件哈希保持一致。

| 其余组件 | 核对结果 |
| --- | --- |
| LineageOS 4.9.337 · lineage-22.2 | `228c16bfcd25` |
| Baseband Guard / ReKernel | `48d9fdea643b` / `ac08296174d7` |
| WildKernels / CAKE / RTL8812AU | `ea31ce95ddea` / `53ff94d4b580` / `734485506a30` |
| cgroup freezer 自测 / Binder freezer 参考 | `07cb8213d114` / `9536d991bb59` |
| AnyKernel3 / Go | `41f04bdb4ee3` / 1.27.5 |

实际构建提交和补丁信息见 `build-info.txt`、`source-revisions.json` 和 `vendored-upstreams.json`。本版尚未在一加 6 / 6T 上验证开机、充电、蓝牙和容器运行。
