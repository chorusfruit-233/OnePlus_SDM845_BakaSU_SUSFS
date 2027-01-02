# OnePlus 6 / 6T 上游同步 · 2027-01-02

适用于 LineageOS 22.2（Android 15）的一加 6（enchilada）和 6T（fajita）。刷入前请备份当前 boot，下载文件名以 `-AK3.zip` 结尾的刷机包，并用 `SHA256SUMS` 核对文件。

## 本版变化

- BakaSU 继续跟踪 `main`，本次核对至 `fb554f32da61`。更新 Linux 4.9 补丁，解决定时构建 #222 和 #223 遇到的兼容性检查失败。同步上游回调恢复和锁保护修复，保留失败重试，并增加回调已被替换时的清理测试。
- SUSFS v2.4.0 同步至官方 `69fe0a8d6ada` 和 4.9 移植 `81a59e93d314`。路径过滤跳过未启用 seccomp 的进程，修正初始化函数的多余续行符。新增测试覆盖 seccomp 和 sdcardfs 开关组合。
- 按 Droidspaces v8.1.0（`b14d759edaeb`）和配置文档 `afbc8de7c473` 核对内核，包名标记更新为 `DS8`。保留 systemd 258–262 回移补丁 `20b71baa54ea`。Droidspaces 应用和后端需单独安装。
- Hybrid Mount 核对至 `dev @ 51ebebf0ba72`，内建 VFS 驱动和 `hm1` 协议不变。linux-firmware 更新至 `9a2a3333228a`，核对过的三份内建 Wi-Fi 固件内容未变。

## 兼容性

保留 WALT 调度和 CPU 绑核，仍不支持 CFS CPU 配额。Droidspaces 的 `:owner` 绑定挂载需要内核 5.12 或更新版本，4.9 上会退回普通绑定挂载。容器内用户能否访问目录取决于原有文件权限。

| 其余组件 | 核对结果 |
| --- | --- |
| LineageOS 4.9.337 · lineage-22.2 | `228c16bfcd25` |
| Baseband Guard / ReKernel | `48d9fdea643b` / `ac08296174d7` |
| WildKernels / CAKE / RTL8812AU | `e7db60f8f716` / `53ff94d4b580` / `734485506a30` |
| Mihomo Alpha | `ad60cfdded6e` |
| cgroup freezer 自测 / Binder freezer 参考 | `07cb8213d114` / `9536d991bb59` |
| AnyKernel3 / Go | `41f04bdb4ee3` / 1.27.5 |

构建提交和补丁版本见 `build-info.txt`、`source-revisions.json` 和 `vendored-upstreams.json`。本版尚未在一加 6 / 6T 真机上验证开机、充电、蓝牙、SELinux 行为及容器运行。
