# OnePlus 6 / 6T 上游同步 · 2026-12-27

适用于 LineageOS 22.2（Android 15）的一加 6（enchilada）和 6T（fajita）。刷入前请备份当前 boot，下载文件名以 `-AK3.zip` 结尾的刷机包，并用 `SHA256SUMS` 核对文件。

## 本版变化

- BakaSU 继续跟踪 `main`，本次核对至 `591cb52819a0`。重新检查匿名 inode 处理及 4.9 接口探测，更新两份文件的校验值，解决定时构建 #215 中断的问题。
- Hybrid Mount 内建驱动同步至 `dev @ 174d3fe03257`。修正目录遍历和定位、写入或截断后的大小刷新、路径校验与错误返回。保留 `hm1` 协议、4.9 适配和本地控制请求副本保护。
- Mihomo Alpha 回归测试更新至 `ad60cfdded6e`。回移 `SO_NETNS_COOKIE` 和 cgroup socket-address 程序使用的 `bpf_get_netns_cookie`。新版 Mihomo 可区分同一 cgroup 里宿主和独立网络容器的连接。与宿主共用网络命名空间的容器仍受宿主规则影响。
- 修复 Mihomo 隔离 TC 模式下，代理端先关闭 TCP 连接后，客户端立即复用相同地址和端口可能需要重试的问题。独立网络可以单独设置 `tcp_max_tw_buckets`，宿主沿用原来的上限。
- Droidspaces 保持 v7.6.0（`863eed3ccdef`），配置要求核对至 `c071f8ade1d6`，回移补丁为 `20b71baa54ea`。保留 systemd 支持及 WALT 调度，仍不支持 CFS CPU 配额。
- SUSFS v2.4.0 核对至官方 `7489a211543e` 和 4.9 移植 `fc762760776a`。本次上游变化无需改动内建 SUSFS 源码。linux-firmware 核对至 `6569e83cfaab`，三份内建 Wi-Fi 固件的内容未变。

| 其余组件 | 核对结果 |
| --- | --- |
| LineageOS 4.9.337 · lineage-22.2 | `228c16bfcd25` |
| Baseband Guard / ReKernel | `48d9fdea643b` / `ac08296174d7` |
| WildKernels / CAKE / RTL8812AU | `faf1241b3635` / `53ff94d4b580` / `734485506a30` |
| cgroup freezer 自测 / Binder freezer 参考 | `07cb8213d114` / `9536d991bb59` |
| AnyKernel3 / Go | `41f04bdb4ee3` / 1.27.5 |

构建提交和补丁版本见 `build-info.txt`、`source-revisions.json` 和 `vendored-upstreams.json`。本版尚未在一加 6 / 6T 真机上验证开机、充电、蓝牙及容器运行。
