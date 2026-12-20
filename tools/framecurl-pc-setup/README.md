# Windows 独立版安装器

需要同一源码树中的 A2 驱动、旧版清理器、A4 边车与 A6 USB 桥。使用 Windows x64 Rust 工具链从仓库根目录执行 `.\scripts\build-windows.ps1`。脚本执行安装回滚测试与严格 Clippy，生成 `build/windows/FrameFingerTuning.exe`。运行时传入 `--check` 仅检查两个内嵌 PE 文件的架构和类型，不注册驱动。安装器有独立 Cargo.lock，更新协议或依赖时须同时验证此构建。

## 验收

1. 先运行一次 SteamVR，再完全退出。旧版覆盖升级前记录当前配对状态。运行安装器并选择安装或更新，在 `%LOCALAPPDATA%\FrameCurlLink\framecurl_link\bin\win64` 确认驱动 DLL 与 `framecurl-link-daemon.exe` 同目录。检查旧自启动已清理、配对仍在。若安装器报告旧进程仍在使用文件，重启后重新执行安装。
2. 无线配对时在头显 2D 管理中心打开临时配对窗口，输入头显私网 IPv4 和临时端口，在双方确认同一安全码。USB 直配时指定可信平台工具的 adb.exe 完整路径，刷新并选择已授权的物理 USB 设备。替换 PC 记录前需要额外勾选确认。
3. 部署头显时单独选择已签名的 ARM64 包。未配置发布公钥时必须拒绝部署。未知密钥、损坏包或缺失任务提交记录均应失败。
4. 启动 SteamVR 和 Steam Link，确认只有一个由驱动托管的边车、左右手实际提交计数随运动增加。暂停、断线后确认清手，退出 SteamVR 后确认无残留边车。

旧安装器仅在旧驱动源码树显式使用 `-Legacy`。新版禁止组合旧 FrameCurlAuto.exe 与 FCS2 驱动。
