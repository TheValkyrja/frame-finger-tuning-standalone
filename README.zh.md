# Frame 指尖调校 · Standalone 版

[English](README.md) · **简体中文** · [日本語](README.jp.md)

[下载最新版本](https://github.com/TheValkyrja/frame-finger-tuning-standalone/releases) · [上游项目 WhitefoxQAQ/frame-finger-tuning](https://github.com/WhitefoxQAQ/frame-finger-tuning)

通过 Steam Frame 原装手柄的电容信号控制十指连续弯曲与四指开合。你可以在头显内完成校准并用于一体机游戏，也可以通过 Steam Link 将手骨实时同步到支持骨骼输入的 PCVR 游戏。

本项目 Fork 自 [WhitefoxQAQ/frame-finger-tuning](https://github.com/WhitefoxQAQ/frame-finger-tuning)（已同步上游 **v1.0.0** 追踪算法与校准面板），最早源自 [wassan0330/frame-finger-correction](https://github.com/wassan0330/frame-finger-correction) 与 [SgZincanya/frame-finger-tuning](https://github.com/SgZincanya/frame-finger-tuning)。社区独立维护，与 Valve 无隶属关系。Windows 程序未做商业代码签名。

---

## 与原上游仓库的区别

本仓库在完整保留上游 v1.0.0 十指电容算法与 VR 仪表板校准台的基础上，面向**头显端自治管理与离线验签交付**重构了管理架构与 PC 接收端：

| 对比项 | 上游仓库（`WhitefoxQAQ/frame-finger-tuning`） | 本仓库（Standalone 分支） |
| --- | --- | --- |
| **头显端管理界面** | 无独立 2D 管理台，头显内仅保留 VR 校准面板 | 新增头显原生 **2D 管理台（`frame-app`）**，支持状态总览、在线检查更新、暂停/恢复 PC 同步、取消配对、启用/禁用/修复/回退/卸载 |
| **包格式与升级事务** | 直接安装头显驱动包 | 采用 **Ed25519 离线签名分层包** 与事务引擎（`frame-task-runner`），支持代际原子切换、失败自动回滚、一键回退上一版及驱动未变时的免重启无感热更新 |
| **头显内在线更新** | 需借助 PC 端推送更新 | 2D 管理台内置纯 Rust TLS 1.3 更新检查与验签升级流程 |
| **串流中继与 PC 接收端** | Python 头显同步服务 + `FrameCurlAuto.exe` | 头显端改用纯 Rust `frame-tuning-relay.service`；PC 端采用精简驱动 `driver_framecurl_link.dll` + Windows Job Object 托管边车 `framecurl-link-daemon.exe` |
| **十指算法与 VR 校准台** | v1.0.0（四指开合、肩键/扳机食指、拇指末节、平滑） | **与上游 v1.0.0 保持同步** |

---

## 安装与配对方式

### 方式一：PCVR 双端部署（推荐）

1. 在 Windows x64 电脑安装并至少运行过一次 SteamVR（让 SteamVR 生成配置路径），部署前请先退出 SteamVR 与 Steam Link 串流。
2. 下载同一版本的 `framecurl-pc-setup.exe` 与签名头显包 `FrameFingerTuning-ARM64.tar.gz`，**放在同一目录下**。
3. 双击运行 `framecurl-pc-setup.exe`，程序会自动识别同目录的头显签名包，提供两种连接方式：
   - **USB 连接（默认，推荐）**：用 USB 线将 Steam Frame 连到电脑，程序自动识别设备后点击 **「一键部署双端并配对」** 即可。
   - **无线 Devkit 连接（仅限可信局域网）**：切到「无线 Devkit」，点击 **「发现」** 或填入头显局域网 IPv4，点击部署并在头显系统弹窗中允许开发主机授权（使用一次性临时密钥，会话结束自动清理）。
4. **重启提示与热更新**：
   - 首次安装或底层 OpenVR 驱动有变动时，安装器会弹出确认窗口询问是否立即重启头显 SteamVR（点「确认」立即重启生效；点「取消」仍会写入文件，待你下次自然重启 SteamVR 或头显后自动生效）。
   - 仅更新管理台或中继（底层驱动未变化）时，自动执行**免重启无感热更新**，并保持原界面运行状态。
5. 仅需更新或卸载电脑端驱动时，可直接点 **「仅安装 / 更新 PC」** 或展开底部 **「更多维护」**。

### 方式二：纯一体机安装（无需电脑）

将 `install-frame-standalone.sh` 与 `FrameFingerTuning-ARM64.tar.gz` 放入头显同一目录并执行：

```sh
sh install-frame-standalone.sh ./FrameFingerTuning-ARM64.tar.gz
```

安装完成后即可直接在头显内使用 2D 管理台和 VR 十指校准台。

---

## 头显端入口说明

安装完成后，头显内共有两个互补入口：

### 1. 2D 管理台（`Frame 指尖调校`）
- **入口**：在头显桌面或应用列表中打开 **「Frame 指尖调校」**。
- **用途**：查看本地驱动与 PC 串流同步状态、在线检查并验签升级、暂停/恢复 PC 同步、取消已配对电脑、展开「更多维护」执行启用/禁用/修复/回退上一版/卸载，以及点击 **「打开 VR 十指校准」** 快速拉起校准面板。
- **退出与后台运行**：点击右上角 **「退出」** 后会展开两个按钮：
  - **「后台运行」**：仅关闭 2D 管理台界面，底层驱动、VR 校准心跳与后台中继继续运行；
  - **「退出应用」**：停止手骨映射并关闭界面。

### 2. VR 十指校准台（SteamVR 仪表板插件）
- **入口**：
  - 在头显里按手柄菜单键呼出 **SteamVR 仪表板**，点击底栏的 **「Frame 指尖调校」** 图标；
  - 或在 2D 管理台首页点击 **「打开 VR 十指校准」**。
- **校准步骤**：

| 步骤 | 操作 |
| --- | --- |
| 张手归零 | 松开扳机，抬起拇指，放松张手。准备 3 秒，保持 1.5 秒。重试时只补测未通过的手指。 |
| 握紧校准 | 拇指贴常用位置，食指贴扳机，中指贴握把，无名指稍靠上，小指稍靠下。准备 2 秒，自然握住 1.5 秒。 |
| 分指校准 | 无名指与小指默认死区 25%，可在精细调节中调整或执行单指分指实测修正。 |
| 精细调节 | 蓝条为原始电容，灰线为基础死区，黄线为生效死区，红线为满触，绿条为输出；可逐指调整死区或单指重测满触。 |

---

## 手指追踪能力（同步上游 v1.0.0）

- **四指开合**：食指移向肩键时四指逐渐张开，移向扳机时逐渐并拢。开合仅由两处电容相对强度控制，不受食指弯曲量、死区与满触影响。底部 **「手指开合」** 默认 `50%`，调至 `0%` 可关闭。
- **食指弯曲**：肩键与扳机双区均可识别食指弯曲，默认预留 `20%` 死区便于轻触先控制开合再弯曲（可在「精细调节」中调整）。
- **拇指三分区与末节**：轻贴拇指托 / 摇杆 / 按键区控制弯曲与侧移（悬空伸直并保持横向位置）；轻贴 Steam 键加深拇指末节弯曲，移向左手 View 键或右手菜单键逐渐伸直。
- **手指平滑**：底部 **「手指平滑」** 同时作用于十指弯曲、四指开合与拇指末节（`0%` 直出，默认 `40%`，`100%` 最平滑），蓝条与校准采样保持原始输入。
- **四指原生输入**：可在「快速校准」或「精细调节」中切换为由 SteamVR 原生关节旋转估算四指弯曲，拇指保持电容输入，校准与平滑继续生效。

---

## 兼容性、回退与隐私

- 程序不硬性锁定 SteamVR 或头显系统版本号，直接检测可用 OpenVR 接口与手柄实时输入；如遇串流中触发更新，默认中止以避免打断正在游玩的游戏。
- PC 端配对信息受本机 Windows DPAPI 保护；解除本机配对不会影响头显端已保存的个人校准（`preferences.txt`、`thumb-calibration.txt`、`thumb-space.txt`、`finger-separation.txt`、`smoothing.txt`、`spread.txt` 等）。
- 头显端升级失败会自动回滚到升级前状态；需要人工回退时可在 2D 管理台「更多维护 → 回退上一版」一键切回上一代。

---

## 构建与离线签发

### 本地与云端构建
- **头显管理端三件套（ARM64 Linux）**：可通过 `.github/workflows/build-arm64-manager.yml` 在 `ubuntu-24.04-arm` 原生编译 `frame-app`、`frame-task-runner`、`frame-tuning-relay`。
- **离线打包并签名头显包**：使用 [package-standalone-bundle.py](scripts/package-standalone-bundle.py) 将驱动层与管理端三件套合并打包并用本地 Ed25519 私钥签发：
  ```sh
  python3 scripts/package-standalone-bundle.py pack \
    --driver ./driver \
    --manager ./manager \
    --release-ver 2.0.0 \
    --release-seq 1 \
    --key-id release-2026-primary \
    --sign-key /path/to/release-primary.pem \
    --output ./FrameFingerTuning-ARM64.tar.gz
  ```
- **Windows x64 PC 安装器（含 FCS2 驱动与边车）**：
  ```powershell
  .\scripts\build-windows.ps1
  ```
  产物输出至 `build/windows/FrameFingerTuning.exe`，可与离线签发的 `FrameFingerTuning-ARM64.tar.gz` 放在同目录直接分发。

[MIT 许可](LICENSE) · [项目来源](NOTICE.md) · [OpenVR 许可](third_party/openvr-driver/LICENSE) · [第三方声明](scripts/THIRD-PARTY-NOTICES.txt)
