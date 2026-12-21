# Frame Finger Tuning · Standalone

**English** · [简体中文](README.zh.md) · [日本語](README.jp.md)

[Download Latest Release](https://github.com/TheValkyrja/frame-finger-tuning-standalone/releases) · [Upstream WhitefoxQAQ/frame-finger-tuning](https://github.com/WhitefoxQAQ/frame-finger-tuning)

Continuous ten-finger curl and four-finger spread from the Steam Frame controller's capacitive sensors. Calibrate directly on the headset for standalone titles, or stream hand skeletons over Steam Link to PCVR games that support skeletal input.

Forked from [WhitefoxQAQ/frame-finger-tuning](https://github.com/WhitefoxQAQ/frame-finger-tuning) (synced with upstream **v1.0.0** tracking and calibration panel), originally based on [wassan0330/frame-finger-correction](https://github.com/wassan0330/frame-finger-correction) and [SgZincanya/frame-finger-tuning](https://github.com/SgZincanya/frame-finger-tuning). Independent community fork, not affiliated with Valve. Windows executables are unsigned.

---

## Differences from Upstream

This fork keeps the upstream v1.0.0 finger tracking engine and VR dashboard calibration panel intact, while re-architecting headset lifecycle management, offline-signed delivery, and the PC receiver:

| Area | Upstream (`WhitefoxQAQ/frame-finger-tuning`) | This Fork (Standalone) |
| --- | --- | --- |
| **Headset Management UI** | No 2D manager; VR calibration overlay only | Adds a native **2D management console (`frame-app`)** for health status, online update checks, pausing/resuming PC sync, unpairing, enable/disable, repair, rollback, and uninstall |
| **Bundle & Transactions** | Direct headset driver installation | **Ed25519 offline-signed layered bundles** with transactional `frame-task-runner` (atomic generation switch, automatic rollback on failure, one-click rollback, and no-restart hot upgrades when the driver layer is unchanged) |
| **In-Headset Online Updates** | Managed from the PC tool | Built-in pure-Rust TLS 1.3 update checker & signature-verified upgrader inside `frame-app` |
| **Relay & PC Receiver** | Python headset sync service + `FrameCurlAuto.exe` | Pure-Rust `frame-tuning-relay.service` on headset; minimal `driver_framecurl_link.dll` + Windows Job Object managed `framecurl-link-daemon.exe` on PC |
| **Finger Tracking & VR Calibration** | v1.0.0 (finger spread, bumper/trigger index curl, thumb tip, smoothing) | **Synced with upstream v1.0.0** |

---

## Installation & Pairing

### Option 1: PCVR Dual-End Setup (Recommended)

1. Install Windows x64 SteamVR and launch it once to initialize its config paths, then exit SteamVR and Steam Link before deploying.
2. Download matching `framecurl-pc-setup.exe` and signed `FrameFingerTuning-ARM64.tar.gz` into the **same folder**.
3. Run `framecurl-pc-setup.exe` (it auto-detects the companion signed archive in the same directory) and choose your connection:
   - **USB (default, recommended)**: Plug in your Steam Frame over USB, wait for automatic detection, and click **One-Click Deploy & Pair**.
   - **Wireless Devkit (trusted LAN only)**: Switch to **Wireless Devkit**, click **Discover** or enter the headset LAN IPv4, deploy, and approve the host prompt on the headset (uses an ephemeral session key cleaned up automatically when done).
4. **Restart prompt & hot upgrades**:
   - On first install or when the OpenVR driver layer changes, the installer asks whether to restart headset SteamVR immediately (confirm to apply now, or cancel to write files and activate naturally on the next SteamVR/headset restart).
   - Manager/relay-only upgrades skip restarting SteamVR automatically and preserve open UI state.
5. To update or uninstall only the PC driver, use **Install / Update PC Only** or expand **More Maintenance**.

### Option 2: Standalone Headset-Only Install (No PC Required)

Place `install-frame-standalone.sh` and `FrameFingerTuning-ARM64.tar.gz` in the same directory on the headset and run:

```sh
sh install-frame-standalone.sh ./FrameFingerTuning-ARM64.tar.gz
```

---

## Headset Entry Points

After installation, the headset provides two complementary interfaces:

### 1. 2D Management Console (`Frame 指尖调校` / `Frame Finger Tuning`)
- **Where to open**: Launch from the SteamOS desktop or application menu on the headset.
- **What it does**: Inspect local driver & PC sync status, check and install signed online updates, pause/resume PC sync, unpair a PC, open **More Maintenance** (enable/disable, repair, rollback, uninstall, offline bundle install), and launch the VR calibration overlay with one click.
- **Exit vs. Background**: Clicking **Exit** in the top-right expands into two buttons:
  - **Run in Background**: Closes only the 2D console window while keeping the driver, calibration heartbeat, and relay active.
  - **Quit App**: Stops finger tracking and closes the UI.

### 2. VR Ten-Finger Calibration Overlay (SteamVR Dashboard)
- **Where to open**:
  - Open the **SteamVR Dashboard** inside VR and select the **Frame Finger Tuning** icon on the bottom bar;
  - Or click **Open VR Ten-Finger Calibration** inside the 2D management console.
- **Calibration workflow**:

| Step | Action |
| --- | --- |
| Open-hand zero | Release triggers, lift thumbs, relax open hands (3 s countdown, 1.5 s hold). Retries re-sample only failed fingers. |
| Full-touch grip | Rest thumbs on your usual touch zone, index on trigger, middle on grip, ring slightly higher, pinky slightly lower (2 s countdown, 1.5 s hold). |
| Finger separation | Ring and pinky default to 25% deadzone; tune in Fine Tuning or run individual separation calibration if they still move together. |
| Fine tuning | Blue = raw capacitive value, gray = base deadzone, yellow = effective deadzone, red = full touch, green = output. |

---

## Finger Tracking Features (Synced with Upstream v1.0.0)

- **Finger spread**: Move your index finger toward the bumper to spread four fingers apart, or toward the trigger to close them. Controlled purely by the relative capacitive ratio (independent of index curl/deadzone/full-touch). Defaults to `50%`; set to `0%` to disable.
- **Index curl**: Detected on both bumper and trigger, with a default `20%` deadzone so light touch controls spread before bending.
- **Thumb zones & tip**: Rest on thumb rest, stick, or button area for curl and lateral position (lifting straightens while retaining lateral position); rest on Steam button to curl the thumb tip further, or move toward View (left) / Menu (right) to straighten.
- **Finger smoothing**: Applies One Euro smoothing to curl, finger spread, and thumb tip (`0%` raw, `40%` default, `100%` strongest). Blue bars always show raw readings.
- **Native four-finger input**: Optional toggle to drive index/middle/ring/pinky from SteamVR native joint rotation while keeping capacitive thumb tracking, calibration, and smoothing.

---

## Compatibility, Recovery & Privacy

- Does not hardcode SteamVR or SteamOS version checks; checks live OpenVR interfaces and controller input directly. Active Steam Link streaming is protected from accidental mid-game interruption.
- PC pairing credentials are stored with Windows DPAPI. Unpairing on PC preserves headset calibration (`preferences.txt`, `thumb-calibration.txt`, `thumb-space.txt`, `finger-separation.txt`, `smoothing.txt`, `spread.txt`, etc.).
- Failed headset upgrades roll back automatically; manual one-click rollback to the previous generation is available in the 2D console under **More Maintenance**.

---

## Building & Offline Signing

- **ARM64 headset manager binaries**: Build natively on `ubuntu-24.04-arm` via `.github/workflows/build-arm64-manager.yml` (`frame-app`, `frame-task-runner`, `frame-tuning-relay`).
- **Pack & offline-sign headset bundle**: Use [package-standalone-bundle.py](scripts/package-standalone-bundle.py) to assemble the driver layer + manager layer and sign `bundle-manifest.json` with an offline Ed25519 private key.
- **Windows x64 PC setup (with FCS2 driver & sidecar)**:
  ```powershell
  .\scripts\build-windows.ps1
  ```
  Outputs `build/windows/FrameFingerTuning.exe`. Distribute alongside your signed `FrameFingerTuning-ARM64.tar.gz`.

[MIT License](LICENSE) · [Notices](NOTICE.md) · [OpenVR License](third_party/openvr-driver/LICENSE) · [Third-Party Notices](scripts/THIRD-PARTY-NOTICES.txt)
