# Potato Rejoin

Hệ thống Watchdog & Auto-Rejoin mã nguồn mở cho **Roblox Mobile** (Android Root, Shizuku Non-Root, ADB, Termux & Cloud Phone), viết bằng **Python 3.10+ (100% thư viện chuẩn — không phụ thuộc pip ngoài / không cần biên dịch C wheel)** kết hợp cầu nối Luau (`lua/potato_bridge.luau`) và **Web Dashboard** cục bộ (`http://127.0.0.1:8787`).

> **Nguyên tắc an toàn & minh bạch:** Toàn bộ mã nguồn Python, Luau và Bash script chạy hoàn toàn cục bộ trên thiết bị của bạn. Không làm rối mã nguồn, không gửi `.ROBLOSECURITY` ra máy chủ bên thứ ba; khi dùng cài đặt từ xa (`setup.sh`), chỉ tải trực tiếp từ **repo GitHub của chính bạn** hoặc server LAN `serve_termux.py` của bạn.

---

## Mục lục

1. [Tổng quan kiến trúc & Luồng điều khiển 5 pha](#1-tổng-quan-kiến-trúc--luồng-điều-khiển-5-pha)
2. [Ma trận đặc quyền Android (Root vs Shizuku vs ADB vs Termux Basic)](#2-ma-trận-đặc-quyền-android)
3. [Cài đặt trên Android Termux (Root & Shizuku Non-Root)](#3-cài-đặt-trên-android-termux-root--shizuku-non-root)
4. [Hướng dẫn triển khai trên Cloud Phone (UGPhone, Redfinger, VMOS Cloud, GenPlay)](#4-hướng-dẫn-triển-khai-trên-cloud-phone)
5. [Điều khiển từ Windows PC qua ADB (`Windows PC-to-ADB`)](#5-điều-khiển-từ-windows-pc-qua-adb-windows-pc-to-adb)
6. [Cài đặt cầu nối Lua (`lua/potato_bridge.luau`) & Lưu ý Android Scoped Storage](#6-cài-đặt-cầu-nối-lua-luapotato_bridgeluau--lưu-ý-android-scoped-storage)
7. [Cấu hình `config.json` & Bảng tham số chi tiết](#7-cấu-hình-configjson--bảng-tham-số-chi-tiết)
8. [Danh sách lệnh CLI (`potato-rejoin`) & Menu Termux (Shouko Mode `s` / `1..20` + Menu 11 mục)](#8-danh-sách-lệnh-cli-potato-rejoin--menu-termux-shouko-mode-s--120--menu-11-mục)
9. [Web Dashboard (`http://127.0.0.1:8787`) & REST API](#9-web-dashboard-http1270018787--rest-api)
10. [Xử lý mã lỗi Roblox & Tối ưu farm (`optimizer`)](#10-xử-lý-mã-lỗi-roblox--tối-ưu-farm-optimizer)
11. [Lưu ý bảo mật (Cookie, Shizuku, Network)](#11-lưu-ý-bảo-mật)

---

## 1. Tổng quan kiến trúc & Luồng điều khiển 5 pha

Pure Lua bên trong Executor (`TeleportService`) **không thể** tự cứu khi app Roblox bị crash native (`SIGSEGV` trong `libroblox.so`), bị Android `lmkd` giết vì tràn RAM (OOM kill), bị đóng băng (freeze/ANR) khiến Luau Task Scheduler ngừng chạy, hoặc gặp lỗi chặn teleport (`264`, `268`, `280`, `529`, `773`).

**Potato Rejoin** kết hợp giám sát hệ điều hành bên ngoài (`WatchdogEngine` trong `src/potato_rejoin/engine.py`) với cầu nối chủ động bên trong client (`lua/potato_bridge.luau`) theo vòng lặp 5 pha:

```text
+-----------------------------------------------------------------------+
|                       WatchdogEngine (5 Phases)                       |
+-----------------------------------------------------------------------+
  1. Thu thập tín hiệu (Signals)
     ├─ Lệnh điều khiển từ Web Dashboard (`pause`, `resume`, `rejoin_now`, `restore_display`)
     ├─ Tiến trình & tài nguyên: `pidof`, `/proc/<pid>/stat` (CPU% 2 mẫu), `dumpsys` (Foreground & PSS RAM)
      ├─ System logs (`logcat`): `lmkd`, `WIN DEATH`, `SIGSEGV libroblox.so`, `FATAL EXCEPTION`, `[FLog::Network]`
      ├─ Lua Bridge (`HeartbeatStore`): HTTP `POST /api/heartbeat` + file `<workspace>/potato_heartbeat.json` + `POST /api/event`
      ├─ Screen Fallback (`screen_detector.py`, tùy chọn `enable_screen_check`): chụp `screencap` PNG thuần Python phát hiện popup `Disconnected` / đứng frame & tùy chọn tap `Reconnect`
      └─ Roblox Web API (tùy chọn khi có cookie): `presence.roblox.com/v1/presence/users` (`userPresenceType`)

  2. Phân loại sự cố & Error Policy (`error_policy.py`)
     ├─ Bảo vệ thời gian khởi động (`startup_grace_sec`) để không kill nhầm tab đang tải game
     ├─ Xử lý riêng theo mã lỗi Roblox (260–773): hop server mới, cooldown tránh đá phiên, hoặc dừng hẳn (`280` lỗi thời)
     └─ Giới hạn vòng lặp (`max_rejoins_per_hour` circuit breaker) + Exponential Backoff

  3. Dọn dẹp & Chuẩn bị (`backends.py` + `cookie_vault.py` + `optimizer.py` + `roblox_api.py`)
     ├─ `am force-stop <package>` (Root / Shizuku / ADB) & `clean_package_cache` (Root dọn `cache/`+`code_cache/` giữ `app_webview`; non-root fallback `pm trim-caches`)
     ├─ Giải Share Link (`apis.roblox.com/sharelinks/v1/resolve-link` với `403 x-csrf-token`) hoặc Server Hop (`games.roblox.com`)
     └─ Tuỳ chọn kiểm tra / trích xuất / tiêm WebView `.ROBLOSECURITY` SQLite (chỉ cho phép trên Root)

  4. Khởi chạy tuần tự (`launcher.py`)
     ├─ `SequentialLaunchScheduler` giãn cách theo `launch_stagger_sec` tránh nghẽn RAM/CPU khi mở nhiều tab
     └─ Mở trực tiếp qua Android Deep Link (`roblox://experiences/start?...` hoặc `roblox://navigation/share_links?...`) gắn `-p <package>`

  5. Cập nhật trạng thái & Điều khiển từ xa (`server.py` + `cli.py` + `webhook.py` + `discord_bot.py`)
     └─ ANSI TUI trên terminal + Web Dashboard `http://127.0.0.1:8787` + Discord Webhook Embed + Discord Bot polling (`!status`, `!rejoin`, `!screencap`)
```

### Cấu trúc thư mục dự án

```text
.
├── PotatoRejoin.bat                # Launcher Windows 11 click-to-run (menu / ADB / mock demo / build .pyz / LAN installer)
├── pyproject.toml                  # Đóng gói stdlib-only (`potato-rejoin`, kèm `data/*.luau`)
├── config.example.json             # File cấu hình mẫu đầy đủ (`schema_version = 1`)
├── lua/
│   └── potato_bridge.luau          # Cầu nối Autoexecute cho Mobile Executor (Global & VNG)
├── scripts/
│   ├── build_zipapp.py             # Đóng gói file chạy đơn lập `dist/potato-rejoin.pyz`
│   ├── install_termux.sh           # Cài đặt cục bộ trên Android Termux (F-Droid)
│   ├── serve_termux.py             # Server HTTP LAN 1 dòng cài đặt nhanh Termux qua Wi-Fi
│   ├── setup_shizuku.sh            # Hướng dẫn & kiểm tra Shizuku `rish` / `rish_shizuku.dex`
│   ├── start_potato.sh             # Wrapper treo 24/7 trên Termux (wake-lock, backoff, log rotation)
│   └── start_windows_adb.bat       # Helper Windows PC kiểm tra ADB, reverse port 8787 & chạy watchdog
└── src/potato_rejoin/
    ├── data/potato_bridge.luau     # Bản sao tích hợp sẵn để `deploy-bridge` chạy được từ `.pyz`
    ├── models.py, config.py, error_policy.py
    ├── backends.py, parsers.py, launcher.py, cookie_vault.py, optimizer.py
    ├── screen_detector.py, setup_wizard.py
    ├── roblox_api.py, heartbeat.py, server.py, webhook.py, discord_bot.py
    └── engine.py, termux_menu.py, cli.py, __main__.py
```

---

## 2. Ma trận đặc quyền Android

`backend_mode = "auto"` tự động chọn tầng cao nhất khả dụng theo thứ tự ưu tiên: `root` -> `shizuku` -> `adb` -> `termux_basic`.

| Khả năng | `root` (`su`) | `shizuku` (`rish`, UID 2000) | `adb` (`adb shell`) | `termux_basic` (`termux-am`) |
| :--- | :---: | :---: | :---: | :---: |
| Xem PID & đọc `/proc/<pid>/stat` (bắt treo CPU%) | Có | Có | Có | Không (bị `hidepid`/SELinux chặn) |
| Đọc `dumpsys` (Foreground, `meminfo`) & `logcat` | Có | Có | Có | Không |
| Dừng app treo (`am force-stop <pkg>`) | Có | Có | Có | Không |
| Mở lại game qua deep link (`am start -p <pkg>`) | Có | Có | Có | Có (qua `termux-am`) |
| Đọc Workspace ở `/storage/emulated/0/<Executor>/` | Có | Có | Có | Có (sau `termux-setup-storage`) |
| Đọc Workspace ở `/storage/emulated/0/Android/data/` | Có | Có (Android 11–13; hạn chế tùy ROM) | Có (Android 11–13; hạn chế tùy ROM) | Không |
| Đọc/Tiêm cookie WebView `/data/data/<pkg>/...` | **Có** | Không | Không | Không |
| Tối ưu `wm size`, `wm density`, `animations`, `trim-caches` | Có | Có | Có | Chỉ `termux-wake-lock` |

---

## 3. Cài đặt trên Android Termux (Root & Shizuku Non-Root)

### Yêu cầu bắt buộc về Termux
- Cài đặt **Termux bản F-Droid** hoặc **GitHub Releases (`termux/termux-app`)**.
- **TUYỆT ĐỐI KHÔNG** dùng Termux tải từ **Google Play Store** (bản Play Store đã lỗi thời, hỏng kho `pkg`/`pip` và sẽ bị `scripts/install_termux.sh` cảnh báo dừng cài đặt).

### Cài đặt từ xa cho mọi PC & Cloud Phone qua GitHub (`setup.sh` — 1 dòng như Discord)

Nếu bạn dùng **nhiều PC khác nhau** hoặc muốn mở **Cloud Phone** (UGPhone, Redfinger, VMOS Cloud...) tải trực tiếp từ Internet mà không phụ thuộc Wi-Fi LAN của PC hiện tại:

1. **Upload dự án lên GitHub 1 lần (từ bất kỳ PC nào):**
   - Tạo 1 repository **Public** trên GitHub của bạn (vd `myname/potato-rejoin`).
   - Mở [`setup.sh`](setup.sh) dòng 9, điền `POTATO_GITHUB_REPO="myname/potato-rejoin"` (không bắt buộc nếu truyền biến môi trường lúc chạy).
   - Upload toàn bộ thư mục dự án lên repo (`.gitignore` đã tự chặn `.cookies/`, `*.cookie`, `config.json`, `logs/` và `apk/*.apk` >100 MiB khỏi bị GitHub từ chối, đồng thời giữ nguyên `dist/potato-rejoin.pyz` ~218 KB).
2. **Dán đúng 1 dòng trên Termux (F-Droid / GitHub build):**
   ```bash
   . <(curl -fsSL https://raw.githubusercontent.com/phanduyloi03092009/potato-rejoin/refs/heads/main/setup.sh)
   ```
   *(Hoặc truyền thẳng tên repo nếu chưa sửa `setup.sh`:)*
   ```bash
   POTATO_GITHUB_REPO="phanduyloi03092009/potato-rejoin" . <(curl -fsSL https://raw.githubusercontent.com/phanduyloi03092009/potato-rejoin/refs/heads/main/setup.sh)
   ```
   *(Cũng hỗ trợ `bash <(curl ...)` hoặc chạy cục bộ với LAN server `bash setup.sh --raw-base http://<LAN_IP>:8090`.)*

`setup.sh` tự động hoàn tất mọi bước mà không làm văng phiên Termux nếu lỗi:
- Chuyển kho `mirror.rinarin.dev` lỗi sang `https://packages-cf.termux.dev/apt/termux-main`.
- Cài `python` + `curl` (và `tsu` nếu máy đã Root), chạy `termux-setup-storage`.
- Tải `dist/potato-rejoin.pyz` về `~/potato-rejoin.pyz` và `/sdcard/Download/potato-rejoin.pyz`.
- Tạo launcher tương thích `/sdcard/Download/shouko.py` để dùng được đúng cú pháp `cd /sdcard/Download && python shouko.py`.
- Cài sẵn lệnh toàn cục `prj` / `potato` / `shouko` trong `$PREFIX/bin/`, alias `~/.bashrc` và phím tắt `Termux:Widget`.

**Cách mở nhanh trên máy Root / Cloud Phone:**
```bash
# Cách 1 (gọi thẳng ở mọi nơi):
shouko   # hoặc: prj / potato

# Cách 2 (1 dòng chuẩn Root như Discord):
su -c "export PATH=\$PATH:/data/data/com.termux/files/usr/bin && export TERM=xterm-256color && cd /sdcard/Download && python shouko.py"

# Cách 3 (2 bước su rồi chạy):
su
export PATH=$PATH:/data/data/com.termux/files/usr/bin && export TERM=xterm-256color && cd /sdcard/Download && python shouko.py
```

**Tự chạy khi máy / Cloud Phone khởi động lại (`Termux:Boot`):**
- Trong menu chọn **`11 -> 6`** (hoặc ở Shouko Mode chọn **`[19] -> 2 -> 6`**), hoặc chạy trực tiếp:
  ```bash
  potato-rejoin install-boot --config ~/config.json --root
  ```
- Cài thêm app **Termux:Boot** (từ F-Droid / GitHub Releases `termux/termux-boot`), mở app **Termux:Boot** đúng 1 lần sau khi cài và tắt **Battery Optimization -> Unrestricted** cho cả **Termux** & **Termux:Boot**. Script `~/.termux/boot/potato_rejoin.sh` (`chmod 700`, LF) sẽ tự giữ wake-lock và khởi chạy watchdog 24/7 mỗi lần reboot.

---

### Cách nhanh nhất qua Wi-Fi LAN nội bộ PC (`serve_termux.py` / `PotatoRejoin.bat [5]`)

Nếu điện thoại Android và Windows PC đang dùng chung mạng Wi-Fi, bạn không cần copy file thủ công hay gõ nhiều lệnh trong Termux:

1. **Trên Windows PC:** Nhấp đúp **`PotatoRejoin.bat`** và chọn **`[5] Host 1-Line Termux LAN Installer (scripts\serve_termux.py)`** (hoặc chạy `python scripts/serve_termux.py`, tùy chọn thêm `--config configs/s9_23aa_root.json` để chia sẻ sẵn cấu hình đã tự động ẩn/xóa mọi secret thô).
2. **Trên Termux điện thoại:** Dán đúng **1 dòng lệnh** hiển thị trên màn hình PC:
   ```bash
   curl -fsSL http://<LAN_IP>:8090/go -o ~/p.sh && bash ~/p.sh
   ```
   *(Nếu Termux mới cài chưa có sẵn `curl`, dùng dòng dự phòng:)*
   ```bash
   pkg install -y curl && curl -fsSL http://<LAN_IP>:8090/go -o ~/p.sh && bash ~/p.sh
   ```

Trình cài đặt LAN cục bộ (`scripts/serve_termux.py`) sẽ tự động làm toàn bộ mọi bước an toàn trong mạng nội bộ của bạn:
- Tự chuyển kho Termux nếu đang trỏ `mirror.rinarin.dev` bị lỗi sang `https://packages-cf.termux.dev/apt/termux-main`.
- Cài `python` + `curl` không tương tác (`pkg` / `apt-get`), chạy `termux-setup-storage` nếu chưa có `~/storage/shared`.
- Tải `~/potato-rejoin.pyz` (và `~/config.json` đã lọc sạch `.ROBLOSECURITY` / `auth_token` / webhook token nếu server bật `--config` và máy chưa có `~/config.json`).
- Cài sẵn lệnh toàn cục **`prj`**, **`potato`** và **`shouko`** (`$PREFIX/bin/shouko` mở thẳng giao diện Shouko `[1..20]`) trực tiếp vào `$PREFIX/bin/` (chạy ngay lập tức ở mọi nơi mà không cần mở lại Termux), đồng thời thêm alias trong `~/.bashrc` và phím tắt `~/.shortcuts/PotatoRejoin.sh` cho **Termux:Widget**.
- Ghi nhận Root (`su` / gợi ý `tsu`) hoặc tự cấu hình Shizuku (`rish` 0755 + `rish_shizuku.dex` 0400 từ `/sdcard/Download`).
- Mở ngay **Menu tương tác** (`prj` / `potato`) hoặc **Shouko Rejoin UI** (`shouko` / `prj shouko` / chọn `s` trong Menu chính); về sau chỉ cần gõ **`prj`**, **`potato`** hoặc **`shouko`** trong Termux để mở lại bất kỳ lúc nào!

### Bước 1: Cài đặt Potato Rejoin cục bộ trong Termux (khi đã copy repo vào máy)

Chuyển mã nguồn dự án vào bộ nhớ máy hoặc clone repo về Termux, sau đó chạy script cài đặt cục bộ (không tải payload từ xa):

**Đối với máy Non-Root (hoặc dùng Shizuku):**
```bash
bash scripts/install_termux.sh
```

**Đối với máy đã Root (cài thêm gói `tsu` cho Termux):**
```bash
bash scripts/install_termux.sh --with-tsu
```

**Cài kèm phím tắt nhanh `prj` / `potato` / `shouko` & Termux:Widget 1 chạm (khuyên dùng):**
```bash
bash scripts/install_termux.sh --install-shortcut
# Hoặc cho máy Root:
bash scripts/install_termux.sh --with-tsu --install-shortcut
```

Script sẽ tự thực hiện:
1. Kiểm tra môi trường Termux và từ chối bản Google Play Store.
2. Chạy `pkg update -y` và `pkg install -y python` (cùng `tsu` nếu truyền `--with-tsu`, hoặc `python-pip`/`python-setuptools` nếu thiếu).
3. Chạy `termux-setup-storage` để cấp quyền truy cập `/storage/emulated/0` (hãy bấm **Allow / Cho phép** trên hộp thoại Android).
4. Kiểm tra `su`/`tsu` và `rish`.
5. Cài gói Python cục bộ ở chế độ editable: `python -m pip install --no-build-isolation --no-deps -e .`.
6. *(Khi truyền `--install-shortcut` hoặc chọn `Y` lúc chạy tương tác)* Cài wrapper thực thi toàn cục **`prj`**, **`potato`** và **`shouko`** trong `$PREFIX/bin/` (chạy ngay lập tức), ghi alias vào `~/.bashrc` và tạo phím tắt `~/.shortcuts/PotatoRejoin.sh` (`chmod 755`, chuẩn LF) để bấm **1 chạm từ màn hình chính Android** qua app **Termux:Widget** (F-Droid).

> **Chạy bản độc lập `.pyz` trên Termux (không cần `pip install`):** Bạn có thể đóng gói trên PC bằng `python scripts/build_zipapp.py`, chép tệp `dist/potato-rejoin.pyz` sang Termux (`~/potato-rejoin.pyz`) rồi chạy trực tiếp `python3 ~/potato-rejoin.pyz`. Bên trong file `.pyz` đã tích hợp sẵn **Menu tương tác 11 mục** + **Shouko UI (`[s]` / `shouko`)**, bản mẫu `potato_bridge.luau`, trình cài đặt Shizuku (`Menu 9 -> 6`), bộ cài phím tắt Termux:Widget (`Menu 11 -> 3`), và bộ chạy nền 24/7 wake-lock bằng Python (`Menu 11 -> 1`).

### Bước 2A: Thiết lập Shizuku (Bắt buộc cho Android Non-Root muốn full tính năng)

Nếu thiết bị **chưa Root**, hãy cài **Shizuku** (`moe.shizuku.privileged.api`) để cấp quyền shell (UID 2000) cho Termux giúp bắt freeze CPU, đọc `logcat`, `am force-stop` và `wm size`:

1. Mở app **Shizuku** -> bật dịch vụ bằng **Wireless Debugging** (Android 11+) hoặc cắm máy tính chạy `adb`.
2. Trong Shizuku, vào mục **"Use Shizuku in terminal apps"** -> nhấn **"Export files"**.
3. Lưu 2 tệp `rish` và `rish_shizuku.dex` vào thư mục `/sdcard/Download/`.
4. Mở Termux tại thư mục gốc của Potato Rejoin và chạy:
   ```bash
   bash scripts/setup_shizuku.sh
   # Hoặc chỉ định thư mục xuất file:
   bash scripts/setup_shizuku.sh /sdcard/Download
   ```

> **Lưu ý quan trọng cho Android 14+ (API 34+):** Không thể chạy `rish` trực tiếp từ `/sdcard/Download` vì phân vùng `/sdcard` gắn cờ `noexec` và Android 14+ chặn `app_process` nạp tệp `.dex` có quyền ghi. Script `scripts/setup_shizuku.sh` tự động chép cặp tệp vào `$PREFIX/bin`, gán `chmod 755 rish`, **`chmod 400 rish_shizuku.dex`** (chỉ đọc), thay thế placeholder `"PKG"` bằng `com.termux`, lưu `export RISH_APPLICATION_ID="com.termux"` vào `~/.bashrc`, rồi tự kiểm tra:
> - `rish -c "id"` (phải trả về `uid=2000(shell)`)
> - `rish -c "pidof com.roblox.client"`

### Bước 2B: Mở Menu Termux (Shouko Mode `s` / `shouko`, Cài Nhanh `12 / q` hoặc Menu 11 mục) & Lệnh CLI

```bash
# Cách khuyên dùng: Mở thẳng Menu tương tác (chọn [s] cho Shouko UI [1..20] hoặc [12/q] cho Cài Nhanh Kiểu Shop!)
potato-rejoin
# Hoặc gõ lệnh rút gọn trực tiếp ở mọi nơi (đã cài vào $PREFIX/bin/ và ~/.bashrc):
prj
# Mở thẳng giao diện Shouko Rejoin [1..20] (không cần key/paywall):
shouko
# hoặc:
prj shouko
# hoặc:
potato

# Cài Nhanh Kiểu Shop (dán TK:MK:CK hoặc gõ 'auto' trên Root -> chọn Game/SVV -> Black Screen/Script -> Deploy -> Chạy!):
potato-rejoin quick --config config.json
# Hoặc alias:
potato-rejoin wizard --config config.json

# Kiểm tra OS, Termux, Root/Shizuku/ADB (cảnh báo nếu Magisk chưa cấp Root cho Termux) và quét gói Roblox:
potato-rejoin doctor

# Tự động đồng bộ cookie từ toàn bộ app Clone đang đăng nhập (chỉ Root):
potato-rejoin sync-cookies --config config.json

# Hoặc tự động quét gói Roblox + prefix clone (vd com.roblox,zam.delt) để tạo config.json:
potato-rejoin auto-setup --output config.json --place-id 2753915549 --prefix com.roblox,zam.delt

# Mở đồng thời toàn bộ tab Roblox đã bật (hỗ trợ --freeform cho Multi-Window):
potato-rejoin open-all-tabs --config config.json --freeform

# Hoặc tạo file cấu hình mẫu để tự chỉnh sửa tay:
potato-rejoin init-config --output config.json

# Tự động chép & cấu hình lua/potato_bridge.luau (kèm Black Screen & Custom Script) vào Autoexecute:
potato-rejoin deploy-bridge --config config.json --fps-cap 30 --black-screen --both-ext

# Chạy trực tiếp trên foreground:
potato-rejoin run --config config.json

# Hoặc chạy qua wrapper 24/7 (tự bật termux-wake-lock, backoff khi crash, xoay vòng log ~/.potato_rejoin/logs/):
bash scripts/start_potato.sh --config config.json
```

*(Mẹo treo nền 24/7: `scripts/start_potato.sh` tự chạy `termux-wake-lock` và nhả `termux-wake-unlock` khi nhận `SIGINT`/`SIGTERM`; đồng thời bạn nên tắt **Battery Optimization -> Unrestricted** cho **Termux**, **Shizuku** và **Roblox** trong cài đặt Android để OS không đóng dịch vụ khi tắt màn hình).*

---

## 4. Hướng dẫn triển khai trên Cloud Phone

Potato Rejoin chạy trực tiếp bên trong môi trường Android của từng máy ảo Cloud Phone thông qua Termux F-Droid:

| Nền tảng Cloud Phone | Quyền hệ thống phổ biến | Cấu hình `backend_mode` khuyến nghị | Ghi chú vận hành thực tế |
| :--- | :--- | :--- | :--- |
| **UGPhone** | Gói chuẩn thường **Non-Root** (một số bản ROM/tool hỗ trợ Root riêng) | `shizuku` (nếu bật được Shizuku/ADB local) hoặc `root` (nếu ROM có `su`); fallback `termux_basic` + Lua HTTP/File Bridge | Nên dùng Termux F-Droid (cộng đồng UGPhone hay dùng `com.termux_118.apk`). Với multi-tab bằng clone APK, cấu hình từng `account` với `package_name` và `executor_workspace` riêng và đặt `launch_stagger_sec` (6–10s) để tránh `lmkd` kill hàng loạt. |
| **Redfinger** | Không mở sẵn **Root** trên gói tiêu chuẩn | `shizuku` (khuyên dùng qua Wireless Debugging) hoặc `termux_basic` | Nếu dùng `termux_basic` (không kill process được), kết hợp `lua/potato_bridge.luau` gửi heartbeat qua `http://127.0.0.1:8787/api/heartbeat` và bật `ENABLE_IN_GAME_TELEPORT_FALLBACK = true` nếu cần tự teleport khi bị kick nhẹ. |
| **VMOS Cloud** | Hỗ trợ sẵn **Root** và Zygisk trên nhiều gói/container | `root` | Chạy trực tiếp `bash scripts/install_termux.sh --with-tsu`. Tận dụng đầy đủ `force-stop`, đọc `/proc/<pid>/stat`, `logcat`, `wm size 540x960`, và `inject-cookie` (nếu Roblox chạy trên máy Root, hãy ẩn root bằng Magisk DenyList + Shamiko). |
| **GenPlay** | Phần cứng ARM thật; có công tắc **Root Manager** tùy chọn | `root` (khi bật Root) hoặc `shizuku` | Do dùng phần cứng thật, đặt `launch_stagger_sec` >= `5.0` và có thể hạ `FPS_CAP = 15..30` trong `lua/potato_bridge.luau` để giữ nhiệt độ ổn định khi treo nhiều tab. |

---

## 5. Điều khiển từ Windows PC qua ADB (`Windows PC-to-ADB`)

Bạn có thể chạy `potato-rejoin` trực tiếp trên **Windows 10/11** để giám sát điện thoại cắm cáp USB, thiết bị bật **ADB over Wi-Fi**, hoặc giả lập Android (LDPlayer, MuMuPlayer, BlueStacks) mà không cần cài Python lên điện thoại:

1. **Cài đặt trên Windows (Python 3.10+):**
   ```powershell
   python -m pip install --no-build-isolation --no-deps -e .
   ```
2. **Kết nối thiết bị qua ADB:**
   ```powershell
   adb connect 127.0.0.1:5555   # Hoặc IP:Port của điện thoại / giả lập
   adb devices
   ```
3. **Chuyển tiếp cổng cho Lua HTTP Bridge (Quan trọng!):**
   Trong giả lập/điện thoại, `127.0.0.1:8787` trỏ về chính thiết bị Android chứ không trỏ về Windows PC. Để `lua/potato_bridge.luau` gửi được `POST /api/heartbeat` và `POST /api/event` về Dashboard trên PC, hãy chạy:
   ```powershell
   adb -s <adb_serial> reverse tcp:8787 tcp:8787
   ```
   *(Nếu không bật `adb reverse`, PC vẫn đọc được file `potato_heartbeat.json` qua `adb shell cat` miễn là `executor_workspace` nằm ở `/storage/emulated/0/...`).*
4. **Kiểm tra, triển khai Bridge và chạy (hoặc dùng 1 lệnh qua batch script):**
   ```powershell
   potato-rejoin doctor --adb-serial <adb_serial>
   potato-rejoin auto-setup --output config.json --backend adb --adb-serial <adb_serial> --non-interactive
   potato-rejoin deploy-bridge --config config.json --backend adb --adb-serial <adb_serial> --both-ext
   potato-rejoin run --config config.json --backend adb --adb-serial <adb_serial>
   ```
   Hoặc dùng launcher Windows có sẵn ngay tại thư mục gốc:
   - Nhấp đúp **`PotatoRejoin.bat`** (hoặc chạy với tham số truyền thẳng như `PotatoRejoin.bat --mock` / `PotatoRejoin.bat run --config config.json --backend adb --open-browser`) để mở Menu `[1]` Interactive Menu, `[2]` Chạy Windows ADB + Web Dashboard (`scripts\start_windows_adb.bat`), `[3]` Chạy bản demo `--mock` + tự mở trình duyệt Web Dashboard, `[4]` Build file di động `dist\potato-rejoin.pyz`, `[5]` Host 1-Line Termux LAN Installer (`scripts\serve_termux.py`), `[0]` Thoát.
   - Hoặc đóng gói thành **1 tệp `.pyz` chạy độc lập** (mang sang máy khác hoặc chép thẳng vào Termux, chỉ cần Python 3.10+, không cần `pip install`):
     ```powershell
     python scripts/build_zipapp.py
     python dist/potato-rejoin.pyz --help
     python dist/potato-rejoin.pyz             # Mở thẳng Menu 11 mục
     python dist/potato-rejoin.pyz deploy-bridge --dry-run
     ```
   - Hoặc chạy trực tiếp script ADB:
     ```bat
     scripts\start_windows_adb.bat --config config.json --serial <adb_serial> --port 8787
     ```

---

## 6. Cài đặt cầu nối Lua (`lua/potato_bridge.luau`) & Lưu ý Android Scoped Storage

### 6.1. Đường dẫn thư mục `Autoexecute` & `Workspace` theo Executor

Chép tệp `lua/potato_bridge.luau` vào thư mục **Autoexecute** của Executor đang dùng trên **Roblox Global** (`com.roblox.client`), **Roblox VNG** (`com.roblox.client.vnggames`) hoặc bản clone:

| Executor | Thư mục `Autoexecute` (đặt `potato_bridge.luau`) | Thư mục `Workspace` (điền vào `executor_workspace` trong `config.json`) |
| :--- | :--- | :--- |
| **Delta** (Global & VNG) | `/storage/emulated/0/Delta/Autoexecute/` *(hoặc `autoexec/` tùy build)* | `/storage/emulated/0/Delta/Workspace` |
| **Codex** (Global & VNG) | `/storage/emulated/0/Codex/autoexec/` | `/storage/emulated/0/Codex/Workspace` *(hoặc `workspace`)* |
| **Arceus X Neo** (Global & VNG) | `/storage/emulated/0/Arceus X/autoexec/` *(hoặc `ArceusX/autoexec/`)* | `/storage/emulated/0/Arceus X/workspace` |
| **Vega X** | `/storage/emulated/0/Vega X/autoexecute/` | `/storage/emulated/0/Vega X/workspace` |
| **Cryptic** (Global & VNG) | `/storage/emulated/0/Cryptic/autoexec/` *(tùy build)* | `/storage/emulated/0/Cryptic/workspace` |
| **Hydrogen** | `/storage/emulated/0/Hydrogen/autoexec/` | `/storage/emulated/0/Hydrogen/workspace` |

**Lưu ý thực tế:**
- Có thể triển khai nhanh bằng lệnh tự động (chỉ vá bảng `CONFIG` đầu file, hỗ trợ `--black-screen`, `--script-url` và `--both-ext` xuất cả `.luau` lẫn `.lua`):
  ```bash
  potato-rejoin deploy-bridge --config config.json --fps-cap 30 --black-screen --script-url "https://example.com/farm.luau" --both-ext
  # Xem trước đường dẫn đích mà không ghi file:
  potato-rejoin deploy-bridge --dry-run
  ```
- **Chống đè file khi chạy nhiều Clone chung thư mục `/sdcard/Delta/Workspace`:** `potato_bridge.luau` vừa ghi `potato_heartbeat.json`, vừa ghi thêm file riêng theo `UserId` (`potato_heartbeat_<UserId>.json` hoặc `potato_heartbeat_<ACCOUNT_ID>.json`), và `WatchdogEngine` quét toàn bộ `potato_heartbeat*.json` mỗi tick để theo dõi chính xác từng tab Clone.
- Đa số Executor chỉ tạo thư mục `Autoexecute` / `Workspace` **sau lần khởi chạy và inject thành công đầu tiên**.
- Nếu Executor của bạn chỉ quét đuôi `.lua` mà bỏ qua `.luau`, hãy đổi tên file đích thành `potato_bridge.lua` (hoặc dùng cờ `--both-ext`).
- **Không** chỉ dùng `queue_on_teleport`: `queue_on_teleport` biến mất hoàn toàn khi tiến trình bị `force-stop` hoặc crash. Phải đặt file trong `Autoexecute` để mỗi lần `Potato Rejoin` mở lại Roblox, script luôn tự chạy. File đã có sẵn biến bảo vệ `getgenv()._POTATO_BRIDGE_RUNNING` nên không bao giờ chạy trùng 2 vòng lặp ngay cả khi kết hợp `Autoexecute` + `queue_on_teleport`.

### 6.2. Lưu ý về Android 11+ Scoped Storage & Network Cleartext

- **Scoped Storage (Android 11–14+):** Nếu Executor bản mới lưu `Workspace` bên trong `/storage/emulated/0/Android/data/<package>/files/...` thay vì `/storage/emulated/0/<Executor>/`, Termux thường (không Root/Shizuku) sẽ bị chặn quyền đọc file `potato_heartbeat.json`. Khi gặp trường hợp này:
  1. Dùng **Shizuku (`rish`)** hoặc **Root (`su`)**, **VÀ**
  2. Kích hoạt HTTP Bridge (`ENABLE_HTTP_BRIDGE = true` — đã bật sẵn) để Luau chủ động đẩy JSON trực tiếp về `http://127.0.0.1:8787/api/heartbeat` và `/api/event` mà không phụ thuộc quyền đọc `/Android/data/`.
- **Cleartext HTTP (`127.0.0.1`):** Từ Android 9+, một số APK mod không bật `usesCleartextTraffic` có thể chặn HTTP tầng Java, trong khi gọi qua `libcurl`/native C++ của executor vẫn thông suốt. Vì vậy `potato_bridge.luau` chạy **Dual Heartbeat**: luôn ghi đồng thời file heartbeat (`potato_heartbeat.json` + `potato_heartbeat_<UserId>.json`) qua `writefile()` và gửi HTTP bất đồng bộ qua `request()` trong `task.spawn` + `pcall` (lỗi mạng không bao giờ làm treo vòng lặp).

### 6.3. Cấu hình bảng `CONFIG` đầu file `lua/potato_bridge.luau`

| Khóa trong `CONFIG` | Mặc định | Ý nghĩa |
| :--- | :--- | :--- |
| `HEARTBEAT_FILE` | `"potato_heartbeat.json"` | Tên file JSON ghi vào `Workspace/` của executor (tự động ghi thêm `potato_heartbeat_<UserId>.json` cho multi-tab) |
| `HTTP_ENDPOINT` | `"http://127.0.0.1:8787"` | URL server của `potato-rejoin` |
| `INTERVAL_SEC` | `5` | Chu kỳ gửi heartbeat (giây) |
| `ENABLE_ANTI_AFK` | `true` | Chống kick 20 phút bằng `VirtualUser` trên `LocalPlayer.Idled` |
| `DISABLE_EXISTING_IDLED` | `true` | Vô hiệu hóa listener `Idled` mặc định qua `getconnections` nếu có |
| `FPS_CAP` | `0` | `0` = giữ nguyên; `> 0` gọi `setfpscap(FPS_CAP)` (giảm nóng máy/RAM khi farm) |
| `BLACK_SCREEN` | `false` | `true` = gọi an toàn `RunService:Set3dRenderingEnabled(false)` (Black Screen) giảm GPU/nhiệt độ khi treo nhiều tab |
| `CUSTOM_SCRIPT_URL` | `""` | URL script `https://...` tùy chọn; khi khác rỗng tự chạy 1 lần qua `task.spawn` + `pcall(loadstring(game:HttpGet(...)))` |
| `ENABLE_IN_GAME_TELEPORT_FALLBACK` | `false` | Tắt mặc định để không xung đột với `WatchdogEngine` khi relaunch từ ngoài |
| `ACCOUNT_ID` | `""` | Tùy chọn gán cứng `account_id` khớp `config.json` (để trống sẽ tự khớp theo `packageName`/`userId`/`username`) |
| `PACKAGE_HINT` | `""` | Tùy chọn gợi ý package (vd `"com.roblox.client.vnggames"`) |
| `AUTH_TOKEN` | `""` | Tùy chọn Bearer token nếu bật `server.auth_token` |

### 6.4. Các sự kiện Bridge tự động bắt tức thì
Ngay khi có lỗi xảy ra trong game, `potato_bridge.luau` cập nhật `potato_heartbeat.json` (thêm `errorCode`, `errorMessage`) và bắn ngay `POST /api/event` từ:
- `CoreGui.RobloxPromptGui.promptOverlay.ChildAdded` (`ErrorPrompt`)
- `GuiService.ErrorMessageChanged` (trích mã lỗi qua `GuiService:GetErrorCode()` hoặc regex nội dung thông báo)
- `TeleportService.TeleportInitFailed` (`Enum.TeleportResult`)

---

## 7. Cấu hình `config.json` & Bảng tham số chi tiết

Tạo file mẫu bằng `potato-rejoin init-config --output config.json` (tham khảo đầy đủ tại [`config.example.json`](config.example.json)):

### Khóa cấp cao nhất (`PotatoConfig`)
- `schema_version` (`int`, bắt buộc `1`): Phiên bản schema cấu hình.
- `tool_name` (`str`, mặc định `"Potato Rejoin"`): Tên hiển thị trên TUI và Web Dashboard.
- `backend_mode` (`str`): `"auto"`, `"root"`, `"shizuku"`, `"adb"`, `"termux_basic"`, hoặc `"mock"`.
- `adb_serial` (`str | null`): Serial thiết bị ADB (dùng khi `backend_mode = "adb"`).
- `rish_path` (`str | null`): Đường dẫn trực tiếp tới binary `rish` (nếu không nằm trong `PATH`).
- `poll_interval_sec` (`float`, mặc định `5.0`): Chu kỳ vòng lặp watchdog (giây).
- `launch_stagger_sec` (`float`, mặc định `5.0`, mẫu `6.0`): Khoảng giãn cách tối thiểu giữa các lần mở nhiều app Roblox (`SequentialLaunchScheduler`).
- `check_foreground` (`bool`, mặc định `true`): Kiểm tra `ResumedActivity` qua `dumpsys`.
- `startup_grace_sec` (`float`, mặc định `45.0`): Thời gian ân hạn sau mỗi lần khởi chạy để Roblox tải game và inject executor.
- `check_method` (`str`, mặc định `"hybrid"`): Phương pháp kiểm tra sống/chết tài khoản (`"hybrid"`, `"presence_process"`, `"heartbeat_process"`, `"screen_process"`).
- `package_prefixes` (`list[str]`, mặc định `["com.roblox"]`): Danh sách tiền tố gói Android dùng khi quét app Roblox/Clone (ví dụ `["com.roblox", "zam.delt"]`).
- `freeform_multi_window` (`bool`, mặc định `false`): Bật chế độ Freeform Multi-Window (`windowingMode=5` + `enable_freeform_support=1`) khi mở nhiều tab Roblox cùng lúc (`open-all-tabs` / Shouko `[5]` & `[10]`).
- `auto_rotate_cookie` (`bool`, mặc định `false`): Tự động xoay cookie dự phòng từ `backup_cookies_file` khi cookie chính bị HTTP `401` / Error `610`.
- `auto_guard` (`bool`, mặc định `false`): Bật lớp bảo vệ tự động tổng hợp (`apply_on_start` + kiểm tra màn hình khi chạy Shouko/Watchdog).
- `run_duration_minutes` (`int | null`, mặc định `null`): Giới hạn thời gian chạy Watchdog (phút); `null` hoặc `0` / `9999` khi nhập trong Shouko nghĩa là chạy liên tục 24/7.
- `enable_screen_check` (`bool`, mặc định `false`): Bật lớp kiểm tra dự phòng bằng ảnh chụp màn hình (`screencap`) thuần Python (`screen_detector.py`) khi app đang ở foreground và chưa có cảnh báo từ Lua/`logcat`.
- `screen_check_tap_reconnect` (`bool`, mặc định `false`): Khi phát hiện popup `Disconnected` qua `screen_detector`, thử chạm tọa độ nút `Reconnect` (`input tap`) trước khi ép `force-stop` & rejoin lại từ đầu.

### Danh sách tài khoản (`accounts[]` — `AccountProfile`)
- `id` (`str`, bắt buộc): Mã định danh duy nhất (chỉ gồm `A-Z`, `a-z`, `0-9`, `_`, `.`, `-`).
- `name` (`str`, bắt buộc): Tên hiển thị trên TUI / Dashboard / Discord.
- `package_name` (`str`): Gói Android đích — `"com.roblox.client"` (Global), `"com.roblox.client.vnggames"` (VNG), hoặc package clone.
- `enabled` (`bool`): Bật/tắt giám sát tài khoản này.
- `user_id` (`int | null`) & `username` (`str | null`): Dùng để gọi Presence API và đối chiếu heartbeat.
- `place_id` (`int`): ID trải nghiệm Roblox (bắt buộc `> 0` trừ khi `join_mode = "share_link"`, hoặc có thể tự trích từ URL trong `private_server_code`).
- `join_mode` (`str`):
  - `"public"`: Mở `roblox://experiences/start?placeId=<place_id>`
  - `"job_id"`: Mở thẳng server có `job_id` cụ thể (`gameInstanceId`)
  - `"private_server_link"`: Mở server VIP theo `private_server_code` — hỗ trợ nhập cả mã thô lẫn URL đầy đủ dạng `https://www.roblox.com/games/<place_id>?privateServerLinkCode=...` (tự chuẩn hóa khi load config)
  - `"share_link"`: Dùng `share_code` — hỗ trợ cả mã thô lẫn URL đầy đủ `https://www.roblox.com/share?code=...&type=Server` (tự chuẩn hóa code khi load config), giải mã qua `ShareLinkResolver` nếu có cookie, hoặc mở `roblox://navigation/share_links?code=...&type=Server`
  - `"auto_hop"`: Tự chọn server công khai tối ưu còn chỗ trống qua Games API (`GamesClient.get_public_servers`)
- `launch_data` (`str | null`): Chuỗi truyền vào `Player:GetJoinData()`, tự động kiểm tra tối đa **200 bytes UTF-8**.
- `executor_workspace` (`str | null`): Đường dẫn thư mục chứa `potato_heartbeat.json` (vd `"/storage/emulated/0/Delta/Workspace"`).
- `cookie_env_or_ref` (`str | null`): Khuyên dùng `"env:ROBLOX_COOKIE_1"` hoặc `"file:/path/to/cookie.txt"` (chỉ truyền vào Roblox API cục bộ / `inject-cookie`).
- `backup_cookies_file` (`str | null`): Đường dẫn tệp chứa danh sách `.ROBLOSECURITY` dự phòng (mỗi dòng 1 cookie). Khi cookie chính bị HTTP `401` (`CHECK_COOKIE_AUTH` / Error `610` hoặc `PresenceClient` 401), `WatchdogEngine` tự động xoay sang cookie sống tiếp theo qua `rotate_backup_cookie()`, ghi tệp `.cookie` quyền `0600`, lưu hash SHA-256 vào sidecar `<pool>.used` (`0600`, không bao giờ lưu cookie thô), cập nhật `config.json`, tùy chọn tiêm lại lên Root, ghi audit event `cookie_rotated` và gửi Discord webhook — chỉ halt khi hết toàn bộ pool dự phòng.
- `check_interval_sec` (`float`): Chu kỳ kiểm tra riêng của tài khoản.
- `heartbeat_timeout_sec` (`float`, mặc định `60.0`): Ngưỡng quá hạn heartbeat trước khi đánh dấu treo/crash.
- `require_heartbeat` (`bool`, mặc định `false`): Nếu `false`, tab đang chạy sẵn sẽ không bị kill nhầm khi chưa có file heartbeat (`missing`), nhưng vẫn tự rejoin khi heartbeat quá hạn (`stale`), mất kết nối hoặc treo CPU; đặt `true` nếu muốn ép buộc mọi tab phải có heartbeat Lua.
- `max_rejoins_per_hour` (`int`, mặc định `12`): Giới hạn Circuit Breaker trong 1 giờ tránh lặp vô hạn.

### `optimizer`, `server`, `webhook`, `discord_bot`
- `optimizer`: `apply_on_start`, `wm_size` (vd `"540x960"`), `wm_density` (vd `240`), `disable_animations`, `trim_caches`, `wake_lock`, `fflags_allowlist_safe`.
- `server`: `host` (mặc định `"127.0.0.1"`), `port` (mặc định `8787`), `auth_token` (`str | null` — bật xác thực Bearer cho `/api/control`, `/api/config/account`, và `/api/actions`).
- `webhook`: `enabled` (`bool`), `url` (Discord Webhook URL), `min_interval_sec` (cooldown chống spam), `mention_role_id` (`str | null`).
- `discord_bot`: Bot điều khiển từ xa thuần REST `urllib` (không cần `discord.py`/`websockets`, tự chạy nền cùng `WatchdogEngine` khi `enabled = true`):
  - `enabled` (`bool`, mặc định `false`): Bật/tắt bot Discord polling.
  - `bot_token_env_or_ref` (`str | null`): Khuyên dùng `"env:DISCORD_BOT_TOKEN"` hoặc `"file:/path/to/bot.token"` (hỗ trợ cả token thô nhưng luôn được ẩn khi xuất qua `/api/config`).
  - `channel_id` (`str | null`): ID kênh Discord mà bot theo dõi và phản hồi (bắt buộc khi `enabled = true`).
  - `allowed_user_ids` (`list[str]`): Danh sách Discord User ID được phép gửi lệnh (để trống = cho phép mọi user không phải bot trong kênh).
  - `poll_interval_sec` (`float`, mặc định `5.0`, tối thiểu `1.0`): Chu kỳ polling REST API.
  - `command_prefix` (`str`, mặc định `"!"`): Tiền tố lệnh — hỗ trợ `!help`, `!status`, `!rejoin <id_or_pkg>`, `!pause <id_or_pkg>`, `!resume <id_or_pkg>`, `!restore`, và `!screencap` (chụp ảnh màn hình thiết bị + phân tích `screen_detector` rồi upload PNG trực tiếp lên Discord).

---

## 8. Danh sách lệnh CLI (`potato-rejoin`) & Menu Termux (Shouko Mode `s` / `1..20` + Menu 11 mục)

Có thể gọi bằng `potato-rejoin ...`, `python -m potato_rejoin ...`, `python dist/potato-rejoin.pyz ...` hoặc các lệnh nhanh **`prj`**, **`potato`**, **`shouko`** (`$PREFIX/bin/` & `~/.bashrc`). Khi chạy **`potato-rejoin` không kèm đối số**, chương trình mở **Menu tương tác (`[s]` Shouko UI `[1..20]`, `12 / q` Cài Nhanh Kiểu Shop, `1..11, 0`)** tối ưu cho màn hình dọc Termux (`36..62` cột, hiện trạng thái Backend, cảnh báo nếu Magisk chưa cấp Root cho Termux, và số nick đang bật/tổng số nick). Tùy chọn toàn cục: `--version`, `-v` / `--verbose`, `--mock`.

TUI trạng thái khi chạy Watchdog tự động co giãn theo độ rộng terminal (`POTATO_TUI_WIDTH` hoặc `shutil.get_terminal_size`):
- **Desktop / Terminal rộng (`>= 85` cột):** Bảng chi tiết đầy đủ `ID / PACKAGE / STATE / PID / CPU / RAM / FPS / HB AGE / RJ` kèm chỉ số **`Host RAM: XX.XX%`** ở dòng tiêu đề.
- **Termux dọc / cửa sổ Freeform nhỏ (`< 85` cột):** Chuyển sang hộp trạng thái gọn kiểu Shouko (**`RAM: XX.XX%`**, khung **`+--- Status ---+`**, dòng **`| STATE pkg -> detail`** tự cắt gọn theo chiều ngang, không vỡ dòng).

| Lệnh | Mô tả & Cờ hỗ trợ |
| :--- | :--- |
| **`menu`** *(hoặc không đối số)* | Mở **Menu tương tác (`[s]` Shouko UI + `12 / q` + `1..11, 0`)** song ngữ Việt/Anh (`src/potato_rejoin/termux_menu.py`):<br>`s` **Giao diện Shouko Rejoin (`[1..20]`)** (tương thích 100% quy trình Shouko, không paywall/key),<br>`12` / `q` **Cài Nhanh Kiểu Shop** (`TK:MK:CK -> Game -> SVV -> Chạy!`: dán nhiều dòng `TK:MK:CK` / `TK\|MK\|CK` / cookie / `.txt` hoặc gõ `auto` trên Root, tự gán clone, tùy chọn tiêm cookie Root, chọn Public/Auto-Hop/SVV/Share/JobId, cấu hình `FPS_CAP`/`Black Screen`/`Custom Script`/`Screen Check`, deploy bridge & chạy ngay),<br>`1` Auto-Setup (hỗ trợ `public`/`job_id`/`private_server_link`/`share_link`/`auto_hop` + VIP/Share URL & trích xuất cookie Root), `2` Deploy Lua Bridge (`--black-screen`, `--script-url`), `3` Doctor & Scan Packages, `4` Run Watchdog + Web Dashboard (tự tạo `config.json` nếu thiếu và gợi ý `--mock` khi không có thiết bị Android), `5` Cookie Manager (`1..9`: Import `TK:MK:CK`/cookies, Check, Extract, Inject, Rotate, gán `cookie_env_or_ref`/`backup_cookies_file`, `7` Sync cookies Root, `8` Logout cookie Root, `9` Fix login cookie Root), `6` Optimizer, Allowlist FFlags & Screen-Check, `7` Generate iOS Shortcuts Links, `8` Account Manager, **Đổi Map/VIP hàng loạt** & `6` Setup Clone kiểu Shouko, `9` Test Rejoin / Resolve Link / Watchdog Settings / Shizuku Setup / Check Method / Freeform Multi-Window / Android ID / Package Prefix, `10` Cấu hình Discord Webhook & Bot 2 chiều, `11` Treo nền Termux 24/7, xem log, cài alias & wrapper **`prj` / `potato` / `shouko`** (`$PREFIX/bin/`) + `~/.shortcuts/PotatoRejoin.sh`, mở Web Dashboard, **Open all Roblox tabs**, `0` Exit:<br>`potato-rejoin` hoặc `potato-rejoin menu [--config config.json] [--mock] [--backend <mode>] [--adb-serial <serial>] [--rish-path <path>]` |
| **`shouko`** *(alias **`shk`**, hoặc lệnh **`shouko`**)* | Mở thẳng **Giao diện Shouko Rejoin `[1..20]`** (`[ Potato x Shouko ]`, không key/paywall) ngay trên Termux hoặc PC:<br>`potato-rejoin shouko [--config config.json] [--mock] [--backend <mode>] [--adb-serial <serial>] [--rish-path <path>]` |
| **`open-all-tabs`** | Mở tuần tự toàn bộ các tab Roblox/Clone đang bật trong `config.json` (tùy chọn `--freeform` ép Multi-Window `windowingMode=5`, hoặc `--no-freeform`):<br>`potato-rejoin open-all-tabs --config <path> [--freeform \| --no-freeform] [--stagger <sec>] [--mock] [--backend <mode>] [--adb-serial <serial>] [--rish-path <path>]` |
| **`logout-cookie`** | *(Chỉ Root với `/data/data`)* Đăng xuất sạch `.ROBLOSECURITY` khỏi WebView SQLite `Cookies` (tự sao lưu `.bak`, dọn `-wal`/`-shm`/`-journal`, xác minh đọc lại):<br>`potato-rejoin logout-cookie --package <pkg> [--db-path <path>] [--backend <mode>] [--mock] [--adb-serial <serial>] [--rish-path <path>]` |
| **`fix-cookie`** | *(Chỉ Root với `/data/data`)* Sửa lỗi đăng nhập / chuẩn hóa phân quyền, dọn WAL/SHM và tiêm lại hoặc xác minh `.ROBLOSECURITY` trong SQLite `Cookies`:<br>`potato-rejoin fix-cookie --package <pkg> [--cookie <val\|TK:MK:CK\|env:VAR\|file:PATH>] [--db-path <path>] [--verify] [--users-base-url <url>] [--backend <mode>] [--mock] [--adb-serial <serial>] [--rish-path <path>]` |
| **`set-android-id`** | Đọc (`--show`) hoặc đổi `settings_secure_android_id` (`android_id` 16 hex ngẫu nhiên hoặc `--id <hex16>`, hỗ trợ `--dry-run`):<br>`potato-rejoin set-android-id [--show] [--id <hex16>] [--dry-run] [--mock] [--backend <mode>] [--adb-serial <serial>] [--rish-path <path>]` |
| **`quick`** *(alias **`wizard`**)* | Mở thẳng **Cài Nhanh Kiểu Shop 3 bước** (`TK:MK:CK` / `TK\|MK\|CK` / cookie / `.txt` / `auto` Root -> Game & SVV -> `FPS_CAP` / `Black Screen` / `Custom Script URL` / `Screen Check` -> lưu `config.json` + `.cookies/*.cookie` `0600` + deploy Lua Bridge + chạy):<br>`potato-rejoin quick [--config config.json] [--backend <mode>] [--mock] [--adb-serial <serial>] [--rish-path <path>] [--users-base-url <url>] [--no-run]` |
| **`sync-cookies`** | *(Chỉ Root)* Tự động trích xuất `.ROBLOSECURITY` từ tất cả Roblox/Clone (`com.roblox*`, `zam.deltb..f`), kiểm tra qua `AuthClient` (tùy chọn `--no-verify`), ghi `.cookies/<pkg>.cookie` (`0600`) và cập nhật `config.json`:<br>`potato-rejoin sync-cookies [--config config.json] [--out-dir <dir>] [--users-base-url <url>] [--no-verify] [--backend <mode>] [--mock] [--adb-serial <serial>] [--rish-path <path>]` |
| **`run`** | Chạy vòng lặp Watchdog 5 pha + Responsive ANSI TUI (`Host RAM %`) + Web Dashboard + Discord Bot (nếu bật), hỗ trợ `--check-method` (`hybrid`, `presence_process`, `heartbeat_process`, `screen_process`) và `--open-browser`:<br>`potato-rejoin run --config <path> [--check-method <method>] [--mock] [--once] [--no-tui] [--no-dashboard] [--open-browser] [--backend <mode>] [--adb-serial <serial>] [--rish-path <path>]` |
| **`init-config`** | Tạo file cấu hình mẫu từ schema chuẩn:<br>`potato-rejoin init-config --output <path> [--force]` |
| **`add-account`** | Thêm mới hoặc cập nhật thông số 1 tài khoản trong `config.json` (tự tạo file mới nếu truyền `--create`):<br>`potato-rejoin add-account --config <path> [--create] --id <id> [--name <name>] [--package <pkg>] [--place-id <id>] [--join-mode <mode>] [--job-id <uuid>] [--private-server <code_or_url>] [--share-code <code_or_url>] [--launch-data <str>] [--executor-workspace <dir>] [--cookie-ref <ref>] [--backup-cookies-file <path>] [--disabled]` |
| **`resolve-link`** | Giải mã Roblox `/share` link URL hoặc share code qua `ShareLinkResolver` ra `place_id`, `link_code` và `roblox://` URI:<br>`potato-rejoin resolve-link --url <share_url_or_code> [--cookie <val\|env:VAR\|file:PATH>] [--api-base-url <url>] [--json]` |
| **`rotate-cookie`** | Xoay cookie cho 1 tài khoản từ pool dự phòng, xác thực qua `AuthClient`, ghi tệp `.cookie` (`0600`), cập nhật `config.json` và tùy chọn tiêm Root (`--inject`) mà không in cookie thô:<br>`potato-rejoin rotate-cookie --config <path> --account <id> [--pool-file <path>] [--out-file <path>] [--users-base-url <url>] [--inject] [--backend <mode>] [--adb-serial <serial>] [--rish-path <path>] [--dry-run]` |
| **`auto-setup`** | Quét gói Roblox (`Global`/`VNG`/Clone, hỗ trợ `--prefix` phân tách dấu phẩy như `com.roblox,zam.delt`) và thư mục Executor để tự tạo `config.json`:<br>`potato-rejoin auto-setup [--output config.json] [--prefix com.roblox,zam.delt] [--place-id 2753915549] [--join-mode public\|job_id\|private_server_link\|share_link\|auto_hop] [--url <vip_or_share_url>] [--backend auto\|root\|shizuku\|adb\|termux_basic\|mock] [--adb-serial <serial>] [--rish-path <path>] [--mock] [--extract-cookies] [--non-interactive] [--force]` |
| **`deploy-bridge`** | Tùy biến bảng `CONFIG` (`--fps-cap`, `--black-screen`, `--script-url`) và chép `lua/potato_bridge.luau` vào các thư mục `Autoexecute`:<br>`potato-rejoin deploy-bridge [--config config.json] [--target-dir <dir>] [--endpoint http://127.0.0.1:8787] [--fps-cap 0] [--black-screen] [--script-url <https_url>] [--both-ext] [--dry-run] [--backend auto\|root\|shizuku\|adb\|termux_basic\|mock] [--mock] [--adb-serial <serial>] [--rish-path <path>]` |
| **`doctor`** | Kiểm tra OS, kiến trúc, Termux F-Droid/Play Store, Root/Shizuku/ADB (cảnh báo khi `/sbin/su` hoặc `/debug_ramdisk/su` có sẵn nhưng Magisk chưa cấp quyền cho Termux) và quét gói Roblox Global/VNG/Clone:<br>`potato-rejoin doctor [--adb-serial <serial>] [--rish-path <path>]` |
| **`scan-packages`** | Liệt kê các gói `com.roblox*` và clone hỗ trợ `roblox://` (hỗ trợ `--prefix` dạng danh sách phân tách dấu phẩy và `--mock`):<br>`potato-rejoin scan-packages [--backend auto\|root\|shizuku\|adb\|termux_basic\|mock] [--mock] [--adb-serial <serial>] [--rish-path <path>] [--prefix com.roblox,zam.delt]` |
| **`test-rejoin`** | Kiểm thử tạo Deep Link URI và lệnh `am start` cho 1 tài khoản (hỗ trợ `--windowing-mode 5` cho Freeform):<br>`potato-rejoin test-rejoin --config <path> --account <id> [--windowing-mode <1..10>] [--dry-run] [--mock] [--backend <mode>] [--adb-serial <serial>] [--rish-path <path>]` |
| **`import-cookies`** | Nhập & xác thực hàng loạt `.ROBLOSECURITY` từ file text (hỗ trợ cookie thô, `.ROBLOSECURITY=`, **`TK:MK:CK`**, **`TK\|MK\|CK`**, **`TK:CK`**; bỏ qua `#`/dòng trống và **không bao giờ** lưu/in mật khẩu `MK` hay cookie gốc), ghi file riêng quyền `0600`, điền `user_id`/`username`/`cookie_env_or_ref` vào `config.json`:<br>`potato-rejoin import-cookies --file <cookies.txt> --config <config.json> [--out-dir <dir>] [--users-base-url <url>] [--place-id 2753915549] [--package com.roblox.client] [--dry-run]` |
| **`inject-cookie`** | Tiêm `.ROBLOSECURITY` plaintext vào WebView SQLite `Cookies` (chỉ Root với `/data/data`, có backup `.bak`, dọn `-wal`/`-shm` và kiểm tra đọc lại):<br>`potato-rejoin inject-cookie --package <pkg> --cookie <val\|env:VAR\|file:PATH> [--db-path <path>] [--backend <mode>] [--adb-serial <serial>] [--rish-path <path>]` |
| **`extract-cookie`** | Trích xuất `.ROBLOSECURITY` từ WebView SQLite `Cookies` (chỉ Root với `/data/data`, ẩn cookie trên stdout trừ khi truyền `--reveal`, lưu `--out-file` với `chmod 0600`):<br>`potato-rejoin extract-cookie --package <pkg> [--db-path <path>] [--out-file <path>] [--reveal] [--backend <mode>] [--adb-serial <serial>] [--rish-path <path>]` |
| **`check-cookies`** | Kiểm tra định dạng và xác thực trực tiếp từng `.ROBLOSECURITY` trong `config.json` qua `AuthClient` (không bao giờ in cookie gốc ra màn hình):<br>`potato-rejoin check-cookies --config <path> [--users-base-url <url>]` |
| **`ios-link`** | Tạo bộ link mở game sẵn sàng cho **Apple Shortcuts / iOS** (`direct_uri`, `legacy_uri`, `web_url`, và `universal_link` dạng `https://ro.blox.com/Ebh5?af_dp=...&af_web_dp=...`):<br>`potato-rejoin ios-link [--config <path> --account <id>] \| [--place-id <id>] [--job-id <uuid>] [--private-server <code_or_url>] [--share-code <code_or_url>] [--launch-data <str>] [--json]` |
| **`optimize`** | Áp dụng tối ưu màn hình `wm`, tắt animation, `trim-caches`, `wake-lock` và FFlags an toàn theo allowlist:<br>`potato-rejoin optimize --config <path> [--mock] [--backend <mode>] [--adb-serial <serial>] [--rish-path <path>]` |
| **`restore-display`** | Khôi phục `wm size reset`, `wm density reset`, animation mặc định và nhả `termux-wake-lock`:<br>`potato-rejoin restore-display [--config <path>] [--mock] [--backend <mode>] [--adb-serial <serial>] [--rish-path <path>]` |
| **`screen-check`** | Phân tích ảnh PNG hoặc chụp trực tiếp `screencap` để chẩn đoán popup `Disconnected` / đứng màn hình:<br>`potato-rejoin screen-check [--png-file <path>] [--backend auto\|root\|shizuku\|adb\|termux_basic\|mock] [--mock] [--adb-serial <serial>] [--rish-path <path>]` |

> Chế độ chạy thử không cần điện thoại Android:
> ```bash
> potato-rejoin init-config --output config.json
> potato-rejoin run --config config.json --mock --once --no-tui
> ```

### Giao diện Shouko Mode (`[1..20]`) — `shouko` / `prj shouko` / Menu `[s]`

Giao diện Shouko UI sạch hoàn toàn (không key/paywall), hiện thông tin `Backend`, `Root`, `Detected package prefix`, `Config` và số `Accounts` cùng 20 tính năng quen thuộc:

- `[1]` **Start Auto Rejoin**: Nhập thời lượng chạy theo phút (`0` / `9999` / `Enter` = chạy liên tục 24/7), lưu `run_duration_minutes` và khởi chạy `WatchdogEngine`.
- `[2]` **Setup Clone Tabs**: Quét package theo `package_prefixes`, chọn từng package (`[1]`, `[2]`, ..., `0` để dừng) và nhập **Game / PlaceId / Server VIP / Share Link / JobId riêng cho từng tab**, giữ nguyên cookie hiện có và lưu `config.json`.
- `[3]` **Shop Quick Setup**: Chạy trình cài nhanh `TK:MK:CK -> Game -> SVV -> Deploy & Run`.
- `[4]` **Deploy Lua Bridge**: Cấu hình `FPS_CAP`, `BLACK_SCREEN`, `CUSTOM_SCRIPT_URL` và deploy ra Executor Autoexecute.
- `[5]` **Freeform Multi-Window & Optimize**: Bật/tắt `freeform_multi_window` (`settings put global enable_freeform_support 1` + `force_resizable_activities 1`), tối ưu animation, Allowlist FFlags và Screen-Check.
- `[6]` **Doctor & Scan Packages**: Kiểm tra hệ thống, Termux/Root/Shizuku và quét gói Roblox/Clone.
- `[7]` **Set up webhook**: Cấu hình Discord Webhook & Discord Bot 2 chiều.
- `[8]` **Login via cookie**: Dán nhiều dòng `TK:MK:CK` / cookie / `.txt`, chọn package mục tiêu (`[1]..`, `0` dừng), lưu `.cookie` `0600` và tiêm WebView SQLite trên Root.
- `[9]` **Select account check method**: Chọn phương pháp kiểm tra liveness (`1=hybrid`, `2=presence_process`, `3=heartbeat_process`, `4=screen_process`).
- `[10]` **Open all roblox tabs**: Khởi chạy tuần tự toàn bộ clone đang bật (hỗ trợ Freeform `--windowingMode 5`).
- `[11]` **Toggle auto-change account**: Bật/tắt `auto_rotate_cookie` và chọn tệp `backup_cookies_file` cho các tài khoản.
- `[12]` **Delay tool settings**: Chỉnh `poll_interval_sec`, `launch_stagger_sec`, `startup_grace_sec`, `presence_check_interval_sec`, `rejoin_cooldown_sec`, `max_rejoins_per_hour`.
- `[13]` **Logout roblox**: *(Root)* Chọn package (`[1]..`, `0` dừng) để đăng xuất sạch cookie trong SQLite `Cookies`.
- `[14]` **Auto-set Android ID**: Xem `android_id` hiện tại hoặc gán `android_id` 16-hex ngẫu nhiên / tùy chỉnh (`set_android_id`).
- `[15]` **Fix login cookie**: *(Root)* Chọn package (`[1]..`, `0` dừng) để sửa phân quyền, xóa WAL/SHM và nạp/kiểm tra lại `.ROBLOSECURITY`.
- `[16]` **Export cookie from package**: *(Root)* Đồng bộ cookie từ các app Clone và tùy chọn xuất file `.txt` quyền `0600` (ẩn cookie khỏi màn hình stdout).
- `[17]` **Edit package prefix**: Chỉnh danh sách tiền tố gói (`cfg.package_prefixes`, vd `com.roblox,zam.delt`) và quét thử ngay lập tức.
- `[18]` **Turn on auto guard**: Bật/tắt đồng bộ `auto_guard`, `apply_on_start`, `enable_screen_check`, `screen_check_tap_reconnect`.
- `[19]` **Config tool**: Truy cập nhanh Account Manager, Batch VIP/Map, treo nền 24/7 & log, iOS Links, Web Dashboard.
- `[20]` / `[0]` **Exit**: Quay lại hoặc thoát.

### Chi tiết Menu tương tác (`[s]` Shouko UI + `12 / q` Cài Nhanh + 11 mục) trên Termux & Standalone `.pyz`

1. **Cài Nhanh Kiểu Shop (`Menu 12` / `q` hoặc `potato-rejoin quick`):**
   - **Bước 1 (Tài khoản `TK:MK:CK` / `auto` Root):** Dán 1 hoặc nhiều dòng `TK:MK:CK`, `TK|MK|CK`, `TK:CK`, `.ROBLOSECURITY=...`, cookie thô, đường dẫn file `.txt`, hoặc gõ `auto` trên máy Root để trích xuất trực tiếp từ các app Clone (`sync_cookies_from_device_clones`). Tool xác thực cookie (tự fallback offline cho cookie đúng định dạng), lưu file riêng `.cookies/*.cookie` (`chmod 0600`), **loại bỏ hoàn toàn mật khẩu `MK`**, gán tuần tự lên các gói Roblox/Clone (`zam.deltb..f`, `com.roblox*`), và trên Root cho phép tiêm thẳng vào SQLite WebView.
   - **Bước 2 (Game & SVV):** Chọn `[1] Public`, `[2] Auto-Hop`, `[3] Server VIP / SVV` (Link VIP hoặc `linkCode`), `[4] Share Link`, hoặc `[5] Specific JobId` và áp dụng đồng loạt cho toàn bộ tài khoản.
   - **Bước 3 (Farm & Deploy):** Cấu hình `FPS_CAP`, **Black Screen** (`BLACK_SCREEN`, tắt 3D rendering giảm nóng máy), **Custom Script URL** (`CUSTOM_SCRIPT_URL`, chạy `loadstring` 1 lần sau khi vào game), `Enable Screen Check?`, lưu `config.json`, tự deploy bridge (`.luau` + `.lua`) vào Autoexecute và hỏi khởi chạy Watchdog ngay.
2. **Header trạng thái & độ rộng tự co giãn (`36..62` cột):** Mọi bảng chọn tự căn theo độ rộng terminal Termux (`get_responsive_menu_width`) để không bị vỡ dòng trên màn hình điện thoại; đầu menu hiển thị phiên bản, backend đang chọn (`mock`, `root`, `shizuku`, `adb`, `termux_basic`), cảnh báo nếu Magisk chưa cấp Root cho Termux (`/sbin/su` hoặc `/debug_ramdisk/su` tồn tại nhưng `uid != 0`), và số tài khoản đang bật (`found, enabled/total active` hoặc `missing`).
3. **Đổi Map / VIP / Share Link hàng loạt (`Menu 8 -> 3`) & Quản lý Tài khoản (`Menu 8`):** Liệt kê nick (`8 -> 1`), thêm/sửa đầy đủ 1 nick (`8 -> 2`), **cập nhật đồng loạt** `PlaceId`, `VIP Link`, `Share Link` hoặc `JobId` cho toàn bộ nick đang bật hoặc tất cả nick (`8 -> 3`), bật/tắt từng nick (`8 -> 4`), xóa nick (`8 -> 5`) và `8 -> 6` Setup Clone kiểu Shouko (`1, 2, 0 -> Game/SVV`) với kiểm tra `validate_config` + ghi atomic ra `config.json`.
4. **Cấu hình Optimizer, Watchdog & Discord ngay trong Terminal (`Menu 5`, `6`, `9`, `10`):**
   - `Menu 5 -> 7..9`: `7` Sync cookies từ app Clone Root, `8` Logout cookie khỏi package (Root), `9` Fix login cookie cho package (Root).
   - `Menu 6 -> 3`: Chỉnh trực tiếp `wm_size`, `wm_density`, `disable_animations`, `trim_caches`, `wake_lock`, FFlags an toàn theo allowlist (`FFLAG_PRESETS` hoặc custom), `enable_screen_check`, `screen_check_tap_reconnect`, và tùy chọn deploy nhanh Lua Bridge kèm `Black Screen` / `Custom Script URL`.
   - `Menu 9 -> 1..10`: Chạy `test-rejoin`, `resolve-link`, `scan-packages`, `screen-check`, sửa `backend_mode`/`poll_interval_sec`/`launch_stagger_sec`/`startup_grace_sec`/`server`, cài Shizuku (`rish` + `rish_shizuku.dex` `0755`/`0400`), chọn `check_method`, bật/tắt **Freeform Multi-Window**, đổi **Android ID**, và chỉnh **Package Prefix**.
   - `Menu 10 -> 1..4`: Xem cấu hình Discord Webhook & Bot 2 chiều (luôn che token/URL secret), bật/tắt và chỉnh tham số Webhook/Bot, gửi thông báo test ngay trong menu.
5. **Treo nền Termux 24/7, Termux:Boot, Xem Log & Phím tắt Termux:Widget (`Menu 11`):**
   - `11 -> 1`: Gọi `scripts/start_potato.sh` (hoặc tự động chuyển sang vòng lặp wake-lock + log rotation Python tích hợp sẵn khi chạy từ `dist/potato-rejoin.pyz`).
   - `11 -> 2`: Xem nhanh 30 dòng log cuối tại `~/.potato_rejoin/logs/potato_rejoin.log`.
   - `11 -> 3` *(hoặc `bash scripts/install_termux.sh --install-shortcut` / trình cài LAN `serve_termux.py` / `setup.sh`)*: Cài wrapper thực thi **`prj`**, **`potato`** và **`shouko`** vào `$PREFIX/bin/` (chạy ngay không cần reload shell), thêm alias vào `~/.bashrc` (idempotent) và tạo `~/.shortcuts/PotatoRejoin.sh` (`chmod 755`, LF) để mở thẳng Potato Rejoin chỉ bằng 1 chạm từ Widget **Termux:Widget** ngoài màn hình chính Android.
   - `11 -> 4`: Mở URL Web Dashboard (`http://127.0.0.1:8787`) qua `termux-open-url` trên Termux hoặc trình duyệt mặc định trên PC.
   - `11 -> 5`: Mở đồng thời tất cả các tab Roblox đang bật (`Open all Roblox tabs`, hỗ trợ Freeform).
   - `11 -> 6` *(hoặc `potato-rejoin install-boot --config ~/config.json`)*: Tạo script `~/.termux/boot/potato_rejoin.sh` (`chmod 700`, chuẩn LF, hỗ trợ cả Root `su -c` lẫn Non-Root) để tự chạy Potato Rejoin khi điện thoại hoặc Cloud Phone khởi động lại qua **Termux:Boot**.

---

## 9. Web Dashboard (`http://127.0.0.1:8787`) & REST API

Khi chạy `potato-rejoin run --config config.json` (không truyền `--no-dashboard`), máy chủ `ThreadingHTTPServer` mặc định mở tại **`http://127.0.0.1:8787`**, tích hợp sẵn:
- **Live Device Screen Preview:** Nút `Capture Screen` (và tùy chọn tự chụp mỗi 5s) tải ảnh PNG từ `/api/screencap` kèm badge chẩn đoán từ `/api/screencap/analyze` (`HEALTHY`, `DISCONNECT MODAL`, `BLACK / BLANK`, `FROZEN`).
- **Quick Actions Bar:** Nút chạy nhanh `Scan Packages`, `Check Cookies`, `Deploy Bridge` qua `/api/actions` và hiển thị kết quả JSON ngay trên trang.
- **Interactive Account Editor:** Form **Add / Edit / Delete Account** ngay trên trình duyệt, tự đồng bộ nóng với `WatchdogEngine` và ghi atomic ra file `config.json` (giữ nguyên cookie cũ khi trường cookie đang bị ẩn).

| Endpoint | Phương thức | Chức năng |
| :--- | :--- | :--- |
| `/` | `GET` | Giao diện **Web Dashboard** dark-mode song ngữ Việt/Anh, tự động cập nhật mỗi 2 giây qua `/api/status`, có **Live Screen Preview**, **Quick Actions**, **Account Editor** (Thêm/Sửa/Xóa), nút Pause / Resume / Rejoin Now / Restore Display và ô nhập Bearer Token |
| `/api/status` | `GET` | Trả về JSON snapshot trực tiếp gồm `uptime_sec`, `backend_mode`, `summary`, `accounts[]` (PID, CPU%, RAM PSS, FPS, heartbeat age, số lần rejoin, lỗi gần nhất) và `events[]` |
| `/api/screencap` | `GET` | Trả về ảnh `image/png` chụp trực tiếp từ thiết bị kèm header `X-Potato-Modal-Detected` và `X-Potato-Black` |
| `/api/screencap/analyze` | `GET` | Chạy `analyze_roblox_screen()` trên ảnh chụp mới nhất và trả về JSON (`modal_detected`, `black_or_blank`, `frozen_frame`, `confidence`, `suggested_tap_xy`, `reason`) |
| `/api/config` | `GET` | Trả về JSON cấu hình đang chạy đã che toàn bộ secret (`server.auth_token`, phần token của `webhook.url`, `discord_bot.bot_token_env_or_ref` thô, và `.ROBLOSECURITY` thô) |
| `/api/config/account` | `POST` | *(Yêu cầu Bearer Token nếu đặt `auth_token`)* Thêm mới hoặc cập nhật tài khoản trong `WatchdogEngine` (hot-reload + lưu atomic ra `config.json` nếu chạy qua `run --config`) |
| `/api/config/account` / `/api/config/account/delete` | `DELETE` / `POST` | *(Yêu cầu Bearer Token nếu đặt `auth_token`)* Xóa tài khoản theo `?id=<account_id>` hoặc body JSON và lưu lại `config.json` |
| `/api/actions` | `POST` | *(Yêu cầu Bearer Token nếu đặt `auth_token`)* Thực thi thao tác nhanh từ Dashboard: `{"action": "scan_packages" \| "check_cookies" \| "deploy_bridge"}` |
| `/api/heartbeat` | `POST` | Nhận JSON heartbeat từ `lua/potato_bridge.luau` (`accountId`, `packageName`/`packageHint`, `username`, `userId`, `placeId`, `jobId`, `fps`, `ts`/`timestamp`) |
| `/api/event` | `POST` | Nhận sự kiện lỗi tức thì từ Lua (`errorCode`, `message`, `source`, `teleportResult`, `username`, `userId`, `placeId`, `jobId`, `ts`) |
| `/api/control` | `POST` | Đưa lệnh điều khiển vào hàng đợi `WatchdogEngine`: `{"action": "pause" \| "resume" \| "rejoin_now" \| "restore_display", "account_id": "..."}` (kiểm tra header `Authorization: Bearer <auth_token>` nếu `server.auth_token` được cấu hình) |

---

## 10. Xử lý mã lỗi Roblox & Tối ưu farm (`optimizer`)

### Chính sách xử lý mã lỗi tiêu biểu (`error_policy.py`)
- **Mạng / Mất kết nối (`260`, `261`, `262`, `266`, `271`, `277`, `279`, `285`):** Force-stop (nếu có quyền) và tự động rejoin lại sau khoảng chờ ngắn / exponential backoff.
- **AFK Timeout (`278`):** Rejoin ngay và khuyến nghị bật `ENABLE_ANTI_AFK = true` trong `lua/potato_bridge.luau`.
- **Trùng đăng nhập (`264`, `273`):** Trì hoãn an toàn (cooldown dài) + cảnh báo để tránh 2 thiết bị đá nhau liên tục.
- **Anti-tamper / Client bất thường (`268`, `272`):** Force-stop, dọn cache (`clean_package_cache`: trên Root chỉ xóa `/data/data/<pkg>/cache/*` & `code_cache/*` giữ nguyên `app_webview`/`shared_prefs`; Shizuku/ADB fallback `pm trim-caches`) và chờ cooldown dài trước khi mở lại.
- **Server đóng / Đầy / Sập (`274`, `275`, `517`, `771`, `772`):** Xóa `job_id` cũ và chuyển sang Server Hop (`JobId` mới còn chỗ).
- **Quá tải Roblox (`529`):** Áp dụng Exponential Backoff dài.
- **Lỗi xác thực (`610`):** Kiểm tra `.ROBLOSECURITY` qua `users.roblox.com/v1/users/authenticated` trước khi mở lại.
- **Lỗi Private Server / Bị hạn chế (`523`, `524`, `770`, `773`) & Phiên bản APK cũ (`280`):** Dừng vòng lặp auto-rejoin cho tài khoản đó (`halt_account = true`) và gửi cảnh báo qua Dashboard / Discord Webhook để tránh loop vô ích.

### Lưu ý quan trọng về Fast Flags (`FFlags`)
Từ khi Roblox áp dụng **Fast Flag Allowlist** ([DevForum #3966569](https://devforum.roblox.com/t/allowlist-for-local-client-configuration-via-fast-flags/3966569)), các cờ ngoài allowlist như **`DFIntTaskSchedulerTargetFps`** bị client bỏ qua trong `ClientAppSettings.json` (và ép cờ ngoài bộ nhớ có thể kích hoạt anti-tamper). Do đó `optimizer.py` chỉ giữ lại các cờ an toàn trong allowlist (`DFIntTextureQualityOverride`, `FFlagDebugSkyGray`, `FFlagDebugGraphicsPreferOpenGL`, `FFlagDebugGraphicsPreferVulkan`, `DFIntCSGLevelOfDetailSwitchingDistance`). Khi cần giới hạn FPS để giảm nóng máy trên điện thoại/Cloud Phone, hãy đặt `FPS_CAP = 15` hoặc `30` trực tiếp trong `lua/potato_bridge.luau` (gọi `setfpscap`).

---

## 11. Lưu ý bảo mật

1. **Giữ `.ROBLOSECURITY` và Bot Token hoàn toàn cục bộ:** Luôn dùng `"env:ROBLOX_COOKIE_1"` / `"file:/path/to/cookie"` (hoặc `import-cookies` ghi file `0600`) và `"env:DISCORD_BOT_TOKEN"` trong `config.json` thay vì dán secret thô vào file cấu hình; không chia sẻ file config hoặc file SQLite `Cookies`. Do Roblox áp dụng **Account Session Protection**, hạn chế copy cookie từ IP/máy khác sang để tránh lỗi `401 Unauthorized` hoặc mất phiên.
2. **Bảo vệ quyền Root với cookie (`import-cookies`, `inject-cookie`, `extract-cookie`, `check-cookies`):** Truy cập `/data/data/<pkg>/app_webview/Default/.../Cookies` **chỉ chạy trên `RootBackend` (`su`)**. `inject-cookie` luôn tự tạo bản sao lưu `.bak`, dọn `-wal`/`-shm` và xác minh đọc lại; `extract-cookie` ẩn cookie trên stdout (trừ khi truyền `--reveal`) và ghi `--out-file` với quyền `0600`; `import-cookies` & `check-cookies` kiểm tra cookie sống/chết qua API mà không bao giờ in giá trị cookie thô. Không bao giờ cấp quyền `su` cho script đóng mã bên thứ ba.
3. **Không dùng loader đóng mã hay nguồn lạ trên Internet:** Không chạy script obfuscated hay tải từ repo lạ ngoài Internet. Khi cài qua mạng, chỉ dùng [`setup.sh`](setup.sh) từ **chính repository GitHub Public của bạn** (chứa `dist/potato-rejoin.pyz` do chính bạn build bằng `python scripts/build_zipapp.py`), hoặc dùng `scripts/install_termux.sh` cục bộ / `scripts/serve_termux.py` trong Wi-Fi LAN gia đình (tự xóa mọi secret inline trước khi phục vụ `/config.json`).
4. **Giới hạn mạng Dashboard & Bot:** Giữ `server.host = "127.0.0.1"` khi chạy cục bộ. Nếu mở `server.host = "0.0.0.0"` để xem trong mạng LAN, bắt buộc cấu hình `server.auth_token` mạnh để khóa mọi thao tác `POST /api/control`, `POST/DELETE /api/config/account`, và `POST /api/actions`; với `discord_bot`, nên điền danh sách `allowed_user_ids` để giới hạn người được điều khiển từ xa.
