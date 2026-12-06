#!/usr/bin/env bash
# Potato Rejoin - Universal Termux Bootstrapper (Any PC / Cloud Phone / Root & Non-Root)
#
# Quick 1-line install from any GitHub repo (supports BOTH sourced and subshell execution):
#   . <(curl -fsSL https://raw.githubusercontent.com/<USER>/<REPO>/refs/heads/main/setup.sh)
#   curl -fsSL https://raw.githubusercontent.com/<USER>/<REPO>/refs/heads/main/setup.sh -o ~/setup.sh && bash ~/setup.sh
#
# Optional configuration before uploading to GitHub (or pass via env / CLI flags):
POTATO_GITHUB_REPO="${POTATO_GITHUB_REPO:-phanduyloi03092009/potato-rejoin}"
POTATO_GITHUB_BRANCH="${POTATO_GITHUB_BRANCH:-main}"
POTATO_RAW_BASE="${POTATO_RAW_BASE:-}"

_potato_rejoin_remote_setup() {
    local termux_prefix="${PREFIX:-/data/data/com.termux/files/usr}"
    local raw_base="${POTATO_RAW_BASE:-}"
    local github_repo="${POTATO_GITHUB_REPO:-}"
    local github_branch="${POTATO_GITHUB_BRANCH:-main}"
    local local_pyz=""
    local download_dir_override="${POTATO_DOWNLOAD_DIR:-}"
    local skip_pkg=0
    local skip_storage=0
    local no_launch=0
    local launch_shouko=0

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --raw-base)
                if [ "$#" -lt 2 ]; then
                    printf '[ERROR] Missing URL after --raw-base\n' >&2
                    return 1
                fi
                raw_base="$2"
                shift 2
                ;;
            --repo)
                if [ "$#" -lt 2 ]; then
                    printf '[ERROR] Missing USER/REPO after --repo\n' >&2
                    return 1
                fi
                github_repo="$2"
                shift 2
                ;;
            --branch)
                if [ "$#" -lt 2 ]; then
                    printf '[ERROR] Missing branch after --branch\n' >&2
                    return 1
                fi
                github_branch="$2"
                shift 2
                ;;
            --local-pyz)
                if [ "$#" -lt 2 ]; then
                    printf '[ERROR] Missing path after --local-pyz\n' >&2
                    return 1
                fi
                local_pyz="$2"
                shift 2
                ;;
            --download-dir)
                if [ "$#" -lt 2 ]; then
                    printf '[ERROR] Missing directory after --download-dir\n' >&2
                    return 1
                fi
                download_dir_override="$2"
                shift 2
                ;;
            --skip-pkg)
                skip_pkg=1
                shift
                ;;
            --skip-storage)
                skip_storage=1
                shift
                ;;
            --no-launch)
                no_launch=1
                shift
                ;;
            --shouko)
                launch_shouko=1
                shift
                ;;
            -h|--help)
                cat <<'EOF'
Potato Rejoin - Universal Remote Setup for Android Termux

Usage:
  . <(curl -fsSL https://raw.githubusercontent.com/<USER>/<REPO>/refs/heads/main/setup.sh)
  bash setup.sh [OPTIONS]

Options:
  --repo <USER/REPO>     GitHub owner/repo hosting dist/potato-rejoin.pyz
  --branch <BRANCH>      GitHub branch name (default: main)
  --raw-base <URL>       Explicit base URL (GitHub raw URL or LAN http://<IP>:8090)
  --local-pyz <PATH>     Install offline from a local potato-rejoin.pyz file
  --download-dir <DIR>   Override Android Download directory (default: /sdcard/Download)
  --skip-pkg             Skip pkg/apt-get package installation
  --skip-storage         Skip termux-setup-storage
  --no-launch            Install everything without launching the interactive menu
  --shouko               Launch directly into Shouko UI [1..20]
  -h, --help             Show this help message
EOF
                return 0
                ;;
            *)
                printf '[WARN] Ignoring unknown option: %s\n' "$1" >&2
                shift
                ;;
        esac
    done

    export TERMUX_PKG_NO_MIRROR_SELECT=1
    export DEBIAN_FRONTEND=noninteractive
    export TERM="${TERM:-xterm-256color}"

    printf '=== Potato Rejoin - Universal Termux Setup ===\n'

    # 1. Detect Termux & reject broken Google Play Store builds
    local is_termux=0
    case "$termux_prefix" in
        *com.termux*) is_termux=1 ;;
    esac
    if [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux/files/usr" ]; then
        is_termux=1
    fi
    if [ "$is_termux" -eq 1 ]; then
        local apk_release="${TERMUX_APP__APK_RELEASE:-${TERMUX_APK_RELEASE:-unknown}}"
        case "$apk_release" in
            *GOOGLE_PLAY*)
                printf '[ERROR] Termux ban Google Play da loi thoi va hong kho pkg/pip!\n' >&2
                printf '        Hay go va cai Termux tu F-Droid hoac GitHub Releases (termux/termux-app).\n' >&2
                return 1
                ;;
        esac
    fi

    # 2. Switch broken mirror.rinarin.dev -> packages-cf.termux.dev automatically
    local sources_file="${termux_prefix}/etc/apt/sources.list"
    if [ -f "$sources_file" ] && grep -qi 'rinarin\.dev' "$sources_file" 2>/dev/null; then
        printf '[STEP] Switching sources.list away from mirror.rinarin.dev -> packages-cf.termux.dev...\n'
        local tmp_src="${sources_file}.tmp.$$"
        sed 's|https://[^[:space:]]*rinarin\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g; s|http://[^[:space:]]*rinarin\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g' "$sources_file" > "$tmp_src"
        mv -f "$tmp_src" "$sources_file"
    fi

    if [ -d "${termux_prefix}/etc/apt/sources.list.d" ]; then
        local listf=""
        for listf in "${termux_prefix}/etc/apt/sources.list.d"/*.list; do
            [ -f "$listf" ] || continue
            if grep -qi 'rinarin\.dev' "$listf" 2>/dev/null; then
                printf '[STEP] Switching %s away from mirror.rinarin.dev...\n' "$listf"
                local tmp_list="${listf}.tmp.$$"
                sed 's|https://[^[:space:]]*rinarin\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g; s|http://[^[:space:]]*rinarin\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g' "$listf" > "$tmp_list"
                mv -f "$tmp_list" "$listf"
            fi
        done
    fi

    local chosen_mirrors="${termux_prefix}/etc/termux/chosen_mirrors"
    if [ -L "$chosen_mirrors" ] || [ -e "$chosen_mirrors" ]; then
        local mirror_target=""
        mirror_target="$(readlink "$chosen_mirrors" 2>/dev/null || true)"
        if printf '%s' "$mirror_target" | grep -qi 'rinarin' || grep -qi 'rinarin' "$chosen_mirrors" 2>/dev/null; then
            printf '[STEP] Switching chosen_mirrors away from mirror.rinarin.dev...\n'
            local cf_mirror=""
            if [ -d "${termux_prefix}/etc/termux/mirrors" ]; then
                cf_mirror="$(find "${termux_prefix}/etc/termux/mirrors" -name '*packages-cf.termux.dev*' 2>/dev/null | head -n 1 || true)"
            fi
            local default_mirror="${termux_prefix}/etc/termux/mirrors/default"
            if [ -n "$cf_mirror" ] && [ -e "$cf_mirror" ]; then
                ln -sf "$cf_mirror" "$chosen_mirrors"
            elif [ -e "$default_mirror" ]; then
                ln -sf "$default_mirror" "$chosen_mirrors"
            else
                rm -f "$chosen_mirrors"
                printf 'https://packages-cf.termux.dev/apt/termux-main\n' > "$chosen_mirrors"
            fi
        fi
    fi

    # 3. Install python, curl, and openssl (plus tsu on Root) when pkg/apt-get is available
    if [ "$skip_pkg" -eq 0 ] && [ "$is_termux" -eq 1 ]; then
        if command -v pkg >/dev/null 2>&1; then
            printf '[STEP] Updating Termux packages and installing python + curl + openssl...\n'
            if ! (TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg update -y </dev/null && TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python curl openssl </dev/null); then
                if command -v apt-get >/dev/null 2>&1; then
                    printf '[WARN] pkg failed; falling back to apt-get...\n'
                    apt-get update -y </dev/null || true
                    apt-get install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python curl openssl </dev/null || true
                fi
            fi
        elif command -v apt-get >/dev/null 2>&1; then
            printf '[STEP] Installing python, curl, and openssl via apt-get...\n'
            apt-get update -y </dev/null || true
            apt-get install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python curl openssl </dev/null || true
        fi
    fi

    local python_bin=""
    if [ -x "${termux_prefix}/bin/python" ]; then
        python_bin="${termux_prefix}/bin/python"
    elif [ -x "${termux_prefix}/bin/python3" ]; then
        python_bin="${termux_prefix}/bin/python3"
    elif command -v python3 >/dev/null 2>&1; then
        python_bin="$(command -v python3)"
    elif command -v python >/dev/null 2>&1; then
        python_bin="$(command -v python)"
    else
        printf '[ERROR] Python interpreter not found after installation.\n' >&2
        return 1
    fi

    if ! "$python_bin" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
        printf '[ERROR] Potato Rejoin requires Python 3.10+ (found %s).\n' "$("$python_bin" --version 2>&1 || true)" >&2
        return 1
    fi

    # 4. Request Android storage permission if ~/storage/shared is missing
    if [ "$skip_storage" -eq 0 ] && [ ! -d "$HOME/storage/shared" ] && command -v termux-setup-storage >/dev/null 2>&1; then
        printf '[STEP] Running termux-setup-storage (bam Allow/Cho phep neu Android hoi)...\n'
        termux-setup-storage || true
    fi

    # 5. Locate local potato-rejoin.pyz or download from configured GitHub raw / LAN server
    if [ -z "$local_pyz" ] && [ -n "${BASH_SOURCE[0]:-}" ]; then
        case "${BASH_SOURCE[0]}" in
            /dev/fd/*|/proc/*)
                ;;
            *)
                if [ -f "${BASH_SOURCE[0]}" ]; then
                    local script_dir=""
                    script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
                    if [ -n "$script_dir" ] && [ -f "${script_dir}/dist/potato-rejoin.pyz" ]; then
                        local_pyz="${script_dir}/dist/potato-rejoin.pyz"
                    fi
                fi
                ;;
        esac
    fi

    local pyz_target="$HOME/potato-rejoin.pyz"
    local pyz_tmp="$HOME/.potato-rejoin.pyz.tmp.$$"

    if [ -n "$local_pyz" ]; then
        if [ ! -f "$local_pyz" ]; then
            printf '[ERROR] Local .pyz not found: %s\n' "$local_pyz" >&2
            return 1
        fi
        printf '[STEP] Installing local %s -> %s...\n' "$local_pyz" "$pyz_target"
        cp -f "$local_pyz" "$pyz_tmp"
    else
        raw_base="${raw_base%/}"
        if [ -z "$raw_base" ] && [ -n "$github_repo" ]; then
            case "$github_repo" in
                *"<"*|*">"*|"USER/REPO"|"YOUR_USER/YOUR_REPO")
                    raw_base=""
                    ;;
                *)
                    raw_base="https://raw.githubusercontent.com/${github_repo}/refs/heads/${github_branch}"
                    ;;
            esac
        fi

        if [ -z "$raw_base" ]; then
            printf '[ERROR] Chua cau hinh repo GitHub (POTATO_GITHUB_REPO) va khong co --local-pyz.\n' >&2
            printf '        1) Mo file setup.sh dien POTATO_GITHUB_REPO="TEN_GITHUB/TEN_REPO" roi up len GitHub.\n' >&2
            printf '        2) Hoac chay kem bien moi truong:\n' >&2
            printf '           POTATO_GITHUB_REPO="USER/REPO" . <(curl -fsSL https://raw.githubusercontent.com/USER/REPO/refs/heads/main/setup.sh)\n' >&2
            printf '        3) Hoac tro toi server LAN PC: bash setup.sh --raw-base http://<LAN_IP>:8090\n' >&2
            return 1
        fi

        case "$raw_base" in
            http://*|https://*)
                ;;
            *)
                printf '[ERROR] Invalid --raw-base URL (must start with http:// or https://): %s\n' "$raw_base" >&2
                return 1
                ;;
        esac

        local url_dist="${raw_base}/dist/potato-rejoin.pyz"
        local url_root="${raw_base}/potato-rejoin.pyz"
        local downloaded=0

        printf '[STEP] Downloading potato-rejoin.pyz from %s...\n' "$raw_base"
        if command -v curl >/dev/null 2>&1; then
            if curl -fsSL "$url_dist" -o "$pyz_tmp" 2>/dev/null; then
                downloaded=1
            elif curl -fsSL "$url_root" -o "$pyz_tmp" 2>/dev/null; then
                downloaded=1
            fi
        elif command -v wget >/dev/null 2>&1; then
            if wget -qO "$pyz_tmp" "$url_dist" 2>/dev/null; then
                downloaded=1
            elif wget -qO "$pyz_tmp" "$url_root" 2>/dev/null; then
                downloaded=1
            fi
        else
            if "$python_bin" -c 'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])' "$url_dist" "$pyz_tmp" 2>/dev/null; then
                downloaded=1
            elif "$python_bin" -c 'import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])' "$url_root" "$pyz_tmp" 2>/dev/null; then
                downloaded=1
            fi
        fi

        if [ "$downloaded" -ne 1 ] || [ ! -s "$pyz_tmp" ]; then
            rm -f "$pyz_tmp"
            printf '[ERROR] Failed to download potato-rejoin.pyz from %s or %s\n' "$url_dist" "$url_root" >&2
            return 1
        fi
    fi

    if ! "$python_bin" -c 'import sys, zipfile; raise SystemExit(0 if zipfile.is_zipfile(sys.argv[1]) else 1)' "$pyz_tmp"; then
        rm -f "$pyz_tmp"
        printf '[ERROR] Downloaded artifact is not a valid potato-rejoin.pyz archive.\n' >&2
        return 1
    fi

    mv -f "$pyz_tmp" "$pyz_target"
    chmod 755 "$pyz_target" 2>/dev/null || true

    # 6. Mirror potato-rejoin.pyz and write /sdcard/Download/shouko.py compatibility runner
    local dl_dir=""
    local cand_dir=""
    if [ -n "$download_dir_override" ]; then
        if [ -d "$download_dir_override" ] && [ -w "$download_dir_override" ]; then
            dl_dir="$download_dir_override"
        elif mkdir -p "$download_dir_override" 2>/dev/null && [ -w "$download_dir_override" ]; then
            dl_dir="$download_dir_override"
        fi
    else
        for cand_dir in "/sdcard/Download" "/storage/emulated/0/Download" "$HOME/storage/downloads"; do
            if [ -d "$cand_dir" ] && [ -w "$cand_dir" ]; then
                dl_dir="$cand_dir"
                break
            fi
        done
    fi

    if [ -n "$dl_dir" ]; then
        local dl_pyz="${dl_dir}/potato-rejoin.pyz"
        local dl_pyz_tmp="${dl_dir}/.potato-rejoin.pyz.tmp.$$"
        if cp -f "$pyz_target" "$dl_pyz_tmp" 2>/dev/null && mv -f "$dl_pyz_tmp" "$dl_pyz" 2>/dev/null; then
            chmod 644 "$dl_pyz" 2>/dev/null || true
            printf '[OK] Copied %s\n' "$dl_pyz"
        else
            rm -f "$dl_pyz_tmp" 2>/dev/null || true
        fi

        local shouko_shim="${dl_dir}/shouko.py"
        local shouko_tmp="${dl_dir}/.shouko.py.tmp.$$"
        cat > "$shouko_tmp" <<'PYEOF' 2>/dev/null || true
#!/usr/bin/env python3
"""Potato Rejoin / Shouko Rejoin launcher shim for /sdcard/Download/shouko.py."""
import os
import runpy
import sys
from pathlib import Path

_CANDIDATES = [
    Path(__file__).resolve().parent / "potato-rejoin.pyz",
    Path("/data/data/com.termux/files/home/potato-rejoin.pyz"),
    Path.home() / "potato-rejoin.pyz",
    Path("/sdcard/Download/potato-rejoin.pyz"),
    Path("/storage/emulated/0/Download/potato-rejoin.pyz"),
]
_PYZ = next((p for p in _CANDIDATES if p.is_file()), None)
if _PYZ is None:
    sys.stderr.write(
        "[ERROR] potato-rejoin.pyz not found in /sdcard/Download or Termux home.\n"
        "Run setup.sh again to restore potato-rejoin.pyz.\n"
    )
    raise SystemExit(1)

_PYZ_STR = str(_PYZ)
if _PYZ_STR not in sys.path:
    sys.path.insert(0, _PYZ_STR)

if len(sys.argv) <= 1:
    sys.argv = [sys.argv[0], "shouko"]

os.environ.setdefault("TERM", "xterm-256color")
runpy.run_path(_PYZ_STR, run_name="__main__")
PYEOF
        if [ -s "$shouko_tmp" ] && mv -f "$shouko_tmp" "$shouko_shim" 2>/dev/null; then
            chmod 644 "$shouko_shim" 2>/dev/null || true
            printf '[OK] Installed %s (compatible with: cd %s && python shouko.py)\n' "$shouko_shim" "$dl_dir"
        else
            rm -f "$shouko_tmp" 2>/dev/null || true
        fi
    else
        printf '[INFO] Download dir not writable yet; ~/potato-rejoin.pyz is ready cleanly.\n'
    fi

    # 7. Install global prj / potato / potato-rejoin / shouko commands, ~/.bashrc aliases & Termux:Widget shortcut
    printf '[STEP] Installing prj / potato / shouko commands and Termux:Widget shortcut...\n'
    local rc_shortcuts=0
    PYTHONPATH="${pyz_target}${PYTHONPATH:+:${PYTHONPATH}}" "$python_bin" - "$pyz_target" "$termux_prefix" <<'PYEOF'
import os
import shlex
import shutil
import sys
from pathlib import Path

from potato_rejoin.termux_menu import install_termux_shortcut_and_alias

pyz = Path(sys.argv[1]).resolve()
prefix = sys.argv[2].strip() if len(sys.argv) > 2 else ""
py_cands = (
    [str(Path(prefix) / "bin" / "python"), str(Path(prefix) / "bin" / "python3")]
    if prefix
    else []
) + [sys.executable, shutil.which("python"), shutil.which("python3")]
py_bin = next((p for p in py_cands if p and os.path.isfile(p)), None) or sys.executable
cmd = f"{shlex.quote(py_bin)} {shlex.quote(str(pyz))}"
bin_dir = (Path(prefix) / "bin") if prefix else None

try:
    res = install_termux_shortcut_and_alias(command_hint=cmd, bin_dir=bin_dir)
except TypeError:
    res = install_termux_shortcut_and_alias(command_hint=cmd)

wrappers = list(res.get("bin_wrappers") or []) + (
    [str(res["shouko_wrapper"])] if res.get("shouko_wrapper") else []
)
print("[OK] Global commands:", ", ".join(wrappers) or res.get("aliases") or [])
print("[OK] Termux:Widget shortcut:", res.get("shortcut_path"))
PYEOF
    rc_shortcuts=$?
    if [ "$rc_shortcuts" -ne 0 ]; then
        printf '[WARN] Shortcut/wrapper step failed; you can run Menu 11 -> 3 later.\n' >&2
    fi

    # 8. Root (tsu) or Non-Root Shizuku (rish + rish_shizuku.dex) check
    if command -v su >/dev/null 2>&1; then
        printf '[INFO] Root (su) detected.\n'
        if [ "$skip_pkg" -eq 0 ] && [ "$is_termux" -eq 1 ] && ! command -v tsu >/dev/null 2>&1 && command -v pkg >/dev/null 2>&1; then
            printf '[STEP] Installing tsu for Root wrapper support...\n'
            TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" tsu </dev/null || printf '[INFO] Optional: run "pkg install -y tsu" later.\n'
        fi
        printf '       Root one-liner: su -c "export PATH=\\$PATH:%s/bin && export TERM=xterm-256color && cd /sdcard/Download && python shouko.py"\n' "$termux_prefix"
    else
        local shizuku_dir=""
        local s_cand=""
        for s_cand in "${dl_dir:-/sdcard/Download}" "/sdcard/Download" "/storage/emulated/0/Download" "$HOME/storage/downloads"; do
            if [ -f "${s_cand}/rish" ] && [ -f "${s_cand}/rish_shizuku.dex" ]; then
                shizuku_dir="$s_cand"
                break
            fi
        done
        if [ -n "$shizuku_dir" ]; then
            printf '[STEP] Configuring Shizuku rish + rish_shizuku.dex from %s...\n' "$shizuku_dir"
            PYTHONPATH="${pyz_target}${PYTHONPATH:+:${PYTHONPATH}}" "$python_bin" -c '
import sys
from potato_rejoin.termux_menu import setup_shizuku_pair_in_termux
res = setup_shizuku_pair_in_termux(sys.argv[1])
print("[OK] Shizuku rish ready:", res.get("rish_path"), res.get("dex_mode"))
' "$shizuku_dir" || printf '[WARN] Shizuku setup skipped; run Menu 9 -> 6 later.\n'
        else
            printf '[INFO] Shizuku files not in Download yet; export rish + rish_shizuku.dex then run Menu 9 -> 6.\n'
        fi
    fi

    printf '\n=== Potato Rejoin Installed! ===\n'
    printf "Run 'prj', 'potato', or 'shouko' anywhere in Termux!\n"

    if [ "$no_launch" -eq 0 ] && { [ -t 0 ] || [ -t 1 ]; }; then
        if ( : < /dev/tty ) 2>/dev/null; then
            if [ "$launch_shouko" -eq 1 ]; then
                "$python_bin" "$pyz_target" shouko < /dev/tty
            else
                "$python_bin" "$pyz_target" < /dev/tty
            fi
        fi
    fi

    return 0
}

_potato_rejoin_remote_setup "$@"
_POTATO_SETUP_RC=$?
unset -f _potato_rejoin_remote_setup 2>/dev/null || true
if [ -n "${BASH_VERSION:-}" ] && [ "${BASH_SOURCE[0]:-}" = "$0" ]; then
    exit "$_POTATO_SETUP_RC"
fi
return "$_POTATO_SETUP_RC" 2>/dev/null || exit "$_POTATO_SETUP_RC"
