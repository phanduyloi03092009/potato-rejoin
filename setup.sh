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
    local raw_prefix="${PREFIX:-}"
    local termux_prefix=""
    local raw_base="${POTATO_RAW_BASE:-}"
    local github_repo="${POTATO_GITHUB_REPO:-}"
    local github_branch="${POTATO_GITHUB_BRANCH:-main}"
    local local_pyz=""
    local download_dir_override="${POTATO_DOWNLOAD_DIR:-}"
    local skip_pkg=0
    local force_pkg=0
    local skip_storage=0
    local no_launch=0
    local launch_shouko=0
    local launch_full_menu=0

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
            --force-pkg)
                force_pkg=1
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
            --full-menu)
                launch_full_menu=1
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
  --force-pkg            Force pkg/apt-get update & install even when runtime probe passes
  --skip-storage         Skip termux-setup-storage
  --no-launch            Install everything without launching the interactive menu
  --full-menu            Launch directly into Full Menu [1..12] instead of Simple Menu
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

    # 1. Detect Termux, restore PATH/HOME under su -c, & reject broken Google Play Store builds
    local is_termux=0
    case "$raw_prefix" in
        *com.termux*) is_termux=1 ;;
    esac
    if [ -n "${TERMUX_VERSION:-}" ] || [ -d "/data/data/com.termux/files/usr" ]; then
        is_termux=1
    fi
    if [ "$is_termux" -eq 1 ]; then
        termux_prefix="${raw_prefix:-/data/data/com.termux/files/usr}"
    elif [ -n "$raw_prefix" ]; then
        termux_prefix="$raw_prefix"
    fi

    if [ -n "$termux_prefix" ] && [ -d "${termux_prefix}/bin" ]; then
        case ":${PATH:-}:" in
            *":${termux_prefix}/bin:"*) ;;
            *) export PATH="${termux_prefix}/bin${PATH:+:${PATH}}" ;;
        esac
    fi

    local is_root=0
    if command -v id >/dev/null 2>&1 && [ "$(id -u 2>/dev/null || printf '1')" = "0" ]; then
        is_root=1
    fi

    local target_home="${HOME:-}"
    if [ -z "$target_home" ] || [ "$target_home" = "/" ] || [ ! -d "$target_home" ] || [ ! -w "$target_home" ]; then
        if [ "$is_termux" -eq 1 ] && [ -d "/data/data/com.termux/files/home" ] && [ -w "/data/data/com.termux/files/home" ]; then
            target_home="/data/data/com.termux/files/home"
            export HOME="$target_home"
            printf '[INFO] Adjusted read-only/unset HOME -> %s\n' "$target_home"
        else
            printf '[ERROR] HOME (%s) is not writable (if running via plain su -c, pass HOME=/data/data/com.termux/files/home or run setup.sh in normal Termux first).\n' "${HOME:-unset}" >&2
            return 1
        fi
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
    local mirror_rewritten=0
    local sources_file="${termux_prefix}/etc/apt/sources.list"
    if [ -n "$termux_prefix" ] && [ -f "$sources_file" ] && grep -qi 'rinarin\.dev' "$sources_file" 2>/dev/null; then
        printf '[STEP] Switching sources.list away from mirror.rinarin.dev -> packages-cf.termux.dev...\n'
        local tmp_src="${sources_file}.tmp.$$"
        if sed 's|https://[^[:space:]]*rinarin\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g; s|http://[^[:space:]]*rinarin\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g' "$sources_file" > "$tmp_src" && [ -s "$tmp_src" ]; then
            if mv -f "$tmp_src" "$sources_file"; then
                mirror_rewritten=1
            else
                rm -f "$tmp_src" 2>/dev/null || true
                printf '[WARN] Could not replace %s; keeping original.\n' "$sources_file" >&2
            fi
        else
            rm -f "$tmp_src" 2>/dev/null || true
            printf '[WARN] Failed to rewrite %s; keeping original.\n' "$sources_file" >&2
        fi
    fi

    if [ -n "$termux_prefix" ] && [ -d "${termux_prefix}/etc/apt/sources.list.d" ]; then
        local listf=""
        for listf in "${termux_prefix}/etc/apt/sources.list.d"/*.list; do
            [ -f "$listf" ] || continue
            if grep -qi 'rinarin\.dev' "$listf" 2>/dev/null; then
                printf '[STEP] Switching %s away from mirror.rinarin.dev...\n' "$listf"
                local tmp_list="${listf}.tmp.$$"
                if sed 's|https://[^[:space:]]*rinarin\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g; s|http://[^[:space:]]*rinarin\.dev[^[:space:]]*|https://packages-cf.termux.dev/apt/termux-main|g' "$listf" > "$tmp_list" && [ -s "$tmp_list" ]; then
                    if mv -f "$tmp_list" "$listf"; then
                        mirror_rewritten=1
                    else
                        rm -f "$tmp_list" 2>/dev/null || true
                        printf '[WARN] Could not replace %s; keeping original.\n' "$listf" >&2
                    fi
                else
                    rm -f "$tmp_list" 2>/dev/null || true
                    printf '[WARN] Failed to rewrite %s; keeping original.\n' "$listf" >&2
                fi
            fi
        done
    fi

    local chosen_mirrors="${termux_prefix}/etc/termux/chosen_mirrors"
    if [ -n "$termux_prefix" ] && { [ -L "$chosen_mirrors" ] || [ -e "$chosen_mirrors" ]; }; then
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
                if ln -sf "$cf_mirror" "$chosen_mirrors"; then
                    mirror_rewritten=1
                fi
            elif [ -e "$default_mirror" ]; then
                if ln -sf "$default_mirror" "$chosen_mirrors"; then
                    mirror_rewritten=1
                fi
            else
                local tmp_cm="${chosen_mirrors}.tmp.$$"
                if printf 'https://packages-cf.termux.dev/apt/termux-main\n' > "$tmp_cm" && [ -s "$tmp_cm" ]; then
                    rm -f "$chosen_mirrors" 2>/dev/null || true
                    if mv -f "$tmp_cm" "$chosen_mirrors"; then
                        mirror_rewritten=1
                    else
                        rm -f "$tmp_cm" 2>/dev/null || true
                    fi
                else
                    rm -f "$tmp_cm" 2>/dev/null || true
                fi
            fi
        fi
    fi

    # 3. Install python, curl, and openssl (plus tsu on Root) when pkg/apt-get is available
    local python_bin=""
    local py_version_checked=0
    local pkg_updated=0
    if [ "$skip_pkg" -eq 0 ] && [ "$is_termux" -eq 1 ]; then
        local pkg_healthy=0
        if [ "$force_pkg" -eq 0 ]; then
            local probe_py=""
            if [ -x "${termux_prefix}/bin/python" ]; then
                probe_py="${termux_prefix}/bin/python"
            elif [ -x "${termux_prefix}/bin/python3" ]; then
                probe_py="${termux_prefix}/bin/python3"
            elif command -v python3 >/dev/null 2>&1; then
                probe_py="$(command -v python3)"
            elif command -v python >/dev/null 2>&1; then
                probe_py="$(command -v python)"
            fi
            # Probe python >= 3.10 (+ ssl/sqlite3/zipfile) and dynamic curl linker health
            # (Termux's `openssl` package provides libssl.so checked via python ssl + curl --version;
            # the `openssl` CLI binary lives in optional `openssl-tool`.)
            if [ -n "$probe_py" ] \
                && "$probe_py" -c 'import sys, ssl, sqlite3, zipfile; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1 \
                && command -v curl >/dev/null 2>&1 && curl --version >/dev/null 2>&1; then
                pkg_healthy=1
                python_bin="$probe_py"
                py_version_checked=1
                printf '[OK] Termux runtime healthy (python 3.10+, curl, openssl); skipping pkg install (pass --force-pkg to force).\n'
            fi
        fi

        if [ "$pkg_healthy" -eq 0 ]; then
            if [ "$is_root" -eq 1 ]; then
                printf '[WARN] Running setup.sh as root (uid=0) inside Termux!\n' >&2
                printf '       Skipping pkg/apt-get to avoid corrupting %s ownership to root:root.\n' "$termux_prefix" >&2
                printf '       Install python, curl, and openssl from a normal (non-root) Termux shell if missing.\n' >&2
            elif command -v pkg >/dev/null 2>&1; then
                printf '[STEP] Updating Termux packages and installing python + curl + openssl...\n'
                if TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg update -y </dev/null; then
                    pkg_updated=1
                fi
                if [ "$pkg_updated" -ne 1 ] || ! TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python curl openssl </dev/null; then
                    if command -v apt-get >/dev/null 2>&1; then
                        printf '[WARN] pkg failed; falling back to apt-get...\n'
                        if [ "$pkg_updated" -ne 1 ]; then
                            if apt-get update -y </dev/null; then
                                pkg_updated=1
                            fi
                        fi
                        apt-get install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python curl openssl </dev/null || true
                    fi
                fi
            elif command -v apt-get >/dev/null 2>&1; then
                printf '[STEP] Installing python, curl, and openssl via apt-get...\n'
                if apt-get update -y </dev/null; then
                    pkg_updated=1
                fi
                apt-get install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" python curl openssl </dev/null || true
            fi
        fi
    fi

    if [ -z "$python_bin" ]; then
        if [ -n "$termux_prefix" ] && [ -x "${termux_prefix}/bin/python" ]; then
            python_bin="${termux_prefix}/bin/python"
        elif [ -n "$termux_prefix" ] && [ -x "${termux_prefix}/bin/python3" ]; then
            python_bin="${termux_prefix}/bin/python3"
        elif command -v python3 >/dev/null 2>&1; then
            python_bin="$(command -v python3)"
        elif command -v python >/dev/null 2>&1; then
            python_bin="$(command -v python)"
        else
            printf '[ERROR] Python interpreter not found after installation.\n' >&2
            return 1
        fi
    fi

    if [ "$py_version_checked" -eq 0 ]; then
        if ! "$python_bin" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
            printf '[ERROR] Potato Rejoin requires Python 3.10+ (found %s).\n' "$("$python_bin" --version 2>&1 || true)" >&2
            return 1
        fi
    fi

    # 4. Request Android storage permission if ~/storage/shared is missing
    if [ "$skip_storage" -eq 0 ] && [ "$is_root" -eq 0 ] && [ ! -d "$HOME/storage/shared" ] && command -v termux-setup-storage >/dev/null 2>&1; then
        printf '[STEP] Running termux-setup-storage (bam Allow/Cho phep neu Android hoi)...\n'
        termux-setup-storage || true
    fi

    # 5. Locate local potato-rejoin.pyz or download from configured GitHub raw / LAN server
    local script_src=""
    if [ -n "${BASH_VERSION:-}" ]; then
        eval 'script_src="${BASH_SOURCE[0]:-}"'
    elif [ -n "${0:-}" ] && [ -f "$0" ]; then
        script_src="$0"
    fi
    if [ -z "$local_pyz" ] && [ -n "$script_src" ]; then
        case "$script_src" in
            /dev/fd/*|/proc/*)
                ;;
            *)
                if [ -f "$script_src" ]; then
                    local script_dir=""
                    script_dir="$(cd -- "$(dirname -- "$script_src")" 2>/dev/null && pwd || true)"
                    if [ -n "$script_dir" ] && [ -f "${script_dir}/dist/potato-rejoin.pyz" ]; then
                        local_pyz="${script_dir}/dist/potato-rejoin.pyz"
                    fi
                fi
                ;;
        esac
    fi

    local pyz_target="$target_home/potato-rejoin.pyz"
    local pyz_tmp="$target_home/.potato-rejoin.pyz.tmp.$$"

    if [ -n "$local_pyz" ]; then
        if [ ! -f "$local_pyz" ]; then
            printf '[ERROR] Local .pyz not found: %s\n' "$local_pyz" >&2
            return 1
        fi
        printf '[STEP] Installing local %s -> %s...\n' "$local_pyz" "$pyz_target"
        if ! cp -f "$local_pyz" "$pyz_tmp"; then
            rm -f "$pyz_tmp" 2>/dev/null || true
            printf '[ERROR] Failed to copy %s -> %s\n' "$local_pyz" "$pyz_tmp" >&2
            return 1
        fi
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
        local dl_err_file="$target_home/.potato-dl-err.tmp.$$"
        : > "$dl_err_file" 2>/dev/null || true

        printf '[STEP] Downloading potato-rejoin.pyz from %s...\n' "$raw_base"
        if command -v curl >/dev/null 2>&1; then
            if curl -fsSL --connect-timeout 10 --max-time 60 "$url_dist" -o "$pyz_tmp" 2>>"$dl_err_file"; then
                downloaded=1
            elif curl -fsSL --connect-timeout 10 --max-time 60 "$url_root" -o "$pyz_tmp" 2>>"$dl_err_file"; then
                downloaded=1
            else
                rm -f "$pyz_tmp" 2>/dev/null || true
            fi
        fi
        if [ "$downloaded" -ne 1 ] && command -v wget >/dev/null 2>&1; then
            if wget -q -T 30 -O "$pyz_tmp" "$url_dist" 2>>"$dl_err_file"; then
                downloaded=1
            elif wget -q -T 30 -O "$pyz_tmp" "$url_root" 2>>"$dl_err_file"; then
                downloaded=1
            else
                rm -f "$pyz_tmp" 2>/dev/null || true
            fi
        fi
        if [ "$downloaded" -ne 1 ]; then
            if "$python_bin" -c '
import shutil, sys, urllib.request
dest = sys.argv[1]
last_err = None
for url in sys.argv[2:]:
    try:
        with urllib.request.urlopen(url, timeout=60) as resp, open(dest, "wb") as out:
            shutil.copyfileobj(resp, out)
        raise SystemExit(0)
    except Exception as exc:
        last_err = f"{url}: {exc}"
if last_err:
    sys.stderr.write(f"urllib: {last_err}\n")
raise SystemExit(1)
' "$pyz_tmp" "$url_dist" "$url_root" 2>>"$dl_err_file"; then
                downloaded=1
            else
                rm -f "$pyz_tmp" 2>/dev/null || true
            fi
        fi

        if [ "$downloaded" -ne 1 ] || [ ! -s "$pyz_tmp" ]; then
            rm -f "$pyz_tmp" 2>/dev/null || true
            printf '[ERROR] Failed to download potato-rejoin.pyz from %s or %s\n' "$url_dist" "$url_root" >&2
            if [ -s "$dl_err_file" ]; then
                printf '[DETAIL] Last download error(s):\n' >&2
                tail -n 6 "$dl_err_file" >&2 || true
            fi
            rm -f "$dl_err_file" 2>/dev/null || true
            return 1
        fi
        rm -f "$dl_err_file" 2>/dev/null || true
    fi

    if ! "$python_bin" -c 'import sys, zipfile; raise SystemExit(0 if zipfile.is_zipfile(sys.argv[1]) else 1)' "$pyz_tmp"; then
        rm -f "$pyz_tmp" 2>/dev/null || true
        printf '[ERROR] Downloaded artifact is not a valid potato-rejoin.pyz archive.\n' >&2
        return 1
    fi

    if [ -f "$pyz_target" ] && command -v cmp >/dev/null 2>&1 && cmp -s "$pyz_tmp" "$pyz_target" 2>/dev/null; then
        rm -f "$pyz_tmp" 2>/dev/null || true
        printf '[INFO] %s already matches source (unchanged)\n' "$pyz_target"
    elif ! mv -f "$pyz_tmp" "$pyz_target"; then
        rm -f "$pyz_tmp" 2>/dev/null || true
        printf '[ERROR] Failed to install %s\n' "$pyz_target" >&2
        return 1
    fi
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
        if [ -f "$dl_pyz" ] && command -v cmp >/dev/null 2>&1 && cmp -s "$pyz_target" "$dl_pyz" 2>/dev/null; then
            printf '[OK] Up-to-date %s (unchanged)\n' "$dl_pyz"
        else
            local dl_pyz_tmp="${dl_dir}/.potato-rejoin.pyz.tmp.$$"
            if cp -f "$pyz_target" "$dl_pyz_tmp" 2>/dev/null && mv -f "$dl_pyz_tmp" "$dl_pyz" 2>/dev/null; then
                chmod 644 "$dl_pyz" 2>/dev/null || true
                printf '[OK] Copied %s\n' "$dl_pyz"
            else
                rm -f "$dl_pyz_tmp" 2>/dev/null || true
            fi
        fi

        local shouko_shim="${dl_dir}/shouko.py"
        local shouko_tmp="$target_home/.shouko.py.tmp.$$"
        cat > "$shouko_tmp" <<'PYEOF' 2>/dev/null || true
#!/usr/bin/env python3
"""Potato Rejoin / Shouko Rejoin launcher shim for /sdcard/Download/shouko.py."""
import os
import runpy
import sys
from pathlib import Path

_CANDIDATES = [
    Path.home() / "potato-rejoin.pyz",
    Path("/data/data/com.termux/files/home/potato-rejoin.pyz"),
    Path(__file__).resolve().parent / "potato-rejoin.pyz",
    Path("/sdcard/Download/potato-rejoin.pyz"),
    Path("/storage/emulated/0/Download/potato-rejoin.pyz"),
]
_PYZ = next((p for p in _CANDIDATES if p.is_file()), None)
if _PYZ is None:
    sys.stderr.write(
        "[ERROR] potato-rejoin.pyz not found in Termux home or /sdcard/Download.\n"
        "Run setup.sh again to restore potato-rejoin.pyz.\n"
    )
    raise SystemExit(1)

_PYZ_STR = str(_PYZ)
if _PYZ_STR not in sys.path:
    sys.path.insert(0, _PYZ_STR)

_ARGS = sys.argv[1:]
_META_FLAGS = {"-h", "--help", "-V", "--version"}
_GLOBAL_FLAGS = {"-v", "--verbose"}
_VALUE_FLAGS = {"--config", "-c", "--backend", "--adb-serial", "--rish-path"}
if not _ARGS:
    sys.argv = [sys.argv[0], "shouko"]
elif not any(a in _META_FLAGS for a in _ARGS):
    _has_subcmd = False
    _skip_next = False
    _top_flags = []
    _rest_flags = []
    for _tok in _ARGS:
        if _skip_next:
            _rest_flags.append(_tok)
            _skip_next = False
            continue
        if _tok == "--":
            _has_subcmd = True
            break
        if _tok in _VALUE_FLAGS:
            _rest_flags.append(_tok)
            _skip_next = True
            continue
        if _tok in _GLOBAL_FLAGS:
            _top_flags.append(_tok)
            continue
        if _tok.startswith("-"):
            _rest_flags.append(_tok)
            continue
        _has_subcmd = True
        break
    if not _has_subcmd:
        sys.argv = [sys.argv[0], *_top_flags, "shouko", *_rest_flags]

os.environ.setdefault("TERM", "xterm-256color")
runpy.run_path(_PYZ_STR, run_name="__main__")
PYEOF
        if [ -s "$shouko_tmp" ]; then
            if [ -f "$shouko_shim" ] && command -v cmp >/dev/null 2>&1 && cmp -s "$shouko_tmp" "$shouko_shim" 2>/dev/null; then
                rm -f "$shouko_tmp" 2>/dev/null || true
                printf '[OK] Up-to-date %s (unchanged)\n' "$shouko_shim"
            else
                local shouko_dl_tmp="${dl_dir}/.shouko.py.tmp.$$"
                if cp -f "$shouko_tmp" "$shouko_dl_tmp" 2>/dev/null && mv -f "$shouko_dl_tmp" "$shouko_shim" 2>/dev/null; then
                    chmod 644 "$shouko_shim" 2>/dev/null || true
                    printf '[OK] Installed %s (compatible with: cd %s && python shouko.py)\n' "$shouko_shim" "$dl_dir"
                else
                    rm -f "$shouko_dl_tmp" 2>/dev/null || true
                fi
                rm -f "$shouko_tmp" 2>/dev/null || true
            fi
        else
            rm -f "$shouko_tmp" 2>/dev/null || true
        fi
    else
        printf '[INFO] Download dir not writable yet; ~/potato-rejoin.pyz is ready cleanly.\n'
    fi

    # 7. Install global ez / prj / potato / potato-rejoin / shouko commands, ~/.bashrc aliases, Termux:Widget shortcut
    #    (and configure Shizuku rish in the same Python invocation on non-root to avoid a second .pyz cold import)
    local has_su=0
    local shizuku_dir=""
    local path_tsu=""
    path_tsu="$(command -v tsu 2>/dev/null || true)"
    if [ -n "$path_tsu" ] && [ -x "$path_tsu" ] && ! grep -q 'No superuser binary' "$path_tsu" 2>/dev/null; then
        has_su=1
    else
        local path_su=""
        local su_cand=""
        path_su="$(command -v su 2>/dev/null || true)"
        for su_cand in \
            "$path_su" \
            /system/bin/su /system/xbin/su /sbin/su /debug_ramdisk/su \
            /su/bin/su /vendor/bin/su /system_ext/bin/su /product/bin/su /odm/bin/su \
            /data/adb/ksu/bin/su /data/adb/ap/bin/su /data/adb/magisk/su \
            /data/local/bin/su /data/local/xbin/su /data/local/tmp/su \
            /system/xbin/daemonsu /system/bin/.ext/.su /system/bin/failsafe/su; do
            [ -n "$su_cand" ] && [ -x "$su_cand" ] || continue
            if [ -f "$su_cand" ] && grep -q 'No su program found' "$su_cand" 2>/dev/null; then
                continue
            fi
            has_su=1
            break
        done
    fi
    if [ "$has_su" -eq 0 ]; then
        local s_cand=""
        for s_cand in "${dl_dir:-/sdcard/Download}" "/sdcard/Download" "/storage/emulated/0/Download" "$HOME/storage/downloads"; do
            if [ -f "${s_cand}/rish" ] && [ -f "${s_cand}/rish_shizuku.dex" ]; then
                shizuku_dir="$s_cand"
                break
            fi
        done
    fi

    printf '[STEP] Installing ez / prj / potato / shouko commands and Termux:Widget shortcut...\n'
    local rc_shortcuts=0
    PYTHONPATH="${pyz_target}${PYTHONPATH:+:${PYTHONPATH}}" "$python_bin" - "$pyz_target" "$termux_prefix" "$shizuku_dir" <<'PYEOF'
import os
import shlex
import shutil
import sys
from pathlib import Path

pyz = Path(sys.argv[1]).resolve()
prefix = sys.argv[2].strip() if len(sys.argv) > 2 else ""
shizuku_dir = sys.argv[3].strip() if len(sys.argv) > 3 else ""
bin_dir = (Path(prefix) / "bin") if prefix else None

try:
    from potato_rejoin.termux_menu import install_termux_shortcut_and_alias

    py_cands = (
        [str(Path(prefix) / "bin" / "python"), str(Path(prefix) / "bin" / "python3")]
        if prefix
        else []
    ) + [sys.executable, shutil.which("python"), shutil.which("python3")]
    py_bin = next((p for p in py_cands if p and os.path.isfile(p)), None) or sys.executable
    cmd = f"{shlex.quote(py_bin)} {shlex.quote(str(pyz))}"

    try:
        res = install_termux_shortcut_and_alias(command_hint=cmd, bin_dir=bin_dir)
    except TypeError:
        res = install_termux_shortcut_and_alias(command_hint=cmd)

    wrappers = list(res.get("bin_wrappers") or []) + (
        [str(res["shouko_wrapper"])] if res.get("shouko_wrapper") else []
    ) + (
        [str(res["ez_wrapper"])] if res.get("ez_wrapper") else []
    )
    if bin_dir is not None and not any(Path(w).name == "ez" for w in wrappers):
        try:
            bin_dir.mkdir(parents=True, exist_ok=True)
            ez_path = bin_dir / "ez"
            ez_body = f"#!/usr/bin/env sh\nexec {cmd} simple \"$@\"\n".encode("utf-8")
            if not ez_path.is_file() or ez_path.read_bytes() != ez_body:
                ez_tmp = bin_dir / f".ez.tmp.{os.getpid()}"
                ez_tmp.write_bytes(ez_body)
                if os.name != "nt":
                    os.chmod(ez_tmp, 0o755)
                os.replace(ez_tmp, ez_path)
            wrappers.append(str(ez_path))
        except OSError:
            pass
    print("[OK] Global commands:", ", ".join(wrappers) or res.get("aliases") or [])
    print("[OK] Termux:Widget shortcut:", res.get("shortcut_path"))
except Exception as exc:
    print(
        f"[WARN] Shortcut/wrapper step failed ({exc}); you can run Menu 11 -> 3 later.",
        file=sys.stderr,
    )

if shizuku_dir:
    print(f"[STEP] Configuring Shizuku rish + rish_shizuku.dex from {shizuku_dir}...")
    try:
        from potato_rejoin.termux_menu import setup_shizuku_pair_in_termux

        try:
            s_res = setup_shizuku_pair_in_termux(shizuku_dir, bin_dir=bin_dir)
        except TypeError:
            s_res = setup_shizuku_pair_in_termux(shizuku_dir)
        print("[OK] Shizuku rish ready:", s_res.get("rish_path"), s_res.get("dex_mode"))
    except Exception as exc:
        print(f"[WARN] Shizuku setup skipped ({exc}); run Menu 9 -> 6 later.")
PYEOF
    rc_shortcuts=$?
    if [ "$rc_shortcuts" -ne 0 ]; then
        printf '[WARN] Shortcut/wrapper step failed; you can run Menu 11 -> 3 later.\n' >&2
    fi

    # 8. Root (tsu) or Non-Root Shizuku hint
    local display_prefix="${termux_prefix:-/data/data/com.termux/files/usr}"
    if [ "$has_su" -eq 1 ]; then
        printf '[INFO] Root (su/tsu) detected.\n'
        if [ "$skip_pkg" -eq 0 ] && [ "$is_termux" -eq 1 ] && [ "$is_root" -eq 0 ] && ! command -v tsu >/dev/null 2>&1 && command -v pkg >/dev/null 2>&1; then
            if [ "$pkg_updated" -eq 0 ] && [ "$mirror_rewritten" -eq 1 ]; then
                TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg update -y </dev/null || true
            fi
            printf '[STEP] Installing tsu for Root wrapper support...\n'
            TERMUX_PKG_NO_MIRROR_SELECT=1 DEBIAN_FRONTEND=noninteractive pkg install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" tsu </dev/null || printf '[INFO] Optional: run "pkg install -y tsu" later.\n'
        fi
        printf '       Root one-liner: su -c "export PATH=\\$PATH:%s/bin && export TERM=xterm-256color && cd /sdcard/Download && python shouko.py"\n' "$display_prefix"
    elif [ -z "$shizuku_dir" ]; then
        printf '[INFO] Non-Root: export Shizuku rish + rish_shizuku.dex to Download, then run Menu 9 -> 6.\n'
    fi

    printf '\n=== Potato Rejoin Installed! ===\n'
    printf "  ez             -> Simple 6-option menu (potato-rejoin simple)\n"
    printf "  prj / potato   -> Main menu (or: potato-rejoin)\n"
    printf "  shouko         -> Shouko menu [1..20]\n"

    if [ "$no_launch" -eq 0 ] && { [ -t 0 ] || [ -t 1 ]; }; then
        if ( : < /dev/tty ) 2>/dev/null; then
            if [ "$launch_shouko" -eq 1 ]; then
                "$python_bin" "$pyz_target" shouko < /dev/tty
            elif [ "$launch_full_menu" -eq 1 ]; then
                "$python_bin" "$pyz_target" menu < /dev/tty
            else
                "$python_bin" "$pyz_target" simple < /dev/tty
            fi
        fi
    fi

    return 0
}

_potato_rejoin_remote_setup "$@"
_POTATO_SETUP_RC=$?
unset -f _potato_rejoin_remote_setup 2>/dev/null || true
_POTATO_SETUP_SRC=""
if [ -n "${BASH_VERSION:-}" ]; then
    eval '_POTATO_SETUP_SRC="${BASH_SOURCE[0]:-}"'
fi
if [ -n "${BASH_VERSION:-}" ] && [ "$_POTATO_SETUP_SRC" = "$0" ]; then
    unset _POTATO_SETUP_SRC 2>/dev/null || true
    exit "$_POTATO_SETUP_RC"
fi
unset _POTATO_SETUP_SRC 2>/dev/null || true
return "$_POTATO_SETUP_RC" 2>/dev/null || exit "$_POTATO_SETUP_RC"
