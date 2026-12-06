#!/usr/bin/env bash
# Potato Rejoin - Termux 24/7 Watchdog Runner with Wake-Lock, Backoff & Log Rotation

set -uo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

CONFIG_PATH="config.json"
LOG_DIR="${HOME}/.potato_rejoin/logs"
MAX_LOG_BYTES=$((5 * 1024 * 1024))
MAX_LOG_FILES=5
INITIAL_BACKOFF_SEC=2
MAX_BACKOFF_SEC=60
RESET_BACKOFF_AFTER_SEC=120
EXTRA_ARGS=()

print_usage() {
    cat <<'EOF'
Usage: bash scripts/start_potato.sh [OPTIONS] [-- EXTRA_CLI_ARGS...]

Keep Potato Rejoin running 24/7 inside Termux with termux-wake-lock,
crash-restart exponential backoff, and rotating logs in ~/.potato_rejoin/logs/.

Options:
  -c, --config <path>       Path to config JSON (default: config.json)
  --log-dir <dir>           Log directory (default: ~/.potato_rejoin/logs)
  --max-log-bytes <bytes>   Rotate log when exceeding bytes (default: 5242880)
  --max-logs <count>        Number of rotated log files to retain (default: 5)
  -h, --help                Show this help message

Any extra options (e.g. --backend shizuku, --no-tui, --no-dashboard) are forwarded
to `potato-rejoin run`.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -c|--config)
            if [[ $# -lt 2 ]]; then
                printf '[ERROR] Missing value for %s\n' "$1" >&2
                exit 1
            fi
            CONFIG_PATH="$2"
            shift 2
            ;;
        --log-dir)
            if [[ $# -lt 2 ]]; then
                printf '[ERROR] Missing value for %s\n' "$1" >&2
                exit 1
            fi
            LOG_DIR="$2"
            shift 2
            ;;
        --max-log-bytes)
            if [[ $# -lt 2 ]]; then
                printf '[ERROR] Missing value for %s\n' "$1" >&2
                exit 1
            fi
            if [[ ! "$2" =~ ^[0-9]+$ ]]; then
                printf '[ERROR] --max-log-bytes must be a non-negative integer (0 disables rotation), got: %s\n' "$2" >&2
                exit 1
            fi
            MAX_LOG_BYTES="$((10#$2))"
            shift 2
            ;;
        --max-logs)
            if [[ $# -lt 2 ]]; then
                printf '[ERROR] Missing value for %s\n' "$1" >&2
                exit 1
            fi
            if [[ ! "$2" =~ ^[0-9]+$ ]]; then
                printf '[ERROR] --max-logs must be a non-negative integer (0 truncates in place), got: %s\n' "$2" >&2
                exit 1
            fi
            MAX_LOG_FILES="$((10#$2))"
            shift 2
            ;;
        -h|--help)
            print_usage
            exit 0
            ;;
        --)
            shift
            EXTRA_ARGS+=("$@")
            break
            ;;
        *)
            EXTRA_ARGS+=("$1")
            shift
            ;;
    esac
done

if [[ ! -f "$CONFIG_PATH" ]]; then
    if [[ -f "${REPO_ROOT}/${CONFIG_PATH}" ]]; then
        CONFIG_PATH="${REPO_ROOT}/${CONFIG_PATH}"
    else
        printf '[ERROR] Config file not found: %s\n' "$CONFIG_PATH" >&2
        printf '        Run `potato-rejoin auto-setup --output %s` or `potato-rejoin init-config --output %s` first.\n' "$CONFIG_PATH" "$CONFIG_PATH" >&2
        exit 1
    fi
fi

mkdir -p "$LOG_DIR"
LOG_FILE="${LOG_DIR}/potato_rejoin.log"

log_msg() {
    local msg="$1"
    local ts
    ts="$(date '+%Y-%m-%d %H:%M:%S')"
    printf '[%s] %s\n' "$ts" "$msg" | tee -a "$LOG_FILE"
}

rotate_logs() {
    if [[ ! -f "$LOG_FILE" ]] || [[ "$MAX_LOG_BYTES" -le 0 ]]; then
        return 0
    fi
    local size_bytes
    size_bytes="$(wc -c < "$LOG_FILE" 2>/dev/null || printf '0')"
    size_bytes="${size_bytes//[^0-9]/}"
    if [[ -z "$size_bytes" ]] || [[ "$size_bytes" -lt "$MAX_LOG_BYTES" ]]; then
        return 0
    fi

    if [[ "$MAX_LOG_FILES" -le 0 ]]; then
        : > "$LOG_FILE"
        return 0
    fi

    local i prev
    i="$MAX_LOG_FILES"
    while [[ "$i" -gt 1 ]]; do
        prev=$((i - 1))
        if [[ -f "${LOG_FILE}.${prev}" ]]; then
            mv -f "${LOG_FILE}.${prev}" "${LOG_FILE}.${i}"
        fi
        i="$prev"
    done
    mv -f "$LOG_FILE" "${LOG_FILE}.1"
    : > "$LOG_FILE"
}

# Resolve CLI command (`potato-rejoin`, `~/potato-rejoin.pyz`, `dist/potato-rejoin.pyz`, or `python -m potato_rejoin`)
PY_BIN=""
if [[ -n "${PREFIX:-}" ]] && [[ -x "${PREFIX}/bin/python" ]]; then
    PY_BIN="${PREFIX}/bin/python"
elif command -v python3 >/dev/null 2>&1; then
    PY_BIN="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
    PY_BIN="$(command -v python)"
fi

RUN_CMD=()
if command -v potato-rejoin >/dev/null 2>&1; then
    RUN_CMD=(potato-rejoin)
elif [[ -n "$PY_BIN" ]] && [[ -f "${HOME}/potato-rejoin.pyz" ]]; then
    RUN_CMD=("$PY_BIN" "${HOME}/potato-rejoin.pyz")
elif [[ -n "$PY_BIN" ]] && [[ -f "${REPO_ROOT}/dist/potato-rejoin.pyz" ]]; then
    RUN_CMD=("$PY_BIN" "${REPO_ROOT}/dist/potato-rejoin.pyz")
elif [[ -n "$PY_BIN" ]]; then
    export PYTHONPATH="${REPO_ROOT}/src${PYTHONPATH:+:${PYTHONPATH}}"
    RUN_CMD=("$PY_BIN" -m potato_rejoin)
else
    printf '[ERROR] Neither potato-rejoin nor python3/python found in PATH.\n' >&2
    exit 1
fi

STOP_REQUESTED=0
CHILD_PID=""
WAKE_LOCK_ACTIVE=0

acquire_wake_lock() {
    if command -v termux-wake-lock >/dev/null 2>&1; then
        if termux-wake-lock; then
            WAKE_LOCK_ACTIVE=1
            log_msg "Acquired termux-wake-lock."
        else
            log_msg "[WARN] termux-wake-lock exited non-zero."
        fi
    else
        log_msg "[INFO] termux-wake-lock not found; continuing without Termux wake lock."
    fi
}

cleanup() {
    local reason="${1:-EXIT}"
    STOP_REQUESTED=1
    if [[ -n "$CHILD_PID" ]] && kill -0 "$CHILD_PID" 2>/dev/null; then
        log_msg "Stopping Potato Rejoin child (PID=$CHILD_PID) on $reason..."
        kill -TERM "$CHILD_PID" 2>/dev/null || true
        wait "$CHILD_PID" 2>/dev/null || true
        CHILD_PID=""
    fi
    if [[ "$WAKE_LOCK_ACTIVE" -eq 1 ]] && command -v termux-wake-unlock >/dev/null 2>&1; then
        WAKE_LOCK_ACTIVE=0
        termux-wake-unlock >/dev/null 2>&1 || true
        log_msg "Released termux-wake-unlock."
    fi
}

on_signal() {
    cleanup "$1"
    exit 0
}

trap 'on_signal SIGINT' INT
trap 'on_signal SIGTERM' TERM
trap 'cleanup EXIT' EXIT

acquire_wake_lock
log_msg "Starting Potato Rejoin 24/7 wrapper (config=$CONFIG_PATH, logs=$LOG_FILE)"

backoff="$INITIAL_BACKOFF_SEC"
while [[ "$STOP_REQUESTED" -eq 0 ]]; do
    rotate_logs
    start_ts="$(date +%s)"

    "${RUN_CMD[@]}" run --config "$CONFIG_PATH" "${EXTRA_ARGS[@]}" >> "$LOG_FILE" 2>&1 &
    CHILD_PID=$!
    wait "$CHILD_PID"
    exit_code=$?
    CHILD_PID=""

    if [[ "$STOP_REQUESTED" -eq 1 ]]; then
        break
    fi

    if [[ "$exit_code" -eq 0 ]]; then
        log_msg "Potato Rejoin exited cleanly (code=0); stopping wrapper."
        break
    fi

    end_ts="$(date +%s)"
    runtime_sec=$((end_ts - start_ts))
    if [[ "$runtime_sec" -ge "$RESET_BACKOFF_AFTER_SEC" ]]; then
        backoff="$INITIAL_BACKOFF_SEC"
    fi

    log_msg "[WARN] Potato Rejoin exited with code=$exit_code after ${runtime_sec}s; restarting in ${backoff}s..."
    sleep "$backoff" &
    CHILD_PID=$!
    wait "$CHILD_PID" 2>/dev/null || true
    CHILD_PID=""

    backoff=$((backoff * 2))
    if [[ "$backoff" -gt "$MAX_BACKOFF_SEC" ]]; then
        backoff="$MAX_BACKOFF_SEC"
    fi
done
