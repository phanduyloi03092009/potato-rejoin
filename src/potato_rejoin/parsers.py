"""Pure parsers for Android /proc, dumpsys, pm, and logcat outputs."""

from __future__ import annotations

from dataclasses import dataclass
import math
import re
import time
from typing import Optional

from .launcher import _PACKAGE_NAME_RE

_PKG_PATTERN = r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+"
_COMPONENT_RE = re.compile(rf"({_PKG_PATTERN})/([A-Za-z0-9_.$]+)")
_DOTTED_PKG_RE = re.compile(rf"\b({_PKG_PATTERN})\b")

_MEMINFO_PID_RE = re.compile(r"MEMINFO in pid\s+(\d+)", re.IGNORECASE)
_TOTAL_PSS_RE = re.compile(r"TOTAL\s+PSS:\s*(\d[\d,]*)", re.IGNORECASE)
_TOTAL_RSS_RE = re.compile(r"TOTAL\s+RSS:\s*(\d[\d,]*)", re.IGNORECASE)
_TOTAL_SWAP_PSS_RE = re.compile(r"TOTAL\s+SWAP\s+PSS:\s*(\d[\d,]*)", re.IGNORECASE)
_TOTAL_ROW_RE = re.compile(r"^\s*TOTAL:?\s+([\d,\s]+)$", re.IGNORECASE)
_TOTAL_COLON_RE = re.compile(r"^\s*TOTAL:\s*(\d[\d,]*)\b", re.IGNORECASE)

_LMKD_RE = re.compile(
    r"(?:lmkd|lowmemorykiller)\b.*?\bKill(?:ing)?\s+'([^']+)'\s*\((\d+)\)",
    re.IGNORECASE,
)
_AM_DIED_RE = re.compile(
    rf"ActivityManager\b.*?\bProcess\s+({_PKG_PATTERN}(?::[A-Za-z0-9_.$]+)?)\s*\(pid\s+(\d+)\)\s+has\s+died",
    re.IGNORECASE,
)
_AM_DIED_LOOSE_RE = re.compile(
    rf"\bProcess\s+({_PKG_PATTERN}(?::[A-Za-z0-9_.$]+)?)(?![A-Za-z0-9_.:$]).*?\bhas\s+died\b",
    re.IGNORECASE,
)
_FATAL_PROCESS_RE = re.compile(
    rf"Process:\s*({_PKG_PATTERN}(?::[A-Za-z0-9_.$]+)?)(?:,\s*PID:\s*(\d+))?",
    re.IGNORECASE,
)
_TOMBSTONE_PKG_RE = re.compile(rf">>>\s*({_PKG_PATTERN}(?::[A-Za-z0-9_.$]+)?)\s*<<<")
_TOMBSTONE_PID_RE = re.compile(r"\bpid:\s*(\d+)\b", re.IGNORECASE)
_NATIVE_SIGNAL_RE = re.compile(r"\b(SIGSEGV|SIGABRT|SIGBUS|SIGILL)\b")
_FLOG_DISCONNECT_RE = re.compile(
    r"(?:Disconnect reason received|Sending disconnect with reason)\s*:\s*(-?\d+)",
    re.IGNORECASE,
)
_FLOG_LOST_CONN_RE = re.compile(
    r"Lost connection with reason\s*:\s*(.+)",
    re.IGNORECASE,
)
_LOGCAT_PID_RE = re.compile(
    r"^(?:\S+\s+\S+\s+(\d+)\s+\d+\s+[VDIWEFA]\b|\S+\s+\S+\s+[VDIWEFA]/[^(:]+\(\s*(\d+)\):)"
)
_SIBLING_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*[:=]")
_NON_PKG_SUFFIXES: tuple[str, ...] = (
    ".so",
    ".cpp",
    ".cc",
    ".c",
    ".h",
    ".hpp",
    ".java",
    ".kt",
    ".lua",
    ".luau",
    ".py",
    ".js",
    ".json",
    ".xml",
    ".txt",
    ".log",
    ".apk",
    ".dex",
    ".jar",
    ".oat",
    ".vdex",
    ".com",
    ".net",
    ".org",
    ".io",
    ".gov",
    ".edu",
    ".gg",
    ".co",
    ".rbx",
    ".rbxl",
    ".rbxm",
    ".png",
    ".jpg",
    ".jpeg",
    ".mp4",
    ".ogg",
    ".wav",
)


@dataclass(slots=True)
class ProcStatSample:
    """Parsed fields from Linux /proc/<pid>/stat."""

    pid: int
    comm: str
    state: str
    utime: int
    stime: int
    captured_at: float
    ppid: Optional[int] = None
    num_threads: Optional[int] = None
    starttime: Optional[int] = None

    @property
    def total_ticks(self) -> int:
        """Total user + kernel CPU ticks accumulated by the process."""
        return self.utime + self.stime

    @property
    def timestamp(self) -> float:
        """Alias for captured_at timestamp."""
        return self.captured_at


@dataclass(slots=True)
class ResumedActivityInfo:
    """Result of checking whether a target package owns a resumed Android activity."""

    is_resumed: bool
    matched_package: Optional[str] = None
    component: Optional[str] = None
    activity: Optional[str] = None
    raw_line: Optional[str] = None

    def __bool__(self) -> bool:
        return self.is_resumed


@dataclass(slots=True)
class MemInfoSample:
    """Parsed memory usage summary in kilobytes from `dumpsys meminfo`."""

    total_pss_kb: Optional[int]
    total_rss_kb: Optional[int]
    swap_pss_kb: Optional[int] = None
    pid: Optional[int] = None


@dataclass(slots=True)
class LogEvent:
    """Structured incident parsed from Android logcat output."""

    kind: str
    error_code: Optional[int]
    raw_line: str
    package_name: Optional[str] = None
    pid: Optional[int] = None
    detail: Optional[str] = None


def parse_proc_stat(
    stat_text: str,
    captured_at: Optional[float] = None,
) -> ProcStatSample:
    """Parse `/proc/<pid>/stat` safely even when `comm` contains spaces or parens.

    Per Linux proc(5), field 2 `(comm)` is delimited by the first `(` and the
    LAST `)` in the stat line; field indices after `)` start at field 3 (`state`).
    """
    text = stat_text.strip()
    if not text:
        raise ValueError("Empty /proc/<pid>/stat text")

    lparen = text.find("(")
    rparen = text.rfind(")")
    if lparen <= 0 or rparen <= lparen:
        raise ValueError(f"Malformed /proc/<pid>/stat comm delimiter: {text!r}")

    pid_str = text[:lparen].strip()
    try:
        pid = int(pid_str)
    except ValueError as exc:
        raise ValueError(f"Invalid PID in /proc/<pid>/stat: {pid_str!r}") from exc
    if pid <= 0:
        raise ValueError(f"Invalid PID in /proc/<pid>/stat: {pid_str!r}")

    comm = text[lparen + 1 : rparen]
    after = text[rparen + 1 :].split()
    # after[0] = state (proc idx 2), after[11] = utime (idx 13), after[12] = stime (idx 14)
    if len(after) < 13:
        raise ValueError(
            f"Truncated /proc/<pid>/stat fields after comm: expected >=13, got {len(after)}"
        )

    state = after[0]
    ppid = int(after[1])
    utime = int(after[11])
    stime = int(after[12])
    num_threads = int(after[17]) if len(after) > 17 else None
    starttime = int(after[19]) if len(after) > 19 else None
    ts = time.monotonic() if captured_at is None else float(captured_at)

    return ProcStatSample(
        pid=pid,
        comm=comm,
        state=state,
        utime=utime,
        stime=stime,
        captured_at=ts,
        ppid=ppid,
        num_threads=num_threads,
        starttime=starttime,
    )


def compute_cpu_percent(
    sample1: ProcStatSample,
    sample2: ProcStatSample,
    clk_tck: int = 100,
    elapsed_sec: Optional[float] = None,
) -> float:
    """Compute process CPU percentage between two `/proc/<pid>/stat` samples.

    May exceed 100.0 on multi-core devices when multiple threads execute in parallel.
    """
    if isinstance(clk_tck, bool) or clk_tck <= 0:
        raise ValueError(f"clk_tck must be positive, got {clk_tck}")

    dt = (
        float(elapsed_sec)
        if elapsed_sec is not None
        else float(sample2.captured_at - sample1.captured_at)
    )
    if not math.isfinite(dt) or dt <= 0.0:
        raise ValueError(f"Elapsed time between stat samples must be > 0, got {dt}")

    if sample1.pid != sample2.pid:
        return 0.0
    if (
        sample1.starttime is not None
        and sample2.starttime is not None
        and sample1.starttime != sample2.starttime
    ):
        return 0.0

    delta_ticks = (sample2.utime + sample2.stime) - (sample1.utime + sample1.stime)
    if delta_ticks <= 0:
        return 0.0

    return ((delta_ticks / float(clk_tck)) / dt) * 100.0


def parse_host_cpu_stat(raw: str) -> Optional[tuple[int, int]]:
    """Parse Linux `/proc/stat` aggregate `cpu ` line into ``(total_ticks, idle_ticks)``.

    Requires at least 4 ASCII non-negative integers (`user nice system idle
    [iowait irq softirq steal ...]`). ``idle_ticks`` includes ``iowait`` when
    present. Returns ``None`` on empty, malformed, or non-string input.
    """
    if not isinstance(raw, str) or not raw:
        return None

    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if parts[0] != "cpu":
            continue
        tokens = parts[1:]
        if len(tokens) < 4:
            return None
        values: list[int] = []
        for tok in tokens:
            if not (tok.isascii() and tok.isdigit()):
                return None
            values.append(int(tok))
        total_ticks = sum(values[:8])
        idle_ticks = values[3] + (values[4] if len(values) >= 5 else 0)
        return (total_ticks, idle_ticks)

    return None


def compute_host_cpu_percent(
    prev: Optional[tuple[int, int]],
    curr: Optional[tuple[int, int]],
) -> Optional[float]:
    """Compute host CPU utilization percentage between two `/proc/stat` samples.

    Returns a float clamped to ``[0.0, 100.0]`` rounded to 1 decimal place when
    ``d_total > 0`` and ``d_idle >= 0``, or ``None`` otherwise.
    """
    if prev is None or curr is None:
        return None
    if (
        not isinstance(prev, (tuple, list))
        or not isinstance(curr, (tuple, list))
        or len(prev) != 2
        or len(curr) != 2
    ):
        return None
    prev_total, prev_idle = prev
    curr_total, curr_idle = curr
    if (
        isinstance(prev_total, bool)
        or isinstance(prev_idle, bool)
        or isinstance(curr_total, bool)
        or isinstance(curr_idle, bool)
        or not isinstance(prev_total, int)
        or not isinstance(prev_idle, int)
        or not isinstance(curr_total, int)
        or not isinstance(curr_idle, int)
    ):
        return None
    d_total = curr_total - prev_total
    d_idle = curr_idle - prev_idle
    if d_total <= 0 or d_idle < 0:
        return None
    pct = (100.0 * (d_total - d_idle)) / float(d_total)
    if pct < 0.0:
        pct = 0.0
    elif pct > 100.0:
        pct = 100.0
    return round(pct, 1)


def parse_resumed_activity(dumpsys_output: str, package_name: str) -> ResumedActivityInfo:
    """Detect whether `package_name` is a currently resumed/top Android activity."""
    target = package_name.strip()
    if not target:
        raise ValueError("package_name must not be empty")

    if not dumpsys_output:
        return ResumedActivityInfo(is_resumed=False)

    lines = dumpsys_output.splitlines()
    in_resumed_block = False
    block_indent: Optional[int] = None

    for raw_line in lines:
        stripped = raw_line.strip()
        lower = stripped.lower()
        indent = len(raw_line) - len(raw_line.lstrip(" \t"))

        is_stale_resumed = "lastresumedactivity" in lower or "prevresumedactivity" in lower
        is_resumed_header = (
            not is_stale_resumed
            and (
                "resumedactivity" in lower
                or "mfocusedapp" in lower
                or "resumed activities in task display areas" in lower
                or lower.startswith("* resumed:")
                or lower.startswith("resumed:")
            )
        )
        if is_resumed_header:
            if stripped.endswith(":"):
                in_resumed_block = True
                block_indent = indent
            else:
                in_resumed_block = False
                block_indent = None
        elif in_resumed_block:
            if (
                not stripped
                or stripped == "--"
                or lower == "null"
                or is_stale_resumed
                or (block_indent is not None and indent <= block_indent)
                or (
                    _SIBLING_KEY_RE.match(stripped) is not None
                    and not lower.startswith(("resumed:", "activityrecord", "taskdisplayarea", "display"))
                )
            ):
                in_resumed_block = False
                block_indent = None

        if not (is_resumed_header or in_resumed_block):
            continue

        # Ignore explicit null assignments like `mResumedActivity: null`
        if "activityrecord{" not in lower and "/" not in stripped:
            continue

        for match in _COMPONENT_RE.finditer(stripped):
            pkg, activity = match.group(1), match.group(2)
            if pkg == target:
                return ResumedActivityInfo(
                    is_resumed=True,
                    matched_package=pkg,
                    component=f"{pkg}/{activity}",
                    activity=activity,
                    raw_line=stripped,
                )

    return ResumedActivityInfo(is_resumed=False)


def _parse_kb_token(token: str) -> int:
    return int(token.replace(",", "").strip())


def parse_meminfo_kb(dumpsys_meminfo_output: str) -> MemInfoSample:
    """Parse TOTAL PSS and TOTAL RSS (in KB) from `dumpsys meminfo <pkg>` output."""
    if not dumpsys_meminfo_output:
        return MemInfoSample(total_pss_kb=None, total_rss_kb=None)

    pid_match = _MEMINFO_PID_RE.search(dumpsys_meminfo_output)
    pid = int(pid_match.group(1)) if pid_match else None

    pss_match = _TOTAL_PSS_RE.search(dumpsys_meminfo_output)
    rss_match = _TOTAL_RSS_RE.search(dumpsys_meminfo_output)
    swap_match = _TOTAL_SWAP_PSS_RE.search(dumpsys_meminfo_output)

    total_pss = _parse_kb_token(pss_match.group(1)) if pss_match else None
    total_rss = _parse_kb_token(rss_match.group(1)) if rss_match else None
    swap_pss = _parse_kb_token(swap_match.group(1)) if swap_match else None

    if total_pss is None or total_rss is None:
        table_has_rss: Optional[bool] = None
        for line in dumpsys_meminfo_output.splitlines():
            lower_line = line.lower()
            if "pss" in lower_line and "private" in lower_line:
                table_has_rss = "rss" in lower_line
                continue
            row_match = _TOTAL_ROW_RE.match(line)
            if row_match:
                nums = []
                for tok in row_match.group(1).split():
                    cleaned_tok = tok.replace(",", "")
                    if cleaned_tok.isascii() and cleaned_tok.isdigit():
                        nums.append(int(cleaned_tok))
                if not nums:
                    continue
                if total_pss is None:
                    total_pss = nums[0]
                if swap_pss is None and len(nums) >= 4:
                    swap_pss = nums[3]
                if total_rss is None and len(nums) >= 5:
                    # Android 10+ 5/8-col table has Rss Total at index 4;
                    # Android 7-9 7-col table has Heap Size at index 4 (no Rss column).
                    if table_has_rss is True or (table_has_rss is None and len(nums) != 7):
                        total_rss = nums[4]
                break
            if total_pss is None:
                colon_match = _TOTAL_COLON_RE.match(line)
                if colon_match:
                    total_pss = _parse_kb_token(colon_match.group(1))

    return MemInfoSample(
        total_pss_kb=total_pss,
        total_rss_kb=total_rss,
        swap_pss_kb=swap_pss,
        pid=pid,
    )


_PROC_MEMINFO_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_()]+)\s*:\s*(.+?)\s*$")
_PROC_MEMINFO_VAL_RE = re.compile(r"^(-?\d+)(?:\s*([A-Za-z]+))?$")


def parse_meminfo_percent(meminfo_text: str) -> Optional[float]:
    """Parse `/proc/meminfo` (`MemTotal`, `MemAvailable`, or fallback `MemFree + Buffers + Cached`).

    Returns used RAM percentage in `0.0..100.0` rounded to 2 decimal places, or
    ``None`` when required fields are missing or malformed.
    """
    if not isinstance(meminfo_text, str) or not meminfo_text.strip():
        return None

    values_kb: dict[str, float] = {}
    malformed: set[str] = set()
    tracked = {"MemTotal", "MemAvailable", "MemFree", "Buffers", "Cached"}

    for raw_line in meminfo_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _PROC_MEMINFO_LINE_RE.match(line)
        if not match:
            continue
        key, rest = match.group(1), match.group(2)
        if key not in tracked:
            continue
        val_match = _PROC_MEMINFO_VAL_RE.match(rest)
        if not val_match:
            malformed.add(key)
            values_kb.pop(key, None)
            continue
        amount = int(val_match.group(1))
        if amount < 0:
            malformed.add(key)
            values_kb.pop(key, None)
            continue
        unit = (val_match.group(2) or "kb").lower()
        if unit == "kb":
            kb = float(amount)
        elif unit == "b":
            kb = float(amount) / 1024.0
        elif unit == "mb":
            kb = float(amount) * 1024.0
        elif unit == "gb":
            kb = float(amount) * 1024.0 * 1024.0
        else:
            malformed.add(key)
            values_kb.pop(key, None)
            continue
        malformed.discard(key)
        values_kb[key] = kb

    mem_total = values_kb.get("MemTotal")
    if "MemTotal" in malformed or mem_total is None or mem_total <= 0.0:
        return None

    if "MemAvailable" in values_kb:
        available = values_kb["MemAvailable"]
    elif "MemAvailable" in malformed:
        return None
    elif (
        "MemFree" in values_kb
        and "Buffers" not in malformed
        and "Cached" not in malformed
    ):
        available = (
            values_kb["MemFree"]
            + values_kb.get("Buffers", 0.0)
            + values_kb.get("Cached", 0.0)
        )
    else:
        return None

    used_pct = ((mem_total - available) / mem_total) * 100.0
    if used_pct < 0.0:
        used_pct = 0.0
    elif used_pct > 100.0:
        used_pct = 100.0
    return round(used_pct, 2)


def _extract_package_candidates(text: str, *, include_system: bool = False) -> list[str]:
    candidates: list[str] = []
    for match in _COMPONENT_RE.finditer(text):
        pkg = match.group(1)
        if not pkg.lower().endswith(_NON_PKG_SUFFIXES) and pkg not in candidates:
            candidates.append(pkg)
    for match in _DOTTED_PKG_RE.finditer(text):
        tok = match.group(1)
        if tok.lower().endswith(_NON_PKG_SUFFIXES):
            continue
        if not include_system and (
            tok.startswith("android.")
            or tok.startswith("java.")
            or tok.startswith("com.android.")
        ):
            continue
        if tok not in candidates:
            candidates.append(tok)
    return candidates


def _extract_logcat_pid(line: str) -> Optional[int]:
    m = _LOGCAT_PID_RE.match(line.strip())
    if not m:
        return None
    raw_pid = m.group(1) or m.group(2)
    return int(raw_pid) if raw_pid else None


def parse_logcat_events(
    logcat_text: str,
    package_name: Optional[str] = None,
) -> list[LogEvent]:
    """Extract process death, native crash, fatal exception, and FLog network events."""
    if not logcat_text:
        return []

    target = package_name.strip() if package_name else None
    lines = logcat_text.splitlines()
    events: list[LogEvent] = []
    sigsegv_window_start: Optional[int] = None
    sigsegv_pkg: Optional[str] = None
    sigsegv_pid: Optional[int] = None
    sigsegv_first_line: str = ""
    sigsegv_signal: str = "SIGSEGV"
    recent_tomb_idx: Optional[int] = None
    recent_tomb_pkg: Optional[str] = None
    recent_tomb_pid: Optional[int] = None

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            continue

        # 1. lmkd / lowmemorykiller kill
        lmkd_m = _LMKD_RE.search(stripped)
        if lmkd_m:
            pkg = lmkd_m.group(1)
            pid = int(lmkd_m.group(2))
            if target is None or pkg == target:
                events.append(
                    LogEvent(
                        kind="lmkd_kill",
                        error_code=None,
                        raw_line=stripped,
                        package_name=pkg,
                        pid=pid,
                    )
                )
            continue

        # 2. ActivityManager process died (ignore :subprocess deaths such as :sandboxed_process0)
        am_m = _AM_DIED_RE.search(stripped)
        if am_m:
            pkg = am_m.group(1)
            if ":" in pkg:
                continue
            pid = int(am_m.group(2))
            if target is None or pkg == target:
                events.append(
                    LogEvent(
                        kind="process_died",
                        error_code=None,
                        raw_line=stripped,
                        package_name=pkg,
                        pid=pid,
                    )
                )
            continue

        am_loose_m = _AM_DIED_LOOSE_RE.search(stripped)
        if am_loose_m and "activitymanager" in stripped.lower():
            pkg = am_loose_m.group(1)
            if ":" in pkg:
                continue
            if target is None or pkg == target:
                events.append(
                    LogEvent(
                        kind="process_died",
                        error_code=None,
                        raw_line=stripped,
                        package_name=pkg,
                        pid=_extract_logcat_pid(stripped),
                    )
                )
            continue

        # 3. WindowManager WIN DEATH (preserve com.android.* attribution so system windows aren't broadcast)
        if "WIN DEATH" in stripped:
            comp_m = _COMPONENT_RE.search(stripped)
            found_pkg = comp_m.group(1) if comp_m else None
            if found_pkg is None:
                cands = _extract_package_candidates(stripped, include_system=True)
                found_pkg = cands[0] if cands else None
            if target is None or found_pkg is None or found_pkg == target:
                events.append(
                    LogEvent(
                        kind="win_death",
                        error_code=None,
                        raw_line=stripped,
                        package_name=found_pkg or target,
                        pid=_extract_logcat_pid(stripped),
                    )
                )
            continue

        # 4. Native crash signals (SIGSEGV/SIGABRT/SIGBUS/SIGILL) in libroblox.so
        stripped_low = stripped.lower()
        if "*** ***" in stripped:
            recent_tomb_idx = None
            recent_tomb_pkg = None
            recent_tomb_pid = None
            sigsegv_window_start = None
            sigsegv_pkg = None
            sigsegv_pid = None
        else:
            hdr_tomb_m = _TOMBSTONE_PKG_RE.search(stripped)
            if hdr_tomb_m:
                hdr_pid_m = _TOMBSTONE_PID_RE.search(stripped)
                recent_tomb_idx = idx
                recent_tomb_pkg = hdr_tomb_m.group(1)
                recent_tomb_pid = (
                    int(hdr_pid_m.group(1)) if hdr_pid_m else _extract_logcat_pid(stripped)
                )

        sig_m = _NATIVE_SIGNAL_RE.search(stripped)
        if sig_m:
            sig_name = sig_m.group(1)
            has_recent_tomb = recent_tomb_idx is not None and (idx - recent_tomb_idx) <= 15
            tomb_m = _TOMBSTONE_PKG_RE.search(stripped)
            if tomb_m:
                found_pkg = tomb_m.group(1)
            elif has_recent_tomb and recent_tomb_pkg is not None:
                found_pkg = recent_tomb_pkg
            elif "build fingerprint:" in stripped_low or "abort message:" in stripped_low:
                found_pkg = None
            else:
                cands = _extract_package_candidates(stripped)
                found_pkg = cands[0] if cands else None
            tomb_pid_m = _TOMBSTONE_PID_RE.search(stripped)
            if tomb_pid_m:
                line_pid = int(tomb_pid_m.group(1))
            elif has_recent_tomb and recent_tomb_pid is not None:
                line_pid = recent_tomb_pid
            else:
                line_pid = _extract_logcat_pid(stripped)
            if "libroblox.so" in stripped:
                if (found_pkg is None or ":" not in found_pkg) and (
                    target is None or found_pkg is None or found_pkg == target
                ):
                    events.append(
                        LogEvent(
                            kind="native_crash",
                            error_code=None,
                            raw_line=stripped,
                            package_name=found_pkg or target,
                            pid=line_pid,
                            detail=f"{sig_name} libroblox.so",
                        )
                    )
                sigsegv_window_start = None
                sigsegv_pkg = None
                sigsegv_pid = None
                recent_tomb_idx = None
                recent_tomb_pkg = None
                recent_tomb_pid = None
            elif (
                sigsegv_window_start is not None
                and idx - sigsegv_window_start <= 50
                and sig_name == sigsegv_signal
            ):
                # DEBUG repeats the signal line inside the same tombstone; keep prior pkg/pid.
                if tomb_m:
                    sigsegv_pkg = tomb_m.group(1)
                elif has_recent_tomb and recent_tomb_pkg is not None:
                    sigsegv_pkg = recent_tomb_pkg
                elif sigsegv_pkg is None and found_pkg is not None:
                    sigsegv_pkg = found_pkg
                if tomb_pid_m:
                    sigsegv_pid = int(tomb_pid_m.group(1))
                elif has_recent_tomb and recent_tomb_pid is not None:
                    sigsegv_pid = recent_tomb_pid
                elif sigsegv_pid is None and line_pid is not None:
                    sigsegv_pid = line_pid
            else:
                sigsegv_window_start = idx
                sigsegv_pkg = found_pkg
                sigsegv_pid = line_pid
                sigsegv_first_line = stripped
                sigsegv_signal = sig_name
            continue

        if sigsegv_window_start is not None:
            if idx - sigsegv_window_start <= 50:
                tomb_m = _TOMBSTONE_PKG_RE.search(stripped)
                if tomb_m:
                    sigsegv_pkg = tomb_m.group(1)
                elif (
                    sigsegv_pkg is None
                    and "build fingerprint:" not in stripped_low
                    and "abort message:" not in stripped_low
                ):
                    cands = _extract_package_candidates(stripped)
                    if cands:
                        sigsegv_pkg = cands[0]
                tomb_pid_m = _TOMBSTONE_PID_RE.search(stripped)
                if tomb_pid_m:
                    sigsegv_pid = int(tomb_pid_m.group(1))
                if "libroblox.so" in stripped:
                    if (sigsegv_pkg is None or ":" not in sigsegv_pkg) and (
                        target is None or sigsegv_pkg is None or sigsegv_pkg == target
                    ):
                        events.append(
                            LogEvent(
                                kind="native_crash",
                                error_code=None,
                                raw_line=f"{sigsegv_first_line} | {stripped}",
                                package_name=sigsegv_pkg or target,
                                pid=sigsegv_pid,
                                detail=f"{sigsegv_signal} libroblox.so",
                            )
                        )
                    sigsegv_window_start = None
                    sigsegv_pkg = None
                    sigsegv_pid = None
                    recent_tomb_idx = None
                    recent_tomb_pkg = None
                    recent_tomb_pid = None
                    continue
            else:
                sigsegv_window_start = None
                sigsegv_pkg = None
                sigsegv_pid = None

        # 5. Java/Kotlin FATAL EXCEPTION (wider lookahead for interleaved multi-clone logs)
        if "FATAL EXCEPTION" in stripped:
            header_pid = _extract_logcat_pid(stripped)
            found_pkg = None
            found_pid = header_pid
            fallback_match: Optional[tuple[str, Optional[int]]] = None
            for lookahead in lines[idx + 1 : idx + 11]:
                proc_m = _FATAL_PROCESS_RE.search(lookahead)
                if not proc_m:
                    continue
                cand_pkg = proc_m.group(1)
                la_pid = _extract_logcat_pid(lookahead)
                cand_pid = int(proc_m.group(2)) if proc_m.group(2) else la_pid
                pid_unknown = header_pid is None or (cand_pid is None and la_pid is None)
                if fallback_match is None and pid_unknown:
                    fallback_match = (cand_pkg, cand_pid)
                if (
                    header_pid is not None
                    and (cand_pid == header_pid or la_pid == header_pid)
                ) or ("androidruntime" in lookahead.lower() and pid_unknown):
                    found_pkg = cand_pkg
                    if cand_pid is not None:
                        found_pid = cand_pid
                    break
            if found_pkg is None and fallback_match is not None:
                found_pkg, fb_pid = fallback_match
                if fb_pid is not None:
                    found_pid = fb_pid
            if found_pkg is not None and ":" in found_pkg:
                continue
            if target is None or found_pkg is None or found_pkg == target:
                events.append(
                    LogEvent(
                        kind="fatal_exception",
                        error_code=None,
                        raw_line=stripped,
                        package_name=found_pkg or target,
                        pid=found_pid,
                    )
                )
            continue

        # 6. Roblox FLog::Network disconnect codes (attribute via ev.pid, never loose domain tokens)
        if (
            "FLog::Network" in stripped
            or "Disconnect reason received" in stripped
            or "Sending disconnect with reason" in stripped
            or "lost connection with reason" in stripped.lower()
        ):
            disc_m = _FLOG_DISCONNECT_RE.search(stripped)
            if disc_m:
                code = int(disc_m.group(1))
                events.append(
                    LogEvent(
                        kind="network_disconnect",
                        error_code=code,
                        raw_line=stripped,
                        package_name=target,
                        pid=_extract_logcat_pid(stripped),
                    )
                )
                continue

            lost_m = _FLOG_LOST_CONN_RE.search(stripped)
            if lost_m:
                events.append(
                    LogEvent(
                        kind="network_disconnect",
                        error_code=None,
                        raw_line=stripped,
                        package_name=target,
                        pid=_extract_logcat_pid(stripped),
                        detail=lost_m.group(1).strip(),
                    )
                )

    return events


def parse_pm_packages(pm_output: str) -> list[str]:
    """Extract unique Android package names cleanly from `pm list packages` output."""
    if not pm_output:
        return []

    packages: list[str] = []
    seen: set[str] = set()

    for raw_line in pm_output.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("package:"):
            continue
        line = line[len("package:") :].strip()
        # Handle `pm list packages -f`: `/path/to/base.apk=com.roblox.client`
        if "=" in line:
            line = line.rsplit("=", 1)[-1].strip()
        if not _PACKAGE_NAME_RE.match(line):
            continue
        if line not in seen:
            seen.add(line)
            packages.append(line)

    return packages


_QUERY_ACTIVITY_COMPONENT_RE = re.compile(
    rf"^({_PKG_PATTERN})/(\.?[A-Za-z0-9_.$]+)$"
)
_QUERY_COMPONENT_INFO_RE = re.compile(
    rf"ComponentInfo\{{({_PKG_PATTERN})/(\.?[A-Za-z0-9_.$]+)\}}"
)
_QUERY_PACKAGE_NAME_LINE_RE = re.compile(
    rf"^packageName=({_PKG_PATTERN})$"
)
_IGNORED_ACTIVITY_SUFFIXES = (".apk", ".so", ".dex", ".jar", ".oat", ".vdex")


def _looks_like_activity_name(act: str) -> bool:
    if not act or act.lower().endswith(_IGNORED_ACTIVITY_SUFFIXES):
        return False
    return "." in act or act[0].isupper()


def parse_query_activities_packages(raw_output: str) -> list[str]:
    """Extract unique Android package names from `query-activities` output."""
    if not raw_output:
        return []

    packages: list[str] = []
    seen: set[str] = set()

    def _add_pkg(pkg: str) -> None:
        if _PACKAGE_NAME_RE.match(pkg) and pkg not in seen:
            seen.add(pkg)
            packages.append(pkg)

    for raw_line in raw_output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        comp_info = _QUERY_COMPONENT_INFO_RE.search(line)
        if comp_info:
            pkg, act = comp_info.group(1), comp_info.group(2)
            if _looks_like_activity_name(act):
                _add_pkg(pkg)
            continue

        pkg_line = _QUERY_PACKAGE_NAME_LINE_RE.match(line)
        if pkg_line:
            _add_pkg(pkg_line.group(1))
            continue

        if "=" in line or "://" in line:
            continue

        m = _QUERY_ACTIVITY_COMPONENT_RE.match(line)
        if m:
            pkg, act = m.group(1), m.group(2)
            if _looks_like_activity_name(act):
                _add_pkg(pkg)
            continue

        if "/" in line:
            for raw_tok in line.split():
                tok = raw_tok.strip(",;()[]{}")
                tm = _QUERY_ACTIVITY_COMPONENT_RE.match(tok)
                if tm:
                    pkg, act = tm.group(1), tm.group(2)
                    if _looks_like_activity_name(act):
                        _add_pkg(pkg)

    return packages
