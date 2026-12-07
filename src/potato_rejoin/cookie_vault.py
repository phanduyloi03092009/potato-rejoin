"""Root-only WebView `.ROBLOSECURITY` SQLite cookie validator, inspector, and injector."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import tempfile
import threading
import time
from typing import Any, Optional

from potato_rejoin.backends import MockBackend
from potato_rejoin.launcher import validate_package_name
from potato_rejoin.roblox_api import AuthInvalidError

ROBLOX_COOKIE_PREFIX = "_|WARNING:-DO-NOT-SHARE-THIS."
ROBLOX_COOKIE_HOST = ".roblox.com"
ROBLOX_COOKIE_HOSTS = (ROBLOX_COOKIE_HOST, "roblox.com")
ROBLOX_COOKIE_NAME = ".ROBLOSECURITY"
ANDROID_COOKIE_RELATIVE_PATHS = (
    "app_webview/Default/Network/Cookies",
    "app_webview/Default/Cookies",
    "app_webview/Network/Cookies",
    "app_webview/Cookies",
)
_CHROMIUM_EPOCH_OFFSET_SEC = 11644473600
_DEFAULT_KEEP_COOKIE_BACKUPS = 3
_SQLITE_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")


class RootRequiredError(PermissionError):
    """Raised when attempting `/data/data` WebView cookie operations without a root backend."""


class NoValidBackupCookieError(RuntimeError):
    """Raised when no valid unused `.ROBLOSECURITY` cookie remains in a backup pool."""


@dataclass(slots=True)
class CookieInspectResult:
    """Sanitized inspection summary for a `.ROBLOSECURITY` row in Chromium SQLite."""

    db_path: str
    found: bool
    host_key: Optional[str] = None
    name: Optional[str] = None
    masked_value: Optional[str] = None
    value_length: int = 0
    encrypted_value_empty: bool = False
    is_valid_format: bool = False
    expires_utc: Optional[int] = None


@dataclass(slots=True)
class CookieInjectionResult:
    """Outcome of a verified WebView `.ROBLOSECURITY` SQLite injection."""

    target_path: str
    backup_path: str
    action: str  # "updated" or "inserted"
    removed_wal: bool
    removed_shm: bool
    readback_verified: bool
    masked_cookie: str
    removed_journal: bool = False
    owner: Optional[str] = None


@dataclass(slots=True)
class CookieLogoutResult:
    """Outcome of a verified WebView `.ROBLOSECURITY` SQLite logout/deletion."""

    target_path: str
    backup_path: str
    removed_rows: int
    remaining_rows: int
    removed_wal: bool = False
    removed_shm: bool = False
    removed_journal: bool = False
    readback_verified: bool = False
    owner: Optional[str] = None


@dataclass(slots=True)
class CookieExtractResult:
    """Extracted `.ROBLOSECURITY` result from a Chromium WebView SQLite `Cookies` DB."""

    source_path: str
    host_key: str
    name: str
    cookie: str
    masked_cookie: str
    is_valid_format: bool


def validate_roblosecurity(cookie: str) -> bool:
    """Validate `.ROBLOSECURITY` prefix, length, and absence of whitespace/control chars."""
    if not isinstance(cookie, str) or not cookie:
        return False
    if not cookie.startswith(ROBLOX_COOKIE_PREFIX):
        return False
    if any(
        ord(ch) < 33 or ord(ch) >= 127 or ch in (";", '"', "'")
        for ch in cookie
    ):
        return False
    if len(cookie) < 48:
        return False

    if "|_" in cookie[len(ROBLOX_COOKIE_PREFIX) :]:
        token_part = cookie.rsplit("|_", 1)[-1]
        if len(token_part) < 12:
            return False
    else:
        suffix = cookie[len(ROBLOX_COOKIE_PREFIX) :]
        if len(suffix) < 20:
            return False
    return True


_MASKED_COOKIE_PLACEHOLDER_RE = re.compile(r"^.{0,32}\.\.\..*\(len=\d+\)$")
_REDACTED_PLACEHOLDER_RE = re.compile(r"^<redacted(?:\s+len=\d+)?>$")
_SELINUX_CONTEXT_RE = re.compile(
    r"^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+:[A-Za-z0-9_,.:-]+$"
)
_REMOTE_MISSING_FILE_RE = re.compile(
    r"(?:no such file|does not exist|enoent)",
    re.IGNORECASE,
)
_ROTATE_LOCKS_GUARD = threading.Lock()
_ROTATE_LOCKS: dict[str, threading.Lock] = {}


def _get_rotate_lock(used_path: Path) -> threading.Lock:
    try:
        key = str(used_path.resolve())
    except OSError:
        key = os.path.abspath(str(used_path))
    with _ROTATE_LOCKS_GUARD:
        lock = _ROTATE_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _ROTATE_LOCKS[key] = lock
        return lock


def _coerce_sqlite_blob(value: Any) -> bytes:
    """Safely convert a SQLite BLOB/TEXT/None column value into bytes."""
    if value is None:
        return b""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8", errors="surrogateescape")
    return str(value).encode("utf-8", errors="surrogateescape")


def mask_cookie(cookie: str) -> str:
    """Return a non-secret summary of a `.ROBLOSECURITY` cookie for logs/UI."""
    if not isinstance(cookie, str) or len(cookie) <= 40:
        return "<redacted>"
    if not cookie.startswith(ROBLOX_COOKIE_PREFIX):
        return f"<redacted len={len(cookie)}>"
    return f"{cookie[:32]}...{cookie[-6:]} (len={len(cookie)})"


def _is_masked_cookie_placeholder(value: str) -> bool:
    """Return True if *value* is already a redacted/masked cookie summary."""
    text = value.strip()
    if not text or text.startswith(("env:", "file:")):
        return False
    return (
        text == "***"
        or bool(_REDACTED_PLACEHOLDER_RE.fullmatch(text))
        or bool(_MASKED_COOKIE_PLACEHOLDER_RE.fullmatch(text))
    )


def candidate_android_cookie_paths(package_name: str) -> list[str]:
    """Return known Chromium WebView SQLite cookie paths for an Android Roblox package."""
    pkg = validate_package_name(package_name)
    paths = [f"/data/data/{pkg}/{rel}" for rel in ANDROID_COOKIE_RELATIVE_PATHS]
    paths.extend(f"/data/user/0/{pkg}/{rel}" for rel in ANDROID_COOKIE_RELATIVE_PATHS)
    return paths


def _chromium_utc_micros(offset_seconds: int = 0) -> int:
    return int((time.time() + _CHROMIUM_EPOCH_OFFSET_SEC + offset_seconds) * 1_000_000)


def _timestamp_tag() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")


def _default_value_for_column(col_name: str, col_type: str, cookie: str) -> Any:
    now_us = _chromium_utc_micros(0)
    expires_us = _chromium_utc_micros(365 * 24 * 3600)
    defaults: dict[str, Any] = {
        "creation_utc": now_us,
        "host_key": ROBLOX_COOKIE_HOST,
        "top_frame_site_key": "",
        "name": ROBLOX_COOKIE_NAME,
        "value": cookie,
        "encrypted_value": b"",
        "path": "/",
        "expires_utc": expires_us,
        "is_secure": 1,
        "is_httponly": 1,
        "last_access_utc": now_us,
        "has_expires": 1,
        "is_persistent": 1,
        "priority": 1,
        "samesite": 0,
        "source_scheme": 2,
        "source_port": 443,
        "last_update_utc": now_us,
        "has_cross_site_ancestor": 0,
    }
    if col_name in defaults:
        return defaults[col_name]
    upper_type = (col_type or "").upper()
    if "BLOB" in upper_type:
        return b""
    if "INT" in upper_type:
        return 0
    if "REAL" in upper_type or "FLOA" in upper_type or "DOUB" in upper_type:
        return 0.0
    return ""


def inspect_cookie_sqlite(db_path: str | Path) -> CookieInspectResult:
    """Inspect `.ROBLOSECURITY` inside a local Chromium WebView SQLite `Cookies` DB."""
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(f"SQLite cookie database not found: {path}")

    conn = sqlite3.connect(str(path))
    try:
        cur = conn.cursor()
        cols = {row[1] for row in cur.execute("PRAGMA table_info(cookies)").fetchall()}
        if not {"host_key", "name", "value", "encrypted_value"}.issubset(cols):
            raise ValueError(f"Database {path} does not have a valid Chromium cookies schema")

        select_cols = "host_key, name, value, encrypted_value"
        if "expires_utc" in cols:
            select_cols += ", expires_utc"

        order_clauses = [
            "CASE WHEN COALESCE(value, '') != '' THEN 0 ELSE 1 END",
            "CASE WHEN host_key = ? THEN 0 ELSE 1 END",
        ]
        if "last_update_utc" in cols:
            order_clauses.append("last_update_utc DESC")
        order_clauses.append("rowid DESC")

        row = cur.execute(
            f"SELECT {select_cols} FROM cookies "
            "WHERE host_key IN (?, ?) AND name = ? "
            f"ORDER BY {', '.join(order_clauses)} LIMIT 1",
            (ROBLOX_COOKIE_HOST, "roblox.com", ROBLOX_COOKIE_NAME, ROBLOX_COOKIE_HOST),
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        return CookieInspectResult(db_path=str(path), found=False)

    host_key, name, value, encrypted_value = row[0], row[1], row[2] or "", row[3]
    expires_utc = int(row[4]) if len(row) > 4 and row[4] is not None else None
    enc_bytes = _coerce_sqlite_blob(encrypted_value)

    return CookieInspectResult(
        db_path=str(path),
        found=True,
        host_key=host_key,
        name=name,
        masked_value=mask_cookie(value),
        value_length=len(value),
        encrypted_value_empty=(len(enc_bytes) == 0),
        is_valid_format=validate_roblosecurity(value),
        expires_utc=expires_utc,
    )


def _sqlite_sidecar_paths(path: Path) -> tuple[Path, Path, Path]:
    return Path(f"{path}-wal"), Path(f"{path}-shm"), Path(f"{path}-journal")


def _backup_local_sqlite_files(path: Path, backup_path: str) -> None:
    shutil.copy2(path, backup_path)
    wal_path, shm_path, journal_path = _sqlite_sidecar_paths(path)
    if wal_path.is_file():
        shutil.copy2(wal_path, f"{backup_path}-wal")
    if shm_path.is_file():
        shutil.copy2(shm_path, f"{backup_path}-shm")
    if journal_path.is_file():
        shutil.copy2(journal_path, f"{backup_path}-journal")


def _prune_local_cookie_backups(path: Path, *, keep: int = _DEFAULT_KEEP_COOKIE_BACKUPS) -> None:
    """Keep only the newest *keep* local ``<name>.bak.*`` backups and delete older ones."""
    if keep < 0:
        return
    prefix = f"{path.name}.bak."
    try:
        candidates = [
            entry
            for entry in path.parent.iterdir()
            if entry.name.startswith(prefix)
            and not entry.name.endswith(_SQLITE_SIDECAR_SUFFIXES)
            and entry.is_file()
        ]
    except OSError:
        return
    if len(candidates) <= keep:
        return
    candidates.sort(key=lambda p: p.name, reverse=True)
    for stale in candidates[keep:]:
        for target in (
            stale,
            Path(f"{stale}-wal"),
            Path(f"{stale}-shm"),
            Path(f"{stale}-journal"),
        ):
            try:
                target.unlink()
            except OSError:
                pass


def _prune_remote_cookie_backups(
    backend: Any,
    remote_path: str,
    *,
    keep: int = _DEFAULT_KEEP_COOKIE_BACKUPS,
) -> None:
    """Best-effort prune of old remote ``Cookies.bak.*`` files keeping newest *keep*."""
    if keep < 0:
        return
    q_prefix = shlex.quote(f"{remote_path}.bak.")
    cmd = (
        "LC_ALL=C; export LC_ALL; "
        f"n=0; for f in {q_prefix}*; do "
        'case "$f" in *-wal|*-shm|*-journal) continue;; esac; '
        '[ -f "$f" ] || continue; n=$((n+1)); done; '
        f'if [ "$n" -gt {int(keep)} ]; then r=$((n-{int(keep)})); '
        f"for f in {q_prefix}*; do "
        'case "$f" in *-wal|*-shm|*-journal) continue;; esac; '
        '[ -f "$f" ] || continue; '
        'rm -f -- "$f" "$f-wal" "$f-shm" "$f-journal"; '
        'r=$((r-1)); [ "$r" -le 0 ] && break; done; fi'
    )
    try:
        backend.run_shell(cmd, timeout=10.0)
    except Exception:
        pass


def _checkpoint_sqlite(conn: sqlite3.Connection) -> bool:
    """Checkpoint WAL frames cleanly before unlinking sidecars.

    Returns ``True`` when the database is in WAL mode (``log >= 0``).
    Raises ``RuntimeError`` when any frame could not be checkpointed (e.g. busy reader).
    """
    try:
        row = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    except sqlite3.DatabaseError as exc:
        raise RuntimeError(f"SQLite WAL checkpoint failed: {exc}") from exc
    if row is None or len(row) < 3:
        return False
    busy, log_frames, checkpointed = int(row[0]), int(row[1]), int(row[2])
    if busy != 0 or log_frames != checkpointed:
        raise RuntimeError(
            "SQLite WAL checkpoint incomplete "
            f"(busy={busy}, log={log_frames}, checkpointed={checkpointed}); "
            "refusing to remove -wal sidecar"
        )
    return log_frames >= 0


def _clear_local_sqlite_sidecars(path: Path) -> tuple[bool, bool, bool]:
    removed_wal = False
    removed_shm = False
    removed_journal = False
    wal_path, shm_path, journal_path = _sqlite_sidecar_paths(path)
    if wal_path.exists():
        wal_path.unlink()
        removed_wal = True
    if shm_path.exists():
        shm_path.unlink()
        removed_shm = True
    if journal_path.exists():
        journal_path.unlink()
        removed_journal = True
    return removed_wal, removed_shm, removed_journal


def inject_cookie_sqlite(
    db_path: str | Path,
    cookie: str,
    *,
    create_backup: bool = True,
) -> CookieInjectionResult:
    """Inject plaintext `.ROBLOSECURITY` into a local Chromium WebView SQLite `Cookies` file.

    Creates a pre-mutation `.bak` copy (including `-wal` if present), opens SQLite with
    `-wal` intact so uncheckpointed WAL writes are preserved, updates/deduplicates
    `.roblox.com`/`roblox.com`, checkpoints and closes SQLite, clears `-wal`/`-shm`/`-journal`
    sidecars afterwards, and verifies readback.
    """
    if not validate_roblosecurity(cookie):
        raise ValueError("Invalid .ROBLOSECURITY cookie format")

    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(f"SQLite cookie database not found: {path}")

    backup_path = f"{path}.bak.{_timestamp_tag()}"
    if create_backup:
        _backup_local_sqlite_files(path, backup_path)

    wal_path, shm_path, journal_path = _sqlite_sidecar_paths(path)
    had_wal = wal_path.exists()
    had_shm = shm_path.exists()
    had_journal = journal_path.exists()

    conn = sqlite3.connect(str(path))
    try:
        cur = conn.cursor()
        pragma_rows = cur.execute("PRAGMA table_info(cookies)").fetchall()
        if not pragma_rows:
            raise ValueError(f"Table `cookies` missing in {path}")

        col_info = [(r[1], r[2], bool(r[3]), r[4], bool(r[5])) for r in pragma_rows]
        col_names = {c[0] for c in col_info}
        required = {"host_key", "name", "value", "encrypted_value"}
        if not required.issubset(col_names):
            missing = sorted(required - col_names)
            raise ValueError(f"Table `cookies` missing required columns: {missing}")

        matching_rows = cur.execute(
            "SELECT rowid, host_key FROM cookies "
            "WHERE host_key IN (?, ?) AND name = ? "
            "ORDER BY CASE WHEN host_key = ? THEN 0 ELSE 1 END, rowid ASC",
            (ROBLOX_COOKIE_HOST, "roblox.com", ROBLOX_COOKIE_NAME, ROBLOX_COOKIE_HOST),
        ).fetchall()

        now_us = _chromium_utc_micros(0)
        expires_us = _chromium_utc_micros(365 * 24 * 3600)

        if matching_rows:
            keep_rowid = matching_rows[0][0]
            if len(matching_rows) > 1:
                dup_rowids = [r[0] for r in matching_rows[1:]]
                placeholders = ", ".join("?" for _ in dup_rowids)
                cur.execute(
                    f"DELETE FROM cookies WHERE rowid IN ({placeholders})",
                    dup_rowids,
                )

            assignments = ["host_key = ?", "value = ?", "encrypted_value = ?"]
            params: list[Any] = [ROBLOX_COOKIE_HOST, cookie, b""]
            if "path" in col_names:
                assignments.append("path = ?")
                params.append("/")
            if "is_secure" in col_names:
                assignments.append("is_secure = ?")
                params.append(1)
            if "is_httponly" in col_names:
                assignments.append("is_httponly = ?")
                params.append(1)
            if "last_access_utc" in col_names:
                assignments.append("last_access_utc = ?")
                params.append(now_us)
            if "last_update_utc" in col_names:
                assignments.append("last_update_utc = ?")
                params.append(now_us)
            if "expires_utc" in col_names:
                assignments.append("expires_utc = ?")
                params.append(expires_us)
            if "has_expires" in col_names:
                assignments.append("has_expires = ?")
                params.append(1)
            if "is_persistent" in col_names:
                assignments.append("is_persistent = ?")
                params.append(1)
            if "top_frame_site_key" in col_names:
                assignments.append("top_frame_site_key = ?")
                params.append("")
            if "has_cross_site_ancestor" in col_names:
                assignments.append("has_cross_site_ancestor = ?")
                params.append(0)

            params.append(keep_rowid)
            cur.execute(
                f"UPDATE cookies SET {', '.join(assignments)} WHERE rowid = ?",
                params,
            )
            action = "updated"
        else:
            insert_cols: list[str] = []
            insert_vals: list[Any] = []
            must_set = {
                "creation_utc",
                "host_key",
                "top_frame_site_key",
                "name",
                "value",
                "encrypted_value",
                "path",
                "expires_utc",
                "is_secure",
                "is_httponly",
                "last_access_utc",
                "has_expires",
                "is_persistent",
                "priority",
                "samesite",
                "source_scheme",
                "source_port",
                "last_update_utc",
                "has_cross_site_ancestor",
            }
            creation_us = now_us
            if "creation_utc" in col_names:
                while (
                    cur.execute(
                        "SELECT 1 FROM cookies WHERE creation_utc = ? LIMIT 1",
                        (creation_us,),
                    ).fetchone()
                    is not None
                ):
                    creation_us += 1
            pk_count = sum(1 for row in col_info if row[4])
            for cname, ctype, notnull, dflt_val, is_pk in col_info:
                if (
                    is_pk
                    and pk_count == 1
                    and (ctype or "").strip().upper() == "INTEGER"
                    and cname not in must_set
                ):
                    continue
                if cname in must_set or (notnull and dflt_val is None):
                    insert_cols.append(cname)
                    if cname == "creation_utc":
                        insert_vals.append(creation_us)
                    else:
                        insert_vals.append(_default_value_for_column(cname, ctype, cookie))

            placeholders = ", ".join("?" for _ in insert_cols)
            cur.execute(
                f"INSERT INTO cookies ({', '.join(insert_cols)}) VALUES ({placeholders})",
                insert_vals,
            )
            action = "inserted"

        conn.commit()
        was_wal = _checkpoint_sqlite(conn)
    finally:
        conn.close()

    if was_wal and wal_path.exists() and wal_path.stat().st_size > 0:
        raise RuntimeError(
            f"SQLite WAL sidecar {wal_path} remained non-empty after checkpoint; refusing to delete"
        )
    _clear_local_sqlite_sidecars(path)
    removed_wal = had_wal and not wal_path.exists()
    removed_shm = had_shm and not shm_path.exists()
    removed_journal = had_journal and not journal_path.exists()

    # Re-open fresh connection to verify persisted readback.
    verify_conn = sqlite3.connect(str(path))
    try:
        rows = verify_conn.execute(
            "SELECT host_key, value, encrypted_value FROM cookies "
            "WHERE host_key IN (?, ?) AND name = ?",
            (ROBLOX_COOKIE_HOST, "roblox.com", ROBLOX_COOKIE_NAME),
        ).fetchall()
    finally:
        verify_conn.close()

    if len(rows) != 1:
        raise RuntimeError(
            f"Cookie verification readback failed: expected 1 row, found {len(rows)}"
        )
    persisted_host = rows[0][0]
    persisted_value = rows[0][1]
    persisted_enc = _coerce_sqlite_blob(rows[0][2])
    if persisted_host != ROBLOX_COOKIE_HOST or persisted_value != cookie or persisted_enc != b"":
        raise RuntimeError("Cookie verification readback failed: persisted value/encrypted_value mismatch")

    if create_backup:
        _prune_local_cookie_backups(path)

    return CookieInjectionResult(
        target_path=str(path),
        backup_path=backup_path if create_backup else "",
        action=action,
        removed_wal=removed_wal,
        removed_shm=removed_shm,
        readback_verified=True,
        masked_cookie=mask_cookie(cookie),
        removed_journal=removed_journal,
    )


def logout_cookie_sqlite(
    db_path: str | Path,
    *,
    create_backup: bool = True,
) -> CookieLogoutResult:
    """Delete `.ROBLOSECURITY` rows from a local Chromium WebView SQLite `Cookies` file."""
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(f"SQLite cookie database not found: {path}")

    backup_path = f"{path}.bak.{_timestamp_tag()}"
    if create_backup:
        _backup_local_sqlite_files(path, backup_path)

    wal_path, shm_path, journal_path = _sqlite_sidecar_paths(path)
    had_wal = wal_path.exists()
    had_shm = shm_path.exists()
    had_journal = journal_path.exists()

    conn = sqlite3.connect(str(path))
    try:
        cur = conn.cursor()
        pragma_rows = cur.execute("PRAGMA table_info(cookies)").fetchall()
        if not pragma_rows:
            raise ValueError(f"Table `cookies` missing in {path}")

        col_names = {r[1] for r in pragma_rows}
        required = {"host_key", "name"}
        if not required.issubset(col_names):
            missing = sorted(required - col_names)
            raise ValueError(f"Table `cookies` missing required columns: {missing}")

        cur.execute(
            "DELETE FROM cookies WHERE host_key IN (?, ?) AND name = ?",
            (ROBLOX_COOKIE_HOST, "roblox.com", ROBLOX_COOKIE_NAME),
        )
        removed_rows = int(cur.rowcount) if cur.rowcount is not None and cur.rowcount >= 0 else 0
        conn.commit()
        was_wal = _checkpoint_sqlite(conn)
    finally:
        conn.close()

    if was_wal and wal_path.exists() and wal_path.stat().st_size > 0:
        raise RuntimeError(
            f"SQLite WAL sidecar {wal_path} remained non-empty after checkpoint; refusing to delete"
        )
    _clear_local_sqlite_sidecars(path)
    removed_wal = had_wal and not wal_path.exists()
    removed_shm = had_shm and not shm_path.exists()
    removed_journal = had_journal and not journal_path.exists()

    verify_conn = sqlite3.connect(str(path))
    try:
        row = verify_conn.execute(
            "SELECT COUNT(*) FROM cookies WHERE host_key IN (?, ?) AND name = ?",
            (ROBLOX_COOKIE_HOST, "roblox.com", ROBLOX_COOKIE_NAME),
        ).fetchone()
    finally:
        verify_conn.close()

    remaining_rows = int(row[0]) if row is not None else 0
    if remaining_rows != 0:
        raise RuntimeError(
            f"Logout verification readback failed: {remaining_rows} .ROBLOSECURITY rows remain"
        )

    if create_backup:
        _prune_local_cookie_backups(path)

    return CookieLogoutResult(
        target_path=str(path),
        backup_path=backup_path if create_backup else "",
        removed_rows=removed_rows,
        remaining_rows=remaining_rows,
        removed_wal=removed_wal,
        removed_shm=removed_shm,
        removed_journal=removed_journal,
        readback_verified=True,
    )


def _ensure_root_backend(backend: Optional[Any]) -> None:
    if backend is None:
        raise RootRequiredError("Root backend is required for Android /data/data cookie access")
    if not getattr(backend, "can_access_appdata", False):
        backend_name = getattr(backend, "name", type(backend).__name__)
        raise RootRequiredError(
            f"Backend '{backend_name}' does not have /data/data root privileges "
            "(Shizuku/ADB UID 2000 and Termux non-root cannot access WebView Cookies)."
        )


def _resolve_android_cookie_path(backend: Any, package_name: str) -> str:
    for candidate in candidate_android_cookie_paths(package_name):
        res = backend.run_shell(f"test -f {shlex.quote(candidate)} && echo FOUND")
        if res.returncode == 0 and "FOUND" in res.stdout:
            return candidate
    raise FileNotFoundError(
        f"No WebView Cookies database found for {package_name} in {candidate_android_cookie_paths(package_name)}"
    )


def _clear_remote_sqlite_sidecars(backend: Any, remote_path: str) -> tuple[bool, bool, bool]:
    wal_path = f"{remote_path}-wal"
    shm_path = f"{remote_path}-shm"
    journal_path = f"{remote_path}-journal"
    wal_check = backend.run_shell(f"test -e {shlex.quote(wal_path)} && echo YES")
    shm_check = backend.run_shell(f"test -e {shlex.quote(shm_path)} && echo YES")
    journal_check = backend.run_shell(f"test -e {shlex.quote(journal_path)} && echo YES")
    removed_wal = "YES" in wal_check.stdout
    removed_shm = "YES" in shm_check.stdout
    removed_journal = "YES" in journal_check.stdout
    rm_res = backend.run_shell(
        f"rm -f {shlex.quote(wal_path)} {shlex.quote(shm_path)} {shlex.quote(journal_path)}"
    )
    if getattr(rm_res, "timed_out", False) or getattr(rm_res, "returncode", 1) != 0:
        raise RuntimeError(
            f"Failed clearing remote SQLite sidecars for {remote_path}: "
            f"{getattr(rm_res, 'stderr', '')}"
        )
    return removed_wal, removed_shm, removed_journal


def _resolve_android_owner_spec(backend: Any, pkg: str, remote_path: str) -> str:
    q_remote = shlex.quote(remote_path)
    owner_res = backend.run_shell(f"stat -c '%u:%g' {q_remote}")
    stat_spec = ""
    if getattr(owner_res, "returncode", 1) == 0:
        cand = str(getattr(owner_res, "stdout", "") or "").strip()
        if re.fullmatch(r"\d+:\d+", cand):
            stat_spec = cand
    if stat_spec and stat_spec != "0:0":
        return stat_spec

    dump_res = backend.run_shell(f"dumpsys package {shlex.quote(pkg)}", timeout=10.0)
    if getattr(dump_res, "returncode", 1) == 0:
        dump_out = str(getattr(dump_res, "stdout", "") or "")
        match = re.search(r"\buserId=(\d+)\b", dump_out) or re.search(r"\bappId=(\d+)\b", dump_out)
        if match:
            uid = match.group(1)
            return f"{uid}:{uid}"
    return stat_spec


def _resolve_android_selinux_context(backend: Any, remote_path: str) -> str:
    """Capture original SELinux context (incl. MCS categories) via ``stat -c '%C'`` or ``ls -Z``."""
    q_remote = shlex.quote(remote_path)
    res: Any = None
    try:
        res = backend.run_shell(f"stat -c '%C' {q_remote}")
    except Exception:
        res = None
    if res is not None and not getattr(res, "timed_out", False) and getattr(res, "returncode", 1) == 0:
        cand = str(getattr(res, "stdout", "") or "").strip()
        if _SELINUX_CONTEXT_RE.fullmatch(cand):
            return cand
    try:
        ls_res = backend.run_shell(f"ls -Z {q_remote}")
    except Exception:
        return ""
    if getattr(ls_res, "timed_out", False) or getattr(ls_res, "returncode", 1) != 0:
        return ""
    for line in str(getattr(ls_res, "stdout", "") or "").splitlines():
        for token in line.split():
            if _SELINUX_CONTEXT_RE.fullmatch(token):
                return token
    return ""


def _apply_android_cookie_permissions(
    backend: Any,
    remote_path: str,
    owner_spec: str,
    *,
    selinux_context: str = "",
) -> None:
    q_remote = shlex.quote(remote_path)
    if owner_spec:
        chown_res = backend.run_shell(f"chown {shlex.quote(owner_spec)} {q_remote}")
        if getattr(chown_res, "timed_out", False) or getattr(chown_res, "returncode", 1) != 0:
            raise RuntimeError(
                f"Failed to chown {remote_path} to {owner_spec}: {chown_res.stderr}"
            )
    if selinux_context:
        q_ctx = shlex.quote(selinux_context)
        selinux_cmd = f"(chcon {q_ctx} {q_remote} 2>/dev/null || restorecon {q_remote} 2>/dev/null || true)"
    else:
        selinux_cmd = f"(restorecon {q_remote} 2>/dev/null || true)"
    perm_res = backend.run_shell(f"chmod 600 {q_remote} && {selinux_cmd}")
    if getattr(perm_res, "timed_out", False) or getattr(perm_res, "returncode", 1) != 0:
        raise RuntimeError(
            f"Failed to apply chmod 600 / SELinux context on {remote_path}: {perm_res.stderr}"
        )


def _decode_remote_base64(raw_b64: str, *, context: str) -> bytes:
    """Decode remote `base64` command stdout strictly, raising `RuntimeError` on corruption."""
    compact = "".join((raw_b64 or "").split())
    try:
        return base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RuntimeError(f"Failed to decode base64 {context}: {exc}") from exc


def _pull_remote_optional_bytes(
    backend: Any,
    remote_path: str,
    *,
    timeout: float = 15.0,
) -> Optional[bytes]:
    """Read an optional remote file via plain `base64 <path>` (compatible with MockBackend).

    Returns ``None`` only when the remote file is absent (non-zero return code without
    timeout) or empty. Raises ``RuntimeError`` on timeout or corrupt base64 so WAL or
    journal sidecars are never silently discarded.
    """
    res = backend.run_shell(f"base64 {shlex.quote(remote_path)}", timeout=timeout)
    if getattr(res, "timed_out", False):
        raise RuntimeError(f"Timed out reading optional remote file {remote_path}")
    if getattr(res, "returncode", 1) != 0:
        stderr_text = str(getattr(res, "stderr", "") or "").strip()
        if not stderr_text or _REMOTE_MISSING_FILE_RE.search(stderr_text):
            return None
        raise RuntimeError(
            f"Failed reading optional remote file {remote_path}: {stderr_text}"
        )
    raw_b64 = (getattr(res, "stdout", "") or "").strip()
    if not raw_b64:
        return None
    return _decode_remote_base64(raw_b64, context=f"optional remote file {remote_path}")


def _run_android_cookie_sqlite_op(
    pkg: str,
    backend: Any,
    db_path: Optional[str | Path],
    transform_fn: Any,
    *,
    op_label: str,
) -> tuple[str, str, str, tuple[bool, bool, bool], Any]:
    # Stop Roblox so WebView releases SQLite WAL/SHM/JOURNAL locks cleanly.
    stop_res = backend.force_stop(pkg)
    if getattr(stop_res, "timed_out", False) or getattr(stop_res, "returncode", 1) != 0:
        raise RuntimeError(f"Failed to force-stop {pkg} before {op_label}: {stop_res.stderr}")

    remote_path = str(db_path) if db_path is not None else _resolve_android_cookie_path(backend, pkg)
    q_remote = shlex.quote(remote_path)
    backup_remote = f"{remote_path}.bak.{_timestamp_tag()}"
    q_backup = shlex.quote(backup_remote)

    owner_spec = _resolve_android_owner_spec(backend, pkg, remote_path)
    selinux_context = _resolve_android_selinux_context(backend, remote_path)

    # Create pre-mutation backup and pull Cookies + sidecars BEFORE deleting remote sidecars.
    bak_res = backend.run_shell(f"cp -p {q_remote} {q_backup}")
    if getattr(bak_res, "timed_out", False) or bak_res.returncode != 0:
        raise RuntimeError(f"Failed to create remote cookie backup {backup_remote}: {bak_res.stderr}")

    pull_res: Any = backend.run_shell(f"base64 {q_remote}", timeout=20.0)
    if getattr(pull_res, "timed_out", False) or pull_res.returncode != 0 or not pull_res.stdout.strip():
        raise RuntimeError(f"Failed to read remote Cookies DB {remote_path}: {pull_res.stderr}")

    raw_bytes = _decode_remote_base64(
        pull_res.stdout,
        context=f"remote Cookies DB {remote_path}",
    )
    pull_res = None
    wal_bytes = _pull_remote_optional_bytes(backend, f"{remote_path}-wal", timeout=15.0)
    shm_bytes = _pull_remote_optional_bytes(backend, f"{remote_path}-shm", timeout=15.0)
    journal_bytes = _pull_remote_optional_bytes(backend, f"{remote_path}-journal", timeout=15.0)
    has_wal = wal_bytes is not None
    has_journal = journal_bytes is not None
    is_mock = isinstance(backend, MockBackend)

    if has_wal and not is_mock:
        wal_bak_res = backend.run_shell(
            f"cp -p {shlex.quote(remote_path + '-wal')} {shlex.quote(backup_remote + '-wal')}"
        )
        if getattr(wal_bak_res, "timed_out", False) or getattr(wal_bak_res, "returncode", 1) != 0:
            raise RuntimeError(
                f"Failed to create remote cookie WAL backup {backup_remote}-wal: "
                f"{getattr(wal_bak_res, 'stderr', '')}"
            )
    if has_journal and not is_mock:
        jrn_bak_res = backend.run_shell(
            f"cp -p {shlex.quote(remote_path + '-journal')} {shlex.quote(backup_remote + '-journal')}"
        )
        if getattr(jrn_bak_res, "timed_out", False) or getattr(jrn_bak_res, "returncode", 1) != 0:
            raise RuntimeError(
                f"Failed to create remote cookie journal backup {backup_remote}-journal: "
                f"{getattr(jrn_bak_res, 'stderr', '')}"
            )

    def _restore_remote_from_backup() -> str:
        try:
            if is_mock:
                with tempfile.TemporaryDirectory(prefix="potato_cookie_restore_") as rdir:
                    restore_db = Path(rdir) / "Cookies.restore"
                    restore_db.write_bytes(raw_bytes)
                    push_bak = backend.push_file(restore_db, remote_path)
                    if wal_bytes is not None:
                        restore_wal = Path(rdir) / "Cookies.restore-wal"
                        restore_wal.write_bytes(wal_bytes)
                        backend.push_file(restore_wal, f"{remote_path}-wal")
                    if journal_bytes is not None:
                        restore_jrn = Path(rdir) / "Cookies.restore-journal"
                        restore_jrn.write_bytes(journal_bytes)
                        backend.push_file(restore_jrn, f"{remote_path}-journal")
                    try:
                        backend.run_shell(f"rm -f {shlex.quote(remote_path + '-shm')}", timeout=10.0)
                    except Exception:
                        pass
                    if not push_bak.ok:
                        return f" (backup restore failed: {push_bak.stderr})"
                return f" (restored from {backup_remote})"

            rest_res = backend.run_shell(f"cp -p {q_backup} {q_remote}", timeout=15.0)
            if getattr(rest_res, "timed_out", False) or rest_res.returncode != 0:
                return f" (backup restore failed: {rest_res.stderr})"
            try:
                stale_targets = [shlex.quote(f"{remote_path}-shm")]
                if not has_wal:
                    stale_targets.append(shlex.quote(f"{remote_path}-wal"))
                if not has_journal:
                    stale_targets.append(shlex.quote(f"{remote_path}-journal"))
                backend.run_shell(f"rm -f {' '.join(stale_targets)}", timeout=10.0)
            except Exception:
                pass
            sidecar_errors: list[str] = []
            if has_wal:
                wal_rest = backend.run_shell(
                    f"test -f {shlex.quote(backup_remote + '-wal')} && "
                    f"cp -p {shlex.quote(backup_remote + '-wal')} {shlex.quote(remote_path + '-wal')}",
                    timeout=10.0,
                )
                if getattr(wal_rest, "timed_out", False) or getattr(wal_rest, "returncode", 1) != 0:
                    wal_err = str(getattr(wal_rest, "stderr", "") or "").strip() or "restore failed"
                    sidecar_errors.append(f"-wal: {wal_err}")
            if has_journal:
                jrn_rest = backend.run_shell(
                    f"test -f {shlex.quote(backup_remote + '-journal')} && "
                    f"cp -p {shlex.quote(backup_remote + '-journal')} {shlex.quote(remote_path + '-journal')}",
                    timeout=10.0,
                )
                if getattr(jrn_rest, "timed_out", False) or getattr(jrn_rest, "returncode", 1) != 0:
                    jrn_err = str(getattr(jrn_rest, "stderr", "") or "").strip() or "restore failed"
                    sidecar_errors.append(f"-journal: {jrn_err}")
            restore_targets = [remote_path]
            if has_wal:
                restore_targets.append(f"{remote_path}-wal")
            if has_journal:
                restore_targets.append(f"{remote_path}-journal")
            for target_file in restore_targets:
                try:
                    _apply_android_cookie_permissions(
                        backend,
                        target_file,
                        owner_spec,
                        selinux_context=selinux_context,
                    )
                except Exception:
                    pass
            if sidecar_errors:
                return (
                    f" (partial restore from {backup_remote}; "
                    f"sidecar restore failed: {'; '.join(sidecar_errors)})"
                )
            return f" (restored from {backup_remote})"
        except Exception as restore_exc:
            return f" (backup restore failed: {restore_exc})"

    with tempfile.TemporaryDirectory(prefix="potato_cookie_") as tmpdir:
        local_db = Path(tmpdir) / "Cookies"
        local_db.write_bytes(raw_bytes)
        if wal_bytes is not None:
            (Path(tmpdir) / "Cookies-wal").write_bytes(wal_bytes)
        if shm_bytes is not None:
            (Path(tmpdir) / "Cookies-shm").write_bytes(shm_bytes)
        if journal_bytes is not None:
            (Path(tmpdir) / "Cookies-journal").write_bytes(journal_bytes)
        if is_mock and not backend.path_exists(backup_remote):
            orig_backup = Path(tmpdir) / "Cookies.bak"
            orig_backup.write_bytes(raw_bytes)
            backend.push_file(orig_backup, backup_remote)
            if wal_bytes is not None:
                orig_wal = Path(tmpdir) / "Cookies.bak-wal"
                orig_wal.write_bytes(wal_bytes)
                backend.push_file(orig_wal, f"{backup_remote}-wal")
            if journal_bytes is not None:
                orig_jrn = Path(tmpdir) / "Cookies.bak-journal"
                orig_jrn.write_bytes(journal_bytes)
                backend.push_file(orig_jrn, f"{backup_remote}-journal")

        if not is_mock:
            raw_bytes = b""
            wal_bytes = None
            journal_bytes = None
        shm_bytes = None

        local_result = transform_fn(local_db)
        updated_bytes = local_db.read_bytes()
        expected_sha256 = hashlib.sha256(updated_bytes).hexdigest()

        if is_mock:
            updated_bytes = b""
            push_res = backend.push_file(local_db, remote_path)
            if not push_res.ok:
                raise RuntimeError(
                    f"Failed pushing updated cookie DB to mock device: {push_res.stderr}"
                )
        else:
            write_stdin_fn = getattr(backend, "write_bytes_stdin", None)
            if callable(write_stdin_fn):
                try:
                    write_res = write_stdin_fn(remote_path, updated_bytes, timeout=20.0)
                except Exception as exc:
                    updated_bytes = b""
                    restore_note = _restore_remote_from_backup()
                    raise RuntimeError(
                        f"Failed writing updated cookie DB on device: {exc}{restore_note}"
                    ) from exc
                updated_bytes = b""
                if getattr(write_res, "timed_out", False) or getattr(write_res, "returncode", 1) != 0:
                    restore_note = _restore_remote_from_backup()
                    raise RuntimeError(
                        f"Failed writing updated cookie DB on device: "
                        f"{getattr(write_res, 'stderr', '')}{restore_note}"
                    )
            else:
                encoded_payload = base64.b64encode(updated_bytes).decode("ascii")
                updated_bytes = b""
                tmp_remote = f"{remote_path}.tmp.{_timestamp_tag()}"
                q_tmp = shlex.quote(tmp_remote)
                dec_remote = f"{tmp_remote}.dec"
                q_dec = shlex.quote(dec_remote)

                # Stream base64 in safe chunks via shell to avoid ARG_MAX limits on Android.
                chunk_size = 16384
                init_res = backend.run_shell(f": > {q_tmp}")
                if getattr(init_res, "timed_out", False) or init_res.returncode != 0:
                    raise RuntimeError(f"Failed to prepare temp DB on device: {init_res.stderr}")

                tmp_pending = True
                try:
                    for offset in range(0, len(encoded_payload), chunk_size):
                        chunk = encoded_payload[offset : offset + chunk_size]
                        app_res = backend.run_shell(f"printf '%s' {shlex.quote(chunk)} >> {q_tmp}")
                        if getattr(app_res, "timed_out", False) or app_res.returncode != 0:
                            raise RuntimeError(
                                f"Failed streaming cookie DB chunk to device: {app_res.stderr}"
                            )
                    encoded_payload = ""

                    try:
                        decode_res = backend.run_shell(
                            f"base64 -d {q_tmp} > {q_dec} && rm -f {q_tmp}",
                            timeout=20.0,
                        )
                    except Exception as exc:
                        restore_note = _restore_remote_from_backup()
                        raise RuntimeError(
                            f"Failed decoding updated cookie DB on device: {exc}{restore_note}"
                        ) from exc

                    if getattr(decode_res, "timed_out", False) or decode_res.returncode != 0:
                        restore_note = _restore_remote_from_backup()
                        raise RuntimeError(
                            f"Failed decoding updated cookie DB on device: "
                            f"{decode_res.stderr}{restore_note}"
                        )

                    try:
                        mv_res = backend.run_shell(
                            f"mv -f {q_dec} {q_remote}",
                            timeout=15.0,
                        )
                    except Exception as exc:
                        restore_note = _restore_remote_from_backup()
                        raise RuntimeError(
                            f"Failed installing decoded cookie DB on device: {exc}{restore_note}"
                        ) from exc

                    if getattr(mv_res, "timed_out", False) or getattr(mv_res, "returncode", 1) != 0:
                        restore_note = _restore_remote_from_backup()
                        raise RuntimeError(
                            f"Failed installing decoded cookie DB on device: "
                            f"{getattr(mv_res, 'stderr', '')}{restore_note}"
                        )

                    # Compatibility fallback for mock/stub shell handlers that treat `mv -f` as a no-op.
                    dec_check = backend.run_shell(f"test -f {q_dec} && echo FOUND")
                    if getattr(dec_check, "returncode", 1) == 0:
                        try:
                            cp_res = backend.run_shell(f"cp -p {q_dec} {q_remote}", timeout=15.0)
                        except Exception as exc:
                            restore_note = _restore_remote_from_backup()
                            raise RuntimeError(
                                f"Failed installing decoded cookie DB on device: {exc}{restore_note}"
                            ) from exc
                        if (
                            getattr(cp_res, "timed_out", False)
                            or getattr(cp_res, "returncode", 1) != 0
                        ):
                            restore_note = _restore_remote_from_backup()
                            raise RuntimeError(
                                f"Failed installing decoded cookie DB on device: "
                                f"{getattr(cp_res, 'stderr', '')}{restore_note}"
                            )
                    else:
                        tmp_pending = False
                finally:
                    if tmp_pending:
                        try:
                            backend.run_shell(f"rm -f {q_tmp} {q_dec}")
                        except Exception:
                            pass

    # Clear stale remote sidecars ONLY after local sqlite3 checkpoint/close and push succeeded.
    try:
        sidecars = _clear_remote_sqlite_sidecars(backend, remote_path)
        _apply_android_cookie_permissions(
            backend,
            remote_path,
            owner_spec,
            selinux_context=selinux_context,
        )
    except Exception as exc:
        restore_note = _restore_remote_from_backup()
        raise RuntimeError(f"{exc}{restore_note}") from exc

    # Readback verify written DB matches expected SHA-256 on device (fall back to `base64` if `sha256sum` is absent).
    verify_res = backend.run_shell(f"sha256sum {q_remote}")
    verify_out = str(getattr(verify_res, "stdout", "") or "").strip()
    has_sha256_digest = (
        not getattr(verify_res, "timed_out", False)
        and getattr(verify_res, "returncode", 1) == 0
        and bool(re.search(r"\b[0-9a-f]{64}\b", verify_out.lower()))
    )
    if has_sha256_digest:
        readback_ok = expected_sha256 in verify_out.lower()
        readback_detail = f"{verify_res.stdout} {verify_res.stderr}".strip()
    else:
        readback_res = backend.run_shell(f"base64 {q_remote}", timeout=20.0)
        if (
            getattr(readback_res, "timed_out", False)
            or getattr(readback_res, "returncode", 1) != 0
            or not (getattr(readback_res, "stdout", "") or "").strip()
        ):
            readback_ok = False
            readback_detail = (
                f"sha256sum={verify_res.stdout} {verify_res.stderr}; "
                f"base64={readback_res.stdout} {readback_res.stderr}"
            ).strip()
        else:
            try:
                pulled_bytes = _decode_remote_base64(
                    readback_res.stdout,
                    context=f"readback of remote Cookies DB {remote_path}",
                )
            except RuntimeError as exc:
                restore_note = _restore_remote_from_backup()
                raise RuntimeError(f"{exc}{restore_note}") from exc
            pulled_sha256 = hashlib.sha256(pulled_bytes).hexdigest()
            readback_ok = pulled_sha256 == expected_sha256
            readback_detail = f"expected={expected_sha256} actual={pulled_sha256}"

    if not readback_ok:
        restore_note = _restore_remote_from_backup()
        raise RuntimeError(
            f"Remote cookie DB SHA-256 verification failed after push: {readback_detail}{restore_note}"
        )

    if not is_mock:
        _prune_remote_cookie_backups(backend, remote_path)

    return remote_path, backup_remote, owner_spec, sidecars, local_result


def inject_cookie(
    package_name: str,
    cookie: str,
    *,
    backend: Optional[Any] = None,
    db_path: Optional[str | Path] = None,
) -> CookieInjectionResult:
    """Inject `.ROBLOSECURITY` either into a local SQLite path or an Android app via RootBackend.

    Refuses cleanly with `RootRequiredError` whenever a non-root backend is supplied.
    """
    pkg = validate_package_name(package_name)
    if not validate_roblosecurity(cookie):
        raise ValueError("Invalid .ROBLOSECURITY cookie format")

    if backend is not None and not getattr(backend, "can_access_appdata", False):
        _ensure_root_backend(backend)

    # Local direct file path mode (isolated testing or direct local SQLite path)
    if db_path is not None and not str(db_path).startswith(("/data/data/", "/data/user/")):
        return inject_cookie_sqlite(db_path, cookie)

    _ensure_root_backend(backend)

    remote_path, backup_remote, owner_spec, (removed_wal, removed_shm, removed_journal), local_result = (
        _run_android_cookie_sqlite_op(
            pkg,
            backend,
            db_path,
            lambda local_db: inject_cookie_sqlite(local_db, cookie, create_backup=False),
            op_label="cookie injection",
        )
    )

    return CookieInjectionResult(
        target_path=remote_path,
        backup_path=backup_remote,
        action=local_result.action,
        removed_wal=removed_wal,
        removed_shm=removed_shm,
        readback_verified=True,
        masked_cookie=local_result.masked_cookie,
        removed_journal=removed_journal,
        owner=owner_spec or None,
    )


def logout_cookie(
    package_name: str,
    *,
    backend: Optional[Any] = None,
    db_path: Optional[str | Path] = None,
) -> CookieLogoutResult:
    """Remove `.ROBLOSECURITY` rows from a local SQLite DB or an Android app via RootBackend."""
    pkg = validate_package_name(package_name)

    if backend is not None and not getattr(backend, "can_access_appdata", False):
        _ensure_root_backend(backend)

    # Local direct file path mode (isolated testing or direct local SQLite path)
    if db_path is not None and not str(db_path).startswith(("/data/data/", "/data/user/")):
        return logout_cookie_sqlite(db_path)

    _ensure_root_backend(backend)

    remote_path, backup_remote, owner_spec, (removed_wal, removed_shm, removed_journal), local_result = (
        _run_android_cookie_sqlite_op(
            pkg,
            backend,
            db_path,
            lambda local_db: logout_cookie_sqlite(local_db, create_backup=False),
            op_label="cookie logout",
        )
    )

    return CookieLogoutResult(
        target_path=remote_path,
        backup_path=backup_remote,
        removed_rows=local_result.removed_rows,
        remaining_rows=local_result.remaining_rows,
        removed_wal=removed_wal,
        removed_shm=removed_shm,
        removed_journal=removed_journal,
        readback_verified=True,
        owner=owner_spec or None,
    )


def extract_cookie_sqlite(db_path: str | Path) -> CookieExtractResult:
    """Extract plaintext `.ROBLOSECURITY` from a local Chromium WebView SQLite `Cookies` DB."""
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(f"SQLite cookie database not found: {path}")

    conn = sqlite3.connect(str(path))
    try:
        cur = conn.cursor()
        cols = {row[1] for row in cur.execute("PRAGMA table_info(cookies)").fetchall()}
        if not {"host_key", "name", "value", "encrypted_value"}.issubset(cols):
            raise ValueError(f"Database {path} does not have a valid Chromium cookies schema")

        order_clauses = [
            "CASE WHEN COALESCE(value, '') != '' THEN 0 ELSE 1 END",
            "CASE WHEN host_key = ? THEN 0 ELSE 1 END",
        ]
        if "last_update_utc" in cols:
            order_clauses.append("last_update_utc DESC")
        order_clauses.append("rowid DESC")

        row = cur.execute(
            "SELECT host_key, name, value, encrypted_value FROM cookies "
            "WHERE (host_key = ? OR host_key = ?) AND name = ? "
            f"ORDER BY {', '.join(order_clauses)} LIMIT 1",
            (ROBLOX_COOKIE_HOST, "roblox.com", ROBLOX_COOKIE_NAME, ROBLOX_COOKIE_HOST),
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        raise ValueError(
            f"No {ROBLOX_COOKIE_NAME} cookie found in {path} "
            "(app may be in a guest/logged-out session)"
        )

    host_key = str(row[0] or ROBLOX_COOKIE_HOST)
    name = str(row[1] or ROBLOX_COOKIE_NAME)
    value = str(row[2] or "")
    enc_bytes = _coerce_sqlite_blob(row[3])

    if not value:
        if enc_bytes:
            raise ValueError(
                f"{ROBLOX_COOKIE_NAME} in {path} is encrypted and cannot be extracted in plaintext"
            )
        raise ValueError(f"{ROBLOX_COOKIE_NAME} value is empty in {path}")

    return CookieExtractResult(
        source_path=str(path),
        host_key=host_key,
        name=name,
        cookie=value,
        masked_cookie=mask_cookie(value),
        is_valid_format=validate_roblosecurity(value),
    )


def extract_cookie(
    package_name: str,
    *,
    backend: Optional[Any] = None,
    db_path: Optional[str | Path] = None,
) -> CookieExtractResult:
    """Extract `.ROBLOSECURITY` from a local SQLite DB or an Android app via RootBackend.

    Refuses cleanly with `RootRequiredError` whenever a non-root backend is supplied or
    when accessing `/data/data/<pkg>/...` without root privileges.
    """
    pkg = validate_package_name(package_name)

    if backend is not None and not getattr(backend, "can_access_appdata", False):
        _ensure_root_backend(backend)

    # Local direct file path mode (isolated testing or pre-pulled SQLite file)
    if db_path is not None and not str(db_path).startswith(("/data/data/", "/data/user/")):
        return extract_cookie_sqlite(db_path)

    _ensure_root_backend(backend)

    remote_path = str(db_path) if db_path is not None else _resolve_android_cookie_path(backend, pkg)
    q_remote = shlex.quote(remote_path)

    pull_res: Any = backend.run_shell(f"base64 {q_remote}", timeout=20.0)
    if getattr(pull_res, "timed_out", False) or pull_res.returncode != 0 or not pull_res.stdout.strip():
        raise RuntimeError(f"Failed to read remote Cookies DB {remote_path}: {pull_res.stderr}")

    raw_bytes = _decode_remote_base64(
        pull_res.stdout,
        context=f"remote Cookies DB {remote_path}",
    )
    pull_res = None

    wal_bytes = _pull_remote_optional_bytes(backend, f"{remote_path}-wal", timeout=15.0)
    journal_bytes = _pull_remote_optional_bytes(backend, f"{remote_path}-journal", timeout=15.0)

    with tempfile.TemporaryDirectory(prefix="potato_cookie_extract_") as tmpdir:
        local_db = Path(tmpdir) / "Cookies"
        local_db.write_bytes(raw_bytes)
        raw_bytes = b""
        if wal_bytes:
            (Path(tmpdir) / "Cookies-wal").write_bytes(wal_bytes)
        wal_bytes = None
        if journal_bytes:
            (Path(tmpdir) / "Cookies-journal").write_bytes(journal_bytes)
        journal_bytes = None
        result = extract_cookie_sqlite(local_db)
        result.source_path = remote_path
        return result


def _strip_cookie_prefix(raw_value: str) -> str:
    cleaned = raw_value.strip()
    prefix = f"{ROBLOX_COOKIE_NAME}="
    if cleaned.startswith(prefix):
        cleaned = cleaned[len(prefix) :].strip()
    return cleaned


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def hash_cookie_token(cookie: str) -> str:
    """Return a lowercase SHA-256 hex digest for *cookie* without exposing the raw secret."""
    if not isinstance(cookie, str):
        raise TypeError(f"cookie must be a str, got {type(cookie).__name__}")
    normalized = _strip_cookie_prefix(cookie)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _write_cookie_file_0600(path: Path, cookie: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        try:
            handle = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
        except Exception:
            os.close(fd)
            raise
        with handle:
            handle.write(cookie + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def _load_used_cookie_hashes(used_path: Path) -> set[str]:
    if not used_path.is_file():
        return set()
    used: set[str] = set()
    raw_text = used_path.read_text(encoding="utf-8-sig")
    for raw_line in raw_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        token = stripped.split()[0].lower()
        if _SHA256_HEX_RE.match(token):
            used.add(token)
    return used


def _append_used_cookie_hashes_0600(
    used_path: Path,
    hashes: Sequence[str],
    *,
    existing_hashes: Optional[set[str]] = None,
) -> None:
    seen = (
        set(existing_hashes)
        if existing_hashes is not None
        else _load_used_cookie_hashes(used_path)
    )
    to_append: list[str] = []
    for digest in hashes:
        norm = digest.strip().lower()
        if _SHA256_HEX_RE.match(norm) and norm not in seen:
            seen.add(norm)
            to_append.append(norm)
    if not to_append:
        return

    used_path.parent.mkdir(parents=True, exist_ok=True)
    need_leading_newline = False
    if used_path.is_file():
        with used_path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            if fh.tell() > 0:
                fh.seek(-1, os.SEEK_END)
                if fh.read(1) != b"\n":
                    need_leading_newline = True

    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    fd = os.open(str(used_path), flags, 0o600)
    try:
        try:
            handle = os.fdopen(fd, "a", encoding="utf-8", newline="\n")
        except Exception:
            os.close(fd)
            raise
        with handle:
            if need_leading_newline:
                handle.write("\n")
            for digest in to_append:
                handle.write(digest + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    finally:
        try:
            os.chmod(used_path, 0o600)
        except OSError:
            pass


def _parse_auth_user_info(
    user_info: Any,
) -> tuple[Optional[int], Optional[str], Optional[str]]:
    if not isinstance(user_info, Mapping):
        return None, None, None
    raw_uid = user_info.get("id")
    user_id: Optional[int]
    if isinstance(raw_uid, int) and not isinstance(raw_uid, bool):
        user_id = raw_uid
    elif isinstance(raw_uid, str) and raw_uid.strip().isascii() and raw_uid.strip().isdigit():
        user_id = int(raw_uid.strip())
    else:
        user_id = None

    raw_name = user_info.get("name")
    username = (
        str(raw_name).strip() if raw_name is not None and str(raw_name).strip() else None
    )

    raw_display = user_info.get("displayName")
    display_name = (
        str(raw_display).strip()
        if raw_display is not None and str(raw_display).strip()
        else None
    )
    return user_id, username, display_name


_CSI_ESCAPE_RE = re.compile(
    r"\x1b\[[0-9;?<>=]*[A-Za-z~@]"
    r"|\^\[\[[0-9;?<>=]*[A-Za-z~@]"
    r"|\[(?:200|201)~"
    r"|\[<[0-9;]+[Mm]"
)
_BRACKETED_PASTE_MARKER_RE = re.compile(r"(?:\x1b|\^\[)?\[(?:200|201)~")
_FIELD_QUOTED_HEAD_RE = re.compile(r'^(?:"[^"]*"|\'[^\']*\')\s*[:|]')


def _strip_matching_outer_quotes(value: str) -> str:
    text = value.strip()
    while (
        len(text) >= 2
        and text[0] == text[-1]
        and text[0] in ('"', "'")
        and not _FIELD_QUOTED_HEAD_RE.match(text)
    ):
        text = text[1:-1].strip().lstrip("\ufeff").strip()
    return text


def _strip_single_trailing_paste_tilde(
    text: str,
    *,
    had_paste_marker: bool,
) -> tuple[str, bool]:
    if had_paste_marker and text.endswith("~"):
        return text[:-1].rstrip(), True
    return text, False


def parse_account_entry_line(raw_line: str) -> tuple[str, Optional[str]]:
    """Parse raw cookie, `.ROBLOSECURITY=...`, `TK:MK:CK`, `TK|MK|CK`, or `TK:CK`.

    Strips XTerm bracketed-paste / mouse CSI escapes (`\\x1b[200~`, `\\x1b[201~`,
    `\\x1b[...]`, literal `^[[200~` / `^[[201~`, and matching trailing stray `~`)
    as well as matching outer quotes around the line or cookie value. Returns
    ``(cookie, username_hint)`` after validating the cookie with
    ``validate_roblosecurity``. Any plaintext password (`MK`) is discarded
    immediately and never stored, logged, or returned.
    """
    if not isinstance(raw_line, str):
        raise ValueError("Account entry line must be a string")

    had_paste_marker = bool(_BRACKETED_PASTE_MARKER_RE.search(raw_line))
    stripped_tilde = False
    text = _CSI_ESCAPE_RE.sub("", raw_line)
    text = text.strip().lstrip("\ufeff").strip()
    text, did_strip = _strip_single_trailing_paste_tilde(text, had_paste_marker=had_paste_marker)
    stripped_tilde = stripped_tilde or did_strip
    text = _strip_matching_outer_quotes(text)
    if not stripped_tilde:
        text, did_strip = _strip_single_trailing_paste_tilde(text, had_paste_marker=had_paste_marker)
        stripped_tilde = stripped_tilde or did_strip
    text = _strip_matching_outer_quotes(text)

    if not text or text.startswith("#"):
        raise ValueError("Empty or comment line is not a valid .ROBLOSECURITY entry")

    cookie_idx = text.find(ROBLOX_COOKIE_PREFIX)
    if cookie_idx < 0:
        raise ValueError("Line does not contain a valid .ROBLOSECURITY cookie")

    cookie = text[cookie_idx:].strip()

    if cookie_idx == 0:
        if had_paste_marker and not stripped_tilde and cookie.endswith("~"):
            cookie = cookie[:-1].strip()
        if cookie.endswith(";"):
            cookie = cookie[:-1].strip()
        if not validate_roblosecurity(cookie):
            raise ValueError("Invalid .ROBLOSECURITY cookie format")
        return cookie, None

    head = text[:cookie_idx].rstrip()
    cookie_eq = f"{ROBLOX_COOKIE_NAME}="

    if cookie.endswith(";"):
        cookie = cookie[:-1].strip()

    if cookie.endswith(('"', "'")):
        quote = cookie[-1]
        if head.endswith(quote):
            head = head[:-1].rstrip()
            cookie = cookie[:-1].strip()
        elif head.endswith(cookie_eq) and head[: -len(cookie_eq)].rstrip().endswith(quote):
            before_eq = head[: -len(cookie_eq)].rstrip()[:-1].rstrip()
            head = f"{before_eq}{cookie_eq}"
            cookie = cookie[:-1].strip()

    if had_paste_marker and not stripped_tilde and cookie.endswith("~"):
        cookie = cookie[:-1].strip()

    if not validate_roblosecurity(cookie):
        raise ValueError("Invalid .ROBLOSECURITY cookie format")

    had_cookie_eq = False
    if head.endswith(cookie_eq):
        had_cookie_eq = True
        before_eq = head[: -len(cookie_eq)].rstrip()
        if not before_eq:
            return cookie, None
        head = before_eq

    if had_cookie_eq and head.lower() == "cookie:":
        return cookie, None

    if not head.endswith((":", "|")):
        raise ValueError("Invalid account/cookie entry separator")

    meta = head[:-1]
    meta_lstrip = meta.lstrip()
    if meta_lstrip.startswith(('"', "'")):
        quote_ch = meta_lstrip[0]
        close_idx = meta_lstrip.find(quote_ch, 1)
        if close_idx < 0:
            raise ValueError("Unmatched quote in account/cookie entry")
        after_quote = meta_lstrip[close_idx + 1 :].lstrip()
        if after_quote and after_quote[0] not in (":", "|"):
            raise ValueError("Unmatched quote in account/cookie entry")
        tk = meta_lstrip[: close_idx + 1]
    else:
        tk = re.split(r"[:|]", meta, maxsplit=1)[0]

    tk_clean = _strip_matching_outer_quotes(tk)
    if tk_clean and (tk_clean[0] in ('"', "'") or tk_clean[-1] in ('"', "'")):
        raise ValueError("Unmatched quote in account/cookie entry")
    username_hint = tk_clean.strip() or None
    return cookie, username_hint


def load_account_entries_from_file(path: str | Path) -> list[dict[str, Optional[str]]]:
    """Read `.ROBLOSECURITY` and `TK:MK:CK` lines from *path*, ignoring blanks/`#` comments.

    Returns ``[{"cookie": ..., "username_hint": ...}, ...]`` without retaining passwords.
    """
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"Cookie file not found: {target}")

    entries: list[dict[str, Optional[str]]] = []
    raw_text = target.read_text(encoding="utf-8-sig")
    for lineno, raw_line in enumerate(raw_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            cookie, username_hint = parse_account_entry_line(stripped)
        except ValueError:
            raise ValueError(
                f"Line {lineno} in {target}: invalid .ROBLOSECURITY cookie format"
            ) from None
        entries.append({"cookie": cookie, "username_hint": username_hint})
    return entries


def load_cookies_from_file(path: str | Path) -> list[str]:
    """Read `.ROBLOSECURITY` lines from *path*, ignoring blanks/`#` comments and validating each."""
    return [str(entry["cookie"]) for entry in load_account_entries_from_file(path)]


def _sanitize_file_stem(raw_name: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", (raw_name or fallback).strip()).strip("._")
    return cleaned or fallback


def _maybe_write_cookie_file(
    dest_dir: Optional[Path],
    filename_stem: str,
    cookie: str,
) -> tuple[Optional[str], Optional[str]]:
    if dest_dir is None:
        return None, None
    cookie_file = dest_dir / f"{filename_stem}.cookie"
    _write_cookie_file_0600(cookie_file, cookie)
    cookie_file_str = str(cookie_file)
    return cookie_file_str, f"file:{cookie_file_str}"


def _verify_cookie_with_client(
    cookie: str,
    masked: str,
    auth_client: Any,
    *,
    allow_offline_fallback: bool,
    offline_status: str,
    username_hint: Optional[str] = None,
) -> tuple[bool, str, Optional[int], Optional[int], Optional[str], Optional[str], Optional[str]]:
    """Verify *cookie* via *auth_client*, handling 401 rejection vs transient offline fallback."""
    if auth_client is None:
        return True, offline_status, None, None, username_hint, None, None

    try:
        user_info = auth_client.check_cookie_authenticated(cookie)
    except Exception as exc:
        status_code = getattr(exc, "status_code", None)
        is_unauthorized = isinstance(exc, AuthInvalidError) or status_code == 401
        err_msg = str(exc).replace(cookie, masked)
        if is_unauthorized:
            return (
                False,
                "unauthorized",
                status_code if status_code is not None else 401,
                None,
                None,
                None,
                err_msg,
            )
        if allow_offline_fallback:
            return (
                True,
                offline_status,
                status_code,
                None,
                username_hint,
                None,
                err_msg,
            )
        return False, "error", status_code, None, None, None, err_msg

    user_id, api_username, display_name = _parse_auth_user_info(user_info)
    return True, "valid", 200, user_id, api_username or username_hint, display_name, None


def _assert_valid_auth_client(auth_client: Any, *, allow_none: bool) -> None:
    if auth_client is None:
        if allow_none:
            return
        raise ValueError(
            "auth_client must provide a callable check_cookie_authenticated(cookie) method"
        )
    if not callable(getattr(auth_client, "check_cookie_authenticated", None)):
        raise ValueError(
            "auth_client must provide a callable check_cookie_authenticated(cookie) method"
        )


def batch_import_and_verify_cookies(
    cookies: Sequence[str],
    auth_client: Any,
    *,
    out_dir: Optional[str | Path] = None,
    prefix: str = "acc",
    include_raw: bool = False,
) -> list[dict[str, Any]]:
    """Verify cookies via `auth_client.check_cookie_authenticated` and optionally write `0600` files.

    Never exposes the raw `.ROBLOSECURITY` secret inside returned summary dicts unless
    `include_raw=True` is explicitly passed.
    """
    _assert_valid_auth_client(auth_client, allow_none=False)

    safe_prefix = _sanitize_file_stem(prefix, "acc")
    dest_dir = Path(out_dir) if out_dir is not None else None
    results: list[dict[str, Any]] = []

    for idx, raw_cookie in enumerate(cookies, start=1):
        acc_id = f"{safe_prefix}-{idx}"
        if not isinstance(raw_cookie, str):
            entry: dict[str, Any] = {
                "index": idx,
                "account_id": acc_id,
                "valid": False,
                "status": "invalid_format",
                "status_code": None,
                "user_id": None,
                "username": None,
                "display_name": None,
                "masked_cookie": "<redacted>",
                "cookie_file": None,
                "cookie_ref": None,
                "error": "Cookie entry must be a string",
            }
            results.append(entry)
            continue

        cookie = _strip_cookie_prefix(raw_cookie)
        masked = mask_cookie(cookie)
        if not validate_roblosecurity(cookie):
            entry = {
                "index": idx,
                "account_id": acc_id,
                "valid": False,
                "status": "invalid_format",
                "status_code": None,
                "user_id": None,
                "username": None,
                "display_name": None,
                "masked_cookie": masked,
                "cookie_file": None,
                "cookie_ref": None,
                "error": "Invalid .ROBLOSECURITY cookie format",
            }
            if include_raw:
                entry["cookie"] = cookie
            results.append(entry)
            continue

        ok, status, status_code, user_id, username, display_name, err_msg = (
            _verify_cookie_with_client(
                cookie,
                masked,
                auth_client,
                allow_offline_fallback=False,
                offline_status="error",
            )
        )
        cookie_file_str, cookie_ref = (
            _maybe_write_cookie_file(dest_dir, acc_id, cookie) if ok else (None, None)
        )

        entry = {
            "index": idx,
            "account_id": acc_id,
            "valid": ok,
            "status": status,
            "status_code": status_code,
            "user_id": user_id,
            "username": username,
            "display_name": display_name,
            "masked_cookie": masked,
            "cookie_file": cookie_file_str,
            "cookie_ref": cookie_ref,
            "error": err_msg,
        }
        if include_raw:
            entry["cookie"] = cookie
        results.append(entry)

    return results


def batch_import_account_entries(
    entries: Sequence[str | Mapping[str, Any]],
    auth_client: Any,
    *,
    out_dir: Optional[str | Path] = None,
    prefix: str = "acc",
    include_raw: bool = False,
    allow_offline_fallback: bool = True,
) -> list[dict[str, Any]]:
    """Verify string cookies or `{"cookie", "username_hint"}` entries with optional offline fallback.

    Accepts raw cookies, `.ROBLOSECURITY=...`, `TK:MK:CK`, `TK|MK|CK`, `TK:CK`, or dict entries.
    HTTP 401 always fails (`valid=False, status="unauthorized"`), while non-401 API/network errors
    preserve format-valid cookies (`valid=True, status="offline_unverified"`) when
    ``allow_offline_fallback=True``.
    """
    _assert_valid_auth_client(auth_client, allow_none=allow_offline_fallback)

    safe_prefix = _sanitize_file_stem(prefix, "acc")
    dest_dir = Path(out_dir) if out_dir is not None else None
    results: list[dict[str, Any]] = []

    for idx, item in enumerate(entries, start=1):
        acc_id = f"{safe_prefix}-{idx}"
        raw_entry: Any
        explicit_hint: Optional[str] = None

        if isinstance(item, str):
            raw_entry = item
        elif isinstance(item, Mapping):
            raw_entry = item.get("cookie")
            raw_hint = item.get("username_hint")
            if isinstance(raw_hint, str) and raw_hint.strip():
                explicit_hint = raw_hint.strip()
        else:
            results.append(
                {
                    "index": idx,
                    "account_id": acc_id,
                    "valid": False,
                    "status": "invalid_format",
                    "status_code": None,
                    "user_id": None,
                    "username": None,
                    "username_hint": None,
                    "display_name": None,
                    "masked_cookie": "<redacted>",
                    "cookie_file": None,
                    "cookie_ref": None,
                    "error": "Account entry must be a string or mapping",
                }
            )
            continue

        if not isinstance(raw_entry, str):
            results.append(
                {
                    "index": idx,
                    "account_id": acc_id,
                    "valid": False,
                    "status": "invalid_format",
                    "status_code": None,
                    "user_id": None,
                    "username": None,
                    "username_hint": explicit_hint,
                    "display_name": None,
                    "masked_cookie": "<redacted>",
                    "cookie_file": None,
                    "cookie_ref": None,
                    "error": "Cookie entry must be a string",
                }
            )
            continue

        try:
            cookie, parsed_hint = parse_account_entry_line(raw_entry)
        except ValueError:
            stripped_raw = raw_entry.strip()
            safe_masked = (
                mask_cookie(stripped_raw)
                if stripped_raw.startswith(ROBLOX_COOKIE_PREFIX)
                else "<redacted>"
            )
            results.append(
                {
                    "index": idx,
                    "account_id": acc_id,
                    "valid": False,
                    "status": "invalid_format",
                    "status_code": None,
                    "user_id": None,
                    "username": None,
                    "username_hint": explicit_hint,
                    "display_name": None,
                    "masked_cookie": safe_masked,
                    "cookie_file": None,
                    "cookie_ref": None,
                    "error": "Invalid .ROBLOSECURITY cookie format",
                }
            )
            continue

        username_hint = explicit_hint or parsed_hint
        masked = mask_cookie(cookie)
        ok, status, status_code, user_id, username, display_name, err_msg = (
            _verify_cookie_with_client(
                cookie,
                masked,
                auth_client,
                allow_offline_fallback=allow_offline_fallback,
                offline_status="offline_unverified",
                username_hint=username_hint,
            )
        )
        cookie_file_str, cookie_ref = (
            _maybe_write_cookie_file(dest_dir, acc_id, cookie) if ok else (None, None)
        )

        entry: dict[str, Any] = {
            "index": idx,
            "account_id": acc_id,
            "valid": ok,
            "status": status,
            "status_code": status_code,
            "user_id": user_id,
            "username": username,
            "username_hint": username_hint,
            "display_name": display_name,
            "masked_cookie": masked,
            "cookie_file": cookie_file_str,
            "cookie_ref": cookie_ref,
            "error": err_msg,
        }
        if include_raw:
            entry["cookie"] = cookie
        results.append(entry)

    return results


def sync_cookies_from_device_clones(
    backend: Any,
    packages: Sequence[str],
    auth_client: Any = None,
    *,
    out_dir: Optional[str | Path] = None,
    verify_api: bool = True,
    include_raw: bool = False,
) -> list[dict[str, Any]]:
    """Extract `.ROBLOSECURITY` cookies from logged-in Android clones on a Root backend.

    Requires ``backend.can_access_appdata`` (raises ``RootRequiredError`` otherwise),
    optionally verifies extracted cookies against ``auth_client`` (falling back to
    ``status="extracted_unverified"`` on transient network/API errors), and optionally
    writes ``0600`` ``<safe_pkg>.cookie`` files inside *out_dir*.
    """
    _ensure_root_backend(backend)
    if verify_api:
        _assert_valid_auth_client(auth_client, allow_none=True)

    dest_dir = Path(out_dir) if out_dir is not None else None
    raw_packages = [packages] if isinstance(packages, str) else list(packages)
    seen_packages: set[str] = set()
    results: list[dict[str, Any]] = []

    for raw_pkg in raw_packages:
        try:
            pkg = validate_package_name(raw_pkg)
        except Exception as exc:
            results.append(
                {
                    "package_name": str(raw_pkg),
                    "ok": False,
                    "status": "invalid_package",
                    "status_code": None,
                    "user_id": None,
                    "username": None,
                    "display_name": None,
                    "cookie_file": None,
                    "cookie_ref": None,
                    "masked_cookie": None,
                    "error": str(exc),
                }
            )
            continue

        if pkg in seen_packages:
            continue
        seen_packages.add(pkg)

        try:
            extracted = extract_cookie(pkg, backend=backend)
        except RootRequiredError:
            raise
        except FileNotFoundError as exc:
            results.append(
                {
                    "package_name": pkg,
                    "ok": False,
                    "status": "not_found",
                    "status_code": None,
                    "user_id": None,
                    "username": None,
                    "display_name": None,
                    "cookie_file": None,
                    "cookie_ref": None,
                    "masked_cookie": None,
                    "error": str(exc),
                }
            )
            continue
        except Exception as exc:
            results.append(
                {
                    "package_name": pkg,
                    "ok": False,
                    "status": "extract_error",
                    "status_code": None,
                    "user_id": None,
                    "username": None,
                    "display_name": None,
                    "cookie_file": None,
                    "cookie_ref": None,
                    "masked_cookie": None,
                    "error": str(exc),
                }
            )
            continue

        cookie = extracted.cookie
        masked = extracted.masked_cookie
        if not extracted.is_valid_format:
            entry: dict[str, Any] = {
                "package_name": pkg,
                "ok": False,
                "status": "invalid_format",
                "status_code": None,
                "user_id": None,
                "username": None,
                "display_name": None,
                "cookie_file": None,
                "cookie_ref": None,
                "masked_cookie": masked,
                "error": "Extracted .ROBLOSECURITY cookie has invalid format",
            }
            if include_raw:
                entry["cookie"] = cookie
            results.append(entry)
            continue

        effective_client = auth_client if verify_api else None
        ok, status, status_code, user_id, username, display_name, err_msg = (
            _verify_cookie_with_client(
                cookie,
                masked,
                effective_client,
                allow_offline_fallback=True,
                offline_status="extracted_unverified",
            )
        )
        safe_pkg = _sanitize_file_stem(pkg, "pkg")
        cookie_file_str, cookie_ref = (
            _maybe_write_cookie_file(dest_dir, safe_pkg, cookie) if ok else (None, None)
        )

        entry = {
            "package_name": pkg,
            "ok": ok,
            "status": status,
            "status_code": status_code,
            "user_id": user_id,
            "username": username,
            "display_name": display_name,
            "cookie_file": cookie_file_str,
            "cookie_ref": cookie_ref,
            "masked_cookie": masked,
            "error": err_msg,
        }
        if include_raw:
            entry["cookie"] = cookie
        results.append(entry)

    return results


def rotate_backup_cookie(
    pool_file: str | Path,
    *,
    auth_client: Any = None,
    out_cookie_file: Optional[str | Path] = None,
    exclude_cookies: Sequence[str] = (),
    exhausted_log_path: Optional[str | Path] = None,
    validate_auth: bool = True,
) -> dict[str, Any]:
    """Select the next valid backup `.ROBLOSECURITY` cookie from *pool_file*.

    Skips *exclude_cookies* and any SHA-256 digests already recorded in
    *exhausted_log_path* (defaults to ``<pool_file>.used``). Records only
    SHA-256 digests in the `.used` sidecar (`0600`), never raw cookies, and
    leaves *pool_file* untouched.
    """
    if validate_auth and auth_client is not None and not callable(
        getattr(auth_client, "check_cookie_authenticated", None)
    ):
        raise ValueError(
            "auth_client must provide a callable check_cookie_authenticated(cookie) method"
        )

    pool_path = Path(pool_file)
    cookies = load_cookies_from_file(pool_path)

    unique_pool: list[tuple[str, str]] = []
    seen_pool_hashes: set[str] = set()
    for cookie in cookies:
        digest = hash_cookie_token(cookie)
        if digest not in seen_pool_hashes:
            seen_pool_hashes.add(digest)
            unique_pool.append((cookie, digest))

    exclude_list = (exclude_cookies,) if isinstance(exclude_cookies, str) else exclude_cookies
    exclude_hashes_ordered: list[str] = []
    exclude_hash_set: set[str] = set()
    for item in exclude_list:
        if isinstance(item, str) and item.strip():
            digest = hash_cookie_token(item)
            if digest not in exclude_hash_set:
                exclude_hash_set.add(digest)
                exclude_hashes_ordered.append(digest)

    used_path = (
        Path(exhausted_log_path)
        if exhausted_log_path is not None
        else Path(f"{pool_path}.used")
    )

    with _get_rotate_lock(used_path):
        used_hashes = _load_used_cookie_hashes(used_path)

        candidates = [
            (cookie, digest)
            for cookie, digest in unique_pool
            if digest not in exclude_hash_set and digest not in used_hashes
        ]

        invalid_401_hashes: list[str] = []
        transient_error_count = 0
        chosen: Optional[str] = None
        chosen_hash: Optional[str] = None
        user_info: Any = None

        for cand, cand_hash in candidates:
            if validate_auth and auth_client is not None:
                try:
                    user_info = auth_client.check_cookie_authenticated(cand)
                except Exception as exc:
                    is_unauthorized = (
                        isinstance(exc, AuthInvalidError)
                        or getattr(exc, "status_code", None) == 401
                    )
                    if is_unauthorized:
                        invalid_401_hashes.append(cand_hash)
                        continue
                    transient_error_count += 1
                    continue

            chosen = cand
            chosen_hash = cand_hash
            break

        if chosen is None or chosen_hash is None:
            if invalid_401_hashes:
                _append_used_cookie_hashes_0600(
                    used_path,
                    invalid_401_hashes,
                    existing_hashes=used_hashes,
                )
            skipped_count = len(unique_pool) - len(candidates)
            raise NoValidBackupCookieError(
                f"No valid backup cookie available in {pool_path} "
                f"(pool={len(unique_pool)}, skipped={skipped_count}, "
                f"unauthorized={len(invalid_401_hashes)}, transient_errors={transient_error_count})"
            )

        cookie_file_str: Optional[str] = None
        cookie_ref: Optional[str] = None
        if out_cookie_file is not None:
            out_path = Path(out_cookie_file)
            _write_cookie_file_0600(out_path, chosen)
            cookie_file_str = str(out_path)
            cookie_ref = f"file:{out_path}"

        hashes_to_record = exclude_hashes_ordered + invalid_401_hashes + [chosen_hash]
        _append_used_cookie_hashes_0600(
            used_path,
            hashes_to_record,
            existing_hashes=used_hashes,
        )

        final_used = used_hashes | set(hashes_to_record)
        remaining_candidates = sum(1 for _, digest in unique_pool if digest not in final_used)

    user_id, username, display_name = _parse_auth_user_info(user_info)

    return {
        "ok": True,
        "cookie": chosen,
        "masked_cookie": mask_cookie(chosen),
        "cookie_file": cookie_file_str,
        "cookie_ref": cookie_ref,
        "user_id": user_id,
        "username": username,
        "display_name": display_name,
        "remaining_candidates": remaining_candidates,
    }


def fix_login_cookie(
    package_name: str,
    cookie: Optional[str] = None,
    *,
    backend: Optional[Any] = None,
    db_path: Optional[str | Path] = None,
    auth_client: Optional[Any] = None,
) -> dict[str, Any]:
    """Repair WebView `.ROBLOSECURITY` SQLite state, ownership, permissions, and optionally re-inject.

    Requires a Root backend (`can_access_appdata=True`) when targeting Android `/data/data`
    paths (raises `RootRequiredError` on non-root backends). Accepts raw cookies,
    `.ROBLOSECURITY=...`, or `TK:MK:CK` / `TK|MK|CK` / `TK:CK` via `parse_account_entry_line`,
    never logging or returning raw cookies or passwords (`MK`).
    """
    pkg = validate_package_name(package_name)
    _assert_valid_auth_client(auth_client, allow_none=True)

    if backend is not None and not getattr(backend, "can_access_appdata", False):
        _ensure_root_backend(backend)

    is_local = db_path is not None and not str(db_path).startswith(("/data/data/", "/data/user/"))
    if not is_local:
        _ensure_root_backend(backend)

    def _result_payload(
        *,
        ok: bool,
        status: str,
        action: str,
        target_path: Optional[str] = None,
        backup_path: Optional[str] = None,
        owner: Optional[str] = None,
        permissions_fixed: bool = False,
        removed_wal: bool = False,
        removed_shm: bool = False,
        removed_journal: bool = False,
        readback_verified: bool = False,
        masked_cookie: Optional[str] = None,
        username_hint: Optional[str] = None,
        auth_checked: bool = False,
        status_code: Optional[int] = None,
        user_id: Optional[int] = None,
        username: Optional[str] = None,
        display_name: Optional[str] = None,
        error: Optional[str] = None,
    ) -> dict[str, Any]:
        return {
            "ok": ok,
            "package_name": pkg,
            "status": status,
            "action": action,
            "target_path": target_path,
            "backup_path": backup_path,
            "owner": owner,
            "permissions_fixed": permissions_fixed,
            "removed_wal": removed_wal,
            "removed_shm": removed_shm,
            "removed_journal": removed_journal,
            "readback_verified": readback_verified,
            "masked_cookie": masked_cookie,
            "username_hint": username_hint,
            "auth_checked": auth_checked,
            "status_code": status_code,
            "user_id": user_id,
            "username": username,
            "display_name": display_name,
            "error": error,
        }

    if cookie is not None:
        try:
            parsed_cookie, username_hint = parse_account_entry_line(cookie)
        except ValueError:
            return _result_payload(
                ok=False,
                status="invalid_format",
                action="rejected",
                target_path=str(db_path) if db_path is not None else None,
                masked_cookie="<redacted>",
                error="Invalid .ROBLOSECURITY cookie format",
            )

        masked = mask_cookie(parsed_cookie)
        auth_checked = auth_client is not None
        (
            auth_ok,
            auth_status,
            status_code,
            user_id,
            api_username,
            display_name,
            err_msg,
        ) = _verify_cookie_with_client(
            parsed_cookie,
            masked,
            auth_client,
            allow_offline_fallback=True,
            offline_status="offline_unverified" if auth_checked else "fixed",
            username_hint=username_hint,
        )
        if not auth_ok:
            return _result_payload(
                ok=False,
                status=auth_status,
                action="rejected",
                target_path=str(db_path) if db_path is not None else None,
                masked_cookie=masked,
                username_hint=username_hint,
                auth_checked=auth_checked,
                status_code=status_code,
                user_id=user_id,
                username=api_username,
                display_name=display_name,
                error=err_msg,
            )

        try:
            inj_res = inject_cookie(pkg, parsed_cookie, backend=backend, db_path=db_path)
        except FileNotFoundError as exc:
            return _result_payload(
                ok=False,
                status="not_found",
                action="failed",
                target_path=str(db_path) if db_path is not None else None,
                masked_cookie=masked,
                username_hint=username_hint,
                auth_checked=auth_checked,
                status_code=status_code,
                user_id=user_id,
                username=api_username,
                display_name=display_name,
                error=str(exc),
            )

        return _result_payload(
            ok=True,
            status=auth_status,
            action=inj_res.action,
            target_path=inj_res.target_path,
            backup_path=inj_res.backup_path or None,
            owner=inj_res.owner,
            permissions_fixed=not is_local,
            removed_wal=inj_res.removed_wal,
            removed_shm=inj_res.removed_shm,
            removed_journal=inj_res.removed_journal,
            readback_verified=inj_res.readback_verified,
            masked_cookie=inj_res.masked_cookie,
            username_hint=username_hint,
            auth_checked=auth_checked,
            status_code=status_code,
            user_id=user_id,
            username=api_username,
            display_name=display_name,
            error=err_msg,
        )

    # cookie is None: stop app (on Android), extract FIRST (including -wal), then repair/re-inject.
    owner_spec = ""
    selinux_context = ""
    initial_wal = False
    initial_shm = False
    initial_journal = False
    if is_local:
        local_path = Path(db_path)  # type: ignore[arg-type]
        if not local_path.is_file():
            return _result_payload(
                ok=False,
                status="not_found",
                action="failed",
                target_path=str(local_path),
                error=f"SQLite cookie database not found: {local_path}",
            )
        target_path = str(local_path)
        wal_p, shm_p, jrn_p = _sqlite_sidecar_paths(local_path)
        initial_wal, initial_shm, initial_journal = wal_p.exists(), shm_p.exists(), jrn_p.exists()
    else:
        stop_res = backend.force_stop(pkg)
        if getattr(stop_res, "timed_out", False) or getattr(stop_res, "returncode", 1) != 0:
            raise RuntimeError(f"Failed to force-stop {pkg} before cookie fix: {stop_res.stderr}")
        try:
            target_path = (
                str(db_path)
                if db_path is not None
                else _resolve_android_cookie_path(backend, pkg)
            )
        except FileNotFoundError as exc:
            return _result_payload(
                ok=False,
                status="not_found",
                action="failed",
                error=str(exc),
            )
        owner_spec = _resolve_android_owner_spec(backend, pkg, target_path)
        selinux_context = _resolve_android_selinux_context(backend, target_path)

    def _finalize_permissions_only() -> bool:
        """Apply owner/mode/SELinux on Android without deleting uncheckpointed WAL/journal."""
        if is_local:
            return False
        _apply_android_cookie_permissions(
            backend,
            target_path,
            owner_spec,
            selinux_context=selinux_context,
        )
        for suffix in _SQLITE_SIDECAR_SUFFIXES:
            sidecar_path = f"{target_path}{suffix}"
            chk = backend.run_shell(f"test -e {shlex.quote(sidecar_path)} && echo YES")
            if "YES" in str(getattr(chk, "stdout", "") or ""):
                _apply_android_cookie_permissions(
                    backend,
                    sidecar_path,
                    owner_spec,
                    selinux_context=selinux_context,
                )
        return True

    try:
        extracted = extract_cookie(pkg, backend=backend, db_path=target_path)
    except FileNotFoundError as exc:
        return _result_payload(
            ok=False,
            status="not_found",
            action="permissions_only",
            target_path=target_path,
            owner=owner_spec or None,
            permissions_fixed=False,
            error=str(exc),
        )
    except ValueError as exc:
        msg = str(exc)
        err_status = "encrypted" if "encrypted" in msg.lower() else "missing_cookie"
        perms_fixed = _finalize_permissions_only()
        return _result_payload(
            ok=False,
            status=err_status,
            action="permissions_only",
            target_path=target_path,
            owner=owner_spec or None,
            permissions_fixed=perms_fixed,
            removed_wal=False,
            removed_shm=False,
            removed_journal=False,
            error=msg,
        )

    if not extracted.is_valid_format:
        perms_fixed = _finalize_permissions_only()
        return _result_payload(
            ok=False,
            status="invalid_format",
            action="permissions_only",
            target_path=target_path,
            owner=owner_spec or None,
            permissions_fixed=perms_fixed,
            removed_wal=False,
            removed_shm=False,
            removed_journal=False,
            masked_cookie=extracted.masked_cookie,
            error="Extracted .ROBLOSECURITY cookie has invalid format",
        )

    inj_res = inject_cookie(pkg, extracted.cookie, backend=backend, db_path=target_path)
    permissions_fixed = not is_local
    auth_checked = auth_client is not None
    (
        auth_ok,
        auth_status,
        status_code,
        user_id,
        api_username,
        display_name,
        err_msg,
    ) = _verify_cookie_with_client(
        extracted.cookie,
        inj_res.masked_cookie,
        auth_client,
        allow_offline_fallback=True,
        offline_status="offline_unverified" if auth_checked else "repaired",
    )

    if is_local:
        wp, sp, jp = _sqlite_sidecar_paths(Path(target_path))
        rep_wal = bool(inj_res.removed_wal or (initial_wal and not wp.exists()))
        rep_shm = bool(inj_res.removed_shm or (initial_shm and not sp.exists()))
        rep_journal = bool(inj_res.removed_journal or (initial_journal and not jp.exists()))
    else:
        rep_wal = inj_res.removed_wal
        rep_shm = inj_res.removed_shm
        rep_journal = inj_res.removed_journal

    return _result_payload(
        ok=auth_ok,
        status=auth_status,
        action=inj_res.action,
        target_path=inj_res.target_path,
        backup_path=inj_res.backup_path or None,
        owner=inj_res.owner or (owner_spec or None),
        permissions_fixed=permissions_fixed,
        removed_wal=rep_wal,
        removed_shm=rep_shm,
        removed_journal=rep_journal,
        readback_verified=inj_res.readback_verified,
        masked_cookie=inj_res.masked_cookie,
        auth_checked=auth_checked,
        status_code=status_code,
        user_id=user_id,
        username=api_username,
        display_name=display_name,
        error=err_msg,
    )
