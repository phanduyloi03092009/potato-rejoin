"""Build a standalone compressed Python zipapp (`dist/potato-rejoin.pyz`)."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import stat
import sys
import tempfile
from typing import Optional, Sequence
import zipfile

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ZIPAPP_RELATIVE = Path("dist") / "potato-rejoin.pyz"
ZIPAPP_INTERPRETER = "/usr/bin/env python3"
ZIPAPP_ENTRYPOINT = "potato_rejoin.cli:main"
REPRODUCIBLE_ZIP_DATE_TIME = (2025, 1, 1, 0, 0, 0)
ZIPAPP_COMPRESS_LEVEL = 9
_IGNORED_SUFFIXES = (".pyc", ".pyo")
_BRIDGE_ARCNAME = "potato_rejoin/data/potato_bridge.luau"


def _render_main_stub(entrypoint: str) -> bytes:
    """Render zipapp ``__main__.py`` forwarding exit code from ``module:callable``."""
    module_name, sep, func_name = entrypoint.partition(":")
    if not sep or not module_name.strip() or not func_name.strip():
        raise ValueError(f"Invalid zipapp entrypoint (expected 'module:callable'): {entrypoint!r}")
    mod_clean = module_name.strip()
    fn_clean = func_name.strip()
    if not all(part.isidentifier() for part in mod_clean.split(".")):
        raise ValueError(f"Invalid zipapp entrypoint module: {mod_clean!r}")
    if not all(part.isidentifier() for part in fn_clean.split(".")):
        raise ValueError(f"Invalid zipapp entrypoint callable: {fn_clean!r}")
    source = (
        "# -*- coding: utf-8 -*-\n"
        f"import {mod_clean}\n"
        'if __name__ == "__main__":\n'
        f"    raise SystemExit({mod_clean}.{fn_clean}())\n"
    )
    return source.encode("utf-8")


def _make_zip_info(arcname: str, *, mode: int = 0o644) -> zipfile.ZipInfo:
    """Create a deterministic ``ZipInfo`` entry (ZIP_DEFLATED; never BZIP2/LZMA for zipimport)."""
    info = zipfile.ZipInfo(filename=arcname, date_time=REPRODUCIBLE_ZIP_DATE_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = ((stat.S_IFREG | (mode & 0o7777)) & 0xFFFF) << 16
    return info


def _iter_package_files(src_pkg: Path) -> list[tuple[str, Path]]:
    """Collect sorted package file entries without ``__pycache__`` or empty directories."""
    entries: list[tuple[str, Path]] = []
    for root_dir, dirnames, filenames in os.walk(src_pkg):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        root_path = Path(root_dir)
        for fname in sorted(filenames):
            if fname.endswith(_IGNORED_SUFFIXES):
                continue
            full_path = root_path / fname
            rel_posix = full_path.relative_to(src_pkg).as_posix()
            arcname = f"potato_rejoin/{rel_posix}"
            if arcname == _BRIDGE_ARCNAME:
                continue
            entries.append((arcname, full_path))
    entries.sort(key=lambda item: item[0])
    return entries


def build_zipapp(
    output_path: Optional[str | Path] = None,
    *,
    project_root: Optional[str | Path] = None,
) -> Path:
    """Stream `src/potato_rejoin` + `lua/potato_bridge.luau` into a deterministic `.pyz`."""
    root = Path(project_root).resolve() if project_root is not None else PROJECT_ROOT
    src_pkg = root / "src" / "potato_rejoin"
    if not src_pkg.is_dir():
        raise FileNotFoundError(f"Package directory not found: {src_pkg}")

    bridge_src = root / "lua" / "potato_bridge.luau"
    if not bridge_src.is_file():
        raise FileNotFoundError(f"Luau bridge template not found: {bridge_src}")

    out_path = (
        Path(output_path).resolve()
        if output_path is not None
        else (root / DEFAULT_ZIPAPP_RELATIVE).resolve()
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)

    main_bytes = _render_main_stub(ZIPAPP_ENTRYPOINT)
    bridge_bytes = bridge_src.read_bytes()
    pkg_entries = _iter_package_files(src_pkg)
    shebang = f"#!{ZIPAPP_INTERPRETER}\n".encode("utf-8")

    # Combine all entries in deterministic sorted order (no directory entries, no temp copytree).
    all_entries: list[tuple[str, Optional[Path], Optional[bytes]]] = [
        (arcname, full_path, None) for arcname, full_path in pkg_entries
    ]
    all_entries.append((_BRIDGE_ARCNAME, None, bridge_bytes))
    all_entries.append(("__main__.py", None, main_bytes))
    all_entries.sort(key=lambda item: item[0])

    tmp_archive: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(out_path.parent),
            prefix=f".{out_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_archive = Path(handle.name)
            handle.write(shebang)
            with zipfile.ZipFile(
                handle,
                mode="w",
                compression=zipfile.ZIP_DEFLATED,
                compresslevel=ZIPAPP_COMPRESS_LEVEL,
            ) as zf:
                for arcname, full_path, raw_bytes in all_entries:
                    payload = raw_bytes if raw_bytes is not None else full_path.read_bytes()  # type: ignore[union-attr]
                    zf.writestr(
                        _make_zip_info(arcname),
                        payload,
                        compress_type=zipfile.ZIP_DEFLATED,
                        compresslevel=ZIPAPP_COMPRESS_LEVEL,
                    )

        if os.name != "nt":
            os.chmod(tmp_archive, 0o755)
        os.replace(tmp_archive, out_path)
        tmp_archive = None
    finally:
        if tmp_archive is not None:
            try:
                tmp_archive.unlink()
            except OSError:
                pass

    return out_path


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI parser for `scripts/build_zipapp.py`."""
    parser = argparse.ArgumentParser(
        description="Build a standalone executable potato-rejoin.pyz zipapp archive.",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Output .pyz path (default: dist/potato-rejoin.pyz)",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint for building the Potato Rejoin zipapp."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        out_path = build_zipapp(args.output)
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"Error building zipapp: {exc}", file=sys.stderr)
        return 1

    size_bytes = out_path.stat().st_size
    print(f"Built zipapp: {out_path} ({size_bytes} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
