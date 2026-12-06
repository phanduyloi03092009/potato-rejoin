"""Build a standalone compressed Python zipapp (`dist/potato-rejoin.pyz`)."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import sys
import tempfile
from typing import Optional, Sequence
import zipapp

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ZIPAPP_RELATIVE = Path("dist") / "potato-rejoin.pyz"
ZIPAPP_INTERPRETER = "/usr/bin/env python3"
ZIPAPP_ENTRYPOINT = "potato_rejoin.cli:main"


def build_zipapp(
    output_path: Optional[str | Path] = None,
    *,
    project_root: Optional[str | Path] = None,
) -> Path:
    """Package `src/potato_rejoin` + `lua/potato_bridge.luau` into a compressed `.pyz`."""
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

    with tempfile.TemporaryDirectory(prefix="potato_zipapp_stage_") as tmpdir:
        staging_root = Path(tmpdir) / "staging"
        staging_root.mkdir(parents=True, exist_ok=True)
        staged_pkg = staging_root / "potato_rejoin"

        shutil.copytree(
            src_pkg,
            staged_pkg,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )

        # Refresh bundled bridge template directly from lua/potato_bridge.luau (preserving LF bytes).
        data_dir = staged_pkg / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        (data_dir / "potato_bridge.luau").write_bytes(bridge_src.read_bytes())

        tmp_archive: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=str(out_path.parent),
                prefix=f".{out_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as handle:
                tmp_archive = Path(handle.name)

            zipapp.create_archive(
                staging_root,
                target=tmp_archive,
                interpreter=ZIPAPP_INTERPRETER,
                main=ZIPAPP_ENTRYPOINT,
                compressed=True,
            )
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
    except (OSError, ValueError, zipapp.ZipAppError) as exc:
        print(f"Error building zipapp: {exc}", file=sys.stderr)
        return 1

    size_bytes = out_path.stat().st_size
    print(f"Built zipapp: {out_path} ({size_bytes} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
