#!/usr/bin/env python3
"""Bundle Macro Checker into a standalone app via PyInstaller."""
from __future__ import annotations

import os
import platform
import sys
from pathlib import Path

try:
    import PyInstaller.__main__  # type: ignore
except ImportError as exc:  # pragma: no cover - tooling guard
    raise SystemExit(
        "PyInstaller is required. Install it with `pip install pyinstaller`."
    ) from exc

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "macrochecker_mac.py"
DIST_DIR = ROOT / "dist"
BUILD_DIR = ROOT / "build"
SPEC_DIR = ROOT / "packaging"
APP_NAME = "MacroChecker"


def collect_datas() -> list[tuple[str, str]]:
    datas: list[tuple[str, str]] = []
    try:
        import tkinterdnd2  # type: ignore

        package_dir = Path(tkinterdnd2.__file__).resolve().parent
        datas.append((str(package_dir), "tkinterdnd2"))
    except Exception:  # pragma: no cover - optional dependency
        pass
    return datas


def build() -> None:
    if not SCRIPT.exists():
        raise SystemExit(f"Cannot find analyzer script at {SCRIPT}")

    datas = collect_datas()
    sep = ";" if os.name == "nt" else ":"
    add_data_args = [f"--add-data={src}{sep}{dest}" for src, dest in datas]

    hidden_imports = [
        "tkinterdnd2",
        "oletools",
        "oletools.olevba",
        "oletools.common.log_helper",
        "oletools.thirdparty",
    ]
    hidden_args = [f"--hidden-import={imp}" for imp in hidden_imports]

    opts = [
        str(SCRIPT),
        "--name",
        APP_NAME,
        "--noconfirm",
        "--clean",
        "--windowed",
        "--distpath",
        str(DIST_DIR),
        "--workpath",
        str(BUILD_DIR),
        "--specpath",
        str(SPEC_DIR),
        "--collect-submodules",
        "oletools",
        "--collect-data",
        "oletools",
    ] + hidden_args + add_data_args

    print(f"[+] Building {APP_NAME} using PyInstaller")
    print(f"    Script   : {SCRIPT}")
    print(f"    Platform : {platform.system()} {platform.release()}")
    PyInstaller.__main__.run(opts)
    if platform.system() == "Darwin":
        product = DIST_DIR / f"{APP_NAME}.app"
    elif platform.system() == "Windows":
        product = DIST_DIR / f"{APP_NAME}/{APP_NAME}.exe"
    else:
        product = DIST_DIR / APP_NAME
    print(f"[+] Build artifacts available in {product.parent}")


if __name__ == "__main__":
    build()
