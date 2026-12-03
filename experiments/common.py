"""Shared helpers for the v3 experiments.

Paths (defaults assume this folder inside the qr-codes-security repository, branch v2.0.0):
  --code-repo  repository root with the secureqr package (default: parent of this folder)
  --images     the two scenario codes of the manuscript (default: scenarios/, current format)
  --v1         directory with the v1.0.0 sources (git archive v1.0.0 | tar -x -C <dir>), E3 only
"""
import argparse
import base64
import importlib.util
import io
import platform
import sys
import zlib
from contextlib import redirect_stdout
from pathlib import Path


def args(extra=None):
    p = argparse.ArgumentParser()
    p.add_argument("--code-repo", type=Path, default=Path(__file__).resolve().parents[1])
    p.add_argument("--images", type=Path, default=Path(__file__).resolve().parent / "scenarios")
    p.add_argument("--v1", type=Path)
    p.add_argument("--out", type=Path, default=Path(__file__).parent / "results")
    if extra:
        extra(p)
    a = p.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(a.code_repo))
    return a


def load_v1_reader(v1_dir: Path):
    """Imports the original v1.0.0 qr-read.py as a module (its main() is not run)."""
    spec = importlib.util.spec_from_file_location("v1_reader", v1_dir / "qr-read.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def quiet(fn, *a, **kw):
    """Runs fn with stdout captured (the v1 reader prints its progress)."""
    buf = io.StringIO()
    with redirect_stdout(buf):
        return fn(*a, **kw)


def b64_zlib(raw: bytes) -> str:
    return base64.b64encode(zlib.compress(raw, 9)).decode("ascii")


def environment() -> dict:
    import importlib.metadata as md

    def v(pkg):
        try:
            return md.version(pkg)
        except md.PackageNotFoundError:
            return "not installed"
    return {"python": platform.python_version(), "os": f"{platform.system()} {platform.release()}",
            "processor": platform.processor(), "cryptography": v("cryptography"), "cbor2": v("cbor2"),
            "segno": v("segno"), "opencv-python": v("opencv-python"), "numpy": v("numpy")}
