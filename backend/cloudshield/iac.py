"""Runs the Go scanner (scanner/) on uploaded Terraform. There is one IaC engine, so CI and the web page agree."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any

MAX_FILES = 200
MAX_BYTES = 2_000_000
SUFFIXES = (".tf", ".tf.json", ".tfvars", ".json")


class IacError(ValueError):
    pass


def safe_name(name: str) -> str:
    path = PurePosixPath(name.replace("\\", "/"))
    if path.is_absolute() or ".." in path.parts or not path.name or any(p.startswith(".") for p in path.parts) or "\0" in name or len(name) > 200:
        raise IacError(f"File name {name[:80]!r} is not allowed")
    if not path.name.endswith(SUFFIXES):
        raise IacError(f"{path.name}: only .tf, .tfvars and .json files can be scanned")
    return str(path)


def scan_files(scanner: Path, policies: Path, files: dict[str, str], output: str = "json") -> Any:
    if not scanner.is_file():
        raise FileNotFoundError(f"The IaC scanner is not built. Run: make scanner (expected at {scanner})")
    if not files or len(files) > MAX_FILES:
        raise IacError(f"Send between 1 and {MAX_FILES} files")
    if sum(len(body.encode()) for body in files.values()) > MAX_BYTES:
        raise IacError(f"The files are larger than {MAX_BYTES // 1_000_000} MB in total")
    with tempfile.TemporaryDirectory(prefix="cloudshield-iac-") as folder:
        root = Path(folder).resolve()
        for name, body in files.items():
            target = root / safe_name(name)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body)
        try:
            done = subprocess.run(
                [str(scanner), "scan", "--policies", str(policies), "--format", output, "--fail-on", "none", "."],
                cwd=root, capture_output=True, timeout=30, check=False, env={"PATH": os.environ.get("PATH", "")},
            )
        except subprocess.TimeoutExpired as exc:
            raise IacError("The scan took longer than 30 seconds") from exc
    if done.returncode != 0:
        raise IacError(done.stderr.decode(errors="replace").strip()[:500] or "The scanner could not read these files")
    return json.loads(done.stdout)
