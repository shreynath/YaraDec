"""Local environment checks. Nothing here installs software or contacts a remote API."""

from __future__ import annotations

import importlib.util
import json
import platform
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass


@dataclass
class Check:
    name: str
    status: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "status": self.status, "detail": self.detail}


def doctor() -> list[Check]:
    checks = [
        Check("python", "ok", f"{sys.version.split()[0]} ({sys.executable})"),
        Check("platform", "ok", f"{platform.system()} {platform.machine()} {platform.platform()}"),
        _command("yara", "--version"),
        _command("yarac", "--version"),
        _yara_python(),
        _command("ollama", "--version"),
        _ollama_api(),
        _command("docker", "version", "--format", "{{.Client.Version}}"),
        _docker_api(),
    ]
    return checks


def _command(name: str, *version_args: str) -> Check:
    path = shutil.which(name)
    if path is None:
        return Check(name, "missing", "not on PATH")
    if not version_args:
        return Check(name, "ok", path)
    try:
        completed = subprocess.run(
            [path, *version_args],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return Check(name, "unavailable", f"{path}: {exc}")
    output = (completed.stdout or completed.stderr).strip().splitlines()
    detail = output[0] if output else f"exit {completed.returncode}"
    status = "ok" if completed.returncode == 0 else "unavailable"
    return Check(name, status, f"{detail} ({path})")


def _yara_python() -> Check:
    if importlib.util.find_spec("yara") is None:
        return Check(
            "yara-python",
            "missing",
            "import yara failed; behavioral tests need yara-python 4.5.4",
        )
    import yara  # type: ignore[import-not-found]

    version = getattr(yara, "__version__", "unknown")
    lib = getattr(yara, "YARA_VERSION", "unknown")
    note = (
        "libyara 4.5.4 matches arena version 21 and exec.h from tag v4.5.8; "
        "it is the test compiler until a v4.5.8 yarac is installed"
        if str(lib) == "4.5.4" or str(version) == "4.5.4"
        else "version was not verified against the v4.5.8 opcode table in this tree"
    )
    return Check("yara-python", "ok", f"package {version}, libyara {lib}. {note}")


def _ollama_api() -> Check:
    request = urllib.request.Request("http://127.0.0.1:11434/api/tags", method="GET")
    try:
        with urllib.request.urlopen(request, timeout=2) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return Check("ollama-api", "unavailable", str(exc))
    models = payload.get("models", [])
    names = [item.get("name", "") for item in models if isinstance(item, dict)]
    listed = ", ".join(name for name in names if name) or "no models"
    return Check("ollama-api", "ok", listed)


def _docker_api() -> Check:
    path = shutil.which("docker")
    if path is None:
        return Check("docker-api", "missing", "docker CLI is not on PATH")
    try:
        completed = subprocess.run(
            [path, "version", "--format", "{{.Server.Version}}"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return Check("docker-api", "unavailable", str(exc))
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip().splitlines()
        return Check("docker-api", "unavailable", detail[0] if detail else "daemon unavailable")
    return Check("docker-api", "ok", f"server {completed.stdout.strip()}")
