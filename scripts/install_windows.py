"""Install the local checkout in an isolated Windows virtual environment."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import venv


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")

    if os.name != "nt":
        print("This installer is for Windows. On Linux/macOS use: python3 -m pip install -e .")
        return 1
    if sys.version_info < (3, 10):
        print("Python 3.10 or newer is required.")
        return 1

    root = Path(__file__).resolve().parents[1]
    environment = root / ".venv"
    python = environment / "Scripts" / "python.exe"
    child_env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}

    try:
        if environment.exists() and not (environment / "pyvenv.cfg").is_file():
            print(f"Cannot use {environment}: it exists but is not a virtual environment.")
            return 1
        if not environment.exists():
            print(f"Creating virtual environment: {environment}", flush=True)
            venv.EnvBuilder(with_pip=True).create(environment)
        if not python.is_file():
            print(f"The existing environment has no Windows Python: {python}")
            return 1
        subprocess.run(
            [str(python), "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"],
            check=True, env=child_env,
        )
        print("Installing ReCoongan and its dependencies...", flush=True)
        subprocess.run(
            [str(python), "-m", "pip", "install", "--editable", str(root)],
            check=True, cwd=root, env=child_env,
        )
        subprocess.run(
            [str(environment / "Scripts" / "recoongan.exe"), "--version"],
            check=True, cwd=root, env=child_env,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"Installation failed: {exc}", file=sys.stderr)
        print("Fix the error above, then rerun install-windows.cmd.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInstallation cancelled.", file=sys.stderr)
        return 130

    print("\nReady. From this folder run: .\\recoongan.cmd --help")
    print("No activation, administrator permissions, or PATH changes are required.")
    print("Optional PDF reports for 'start':")
    print(r'.\.venv\Scripts\python.exe -m pip install -e ".[pdf]"')
    print(r'.\.venv\Scripts\python.exe -m playwright install chromium')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
