"""Build AppMon's Linux native targets on demand using the project Makefile."""
from __future__ import annotations

import os
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / "build"
LINUX_OUTPUTS = (BUILD_DIR / "libappmon.so", BUILD_DIR / "leaky_target")
BUILD_INPUTS = (
    ROOT / "Makefile",
    ROOT / "sdk" / "src" / "appmon.c",
    ROOT / "sdk" / "include" / "appmon.h",
    ROOT / "sdk" / "examples" / "example_app.c",
    ROOT / "targets" / "leaky_target.c",
)
_BUILD_LOCK = threading.Lock()
_INITIALIZED = False
_BUILD_INPUT_SIGNATURE = None


class NativeBuildError(RuntimeError):
    """Raised when required Linux native targets cannot be built."""


def _outputs_are_valid() -> bool:
    library, demo = LINUX_OUTPUTS
    try:
        for output in (library, demo):
            if not output.is_file() or output.stat().st_size == 0:
                return False
            with output.open("rb") as native_file:
                if native_file.read(4) != b"\x7fELF":
                    return False
        return os.access(demo, os.X_OK)
    except OSError:
        return False


def _input_signature() -> tuple:
    signature = []
    for path in BUILD_INPUTS:
        try:
            stat = path.stat()
            signature.append((str(path), stat.st_mtime_ns, stat.st_size))
        except OSError:
            signature.append((str(path), None, None))
    return tuple(signature)


def ensure_linux_native_components() -> None:
    """Run Make once per process for freshness, then rebuild invalid outputs."""
    global _BUILD_INPUT_SIGNATURE, _INITIALIZED

    if sys.platform != "linux":
        return

    with _BUILD_LOCK:
        current_signature = _input_signature()
        if (_INITIALIZED and current_signature == _BUILD_INPUT_SIGNATURE
                and _outputs_are_valid()):
            return

        try:
            result = subprocess.run(
                ["make", "all"],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
                timeout=180,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise NativeBuildError(
                f"Could not build AppMon's Linux native components with `make all`: {exc}. "
                "Ensure `make` and a C compiler are installed."
            ) from exc

        if result.returncode != 0:
            details = (result.stderr or result.stdout).strip()
            if len(details) > 4000:
                details = details[-4000:]
            raise NativeBuildError(
                "Building AppMon's Linux native components with `make all` failed"
                + (f":\n{details}" if details else f" (exit code {result.returncode})")
            )

        if not _outputs_are_valid():
            invalid = []
            for path in LINUX_OUTPUTS:
                try:
                    display_path = str(path.relative_to(ROOT))
                except ValueError:
                    display_path = str(path)
                try:
                    is_file = path.is_file()
                    size = path.stat().st_size if is_file else 0
                except OSError:
                    is_file = False
                    size = 0
                if not is_file or size == 0:
                    invalid.append(display_path)
                elif path == LINUX_OUTPUTS[1] and not os.access(path, os.X_OK):
                    invalid.append(f"{display_path} (not executable)")
                else:
                    try:
                        with path.open("rb") as native_file:
                            if native_file.read(4) != b"\x7fELF":
                                invalid.append(f"{display_path} (not a valid Linux ELF file)")
                    except OSError:
                        invalid.append(f"{display_path} (unreadable)")
            raise NativeBuildError(
                "`make all` completed but did not produce valid required output(s): "
                + ", ".join(invalid)
            )
        _INITIALIZED = True
        _BUILD_INPUT_SIGNATURE = _input_signature()
