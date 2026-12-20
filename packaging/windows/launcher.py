import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path


APP_ROOT = Path(__file__).resolve().parent
STARTUP_TIMEOUT_SECONDS = 60


def _find_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_until_ready(process, health_url):
    deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(health_url, timeout=1) as response:
                if response.status == 200:
                    return True
        except (urllib.error.URLError, TimeoutError):
            time.sleep(0.5)
    return False


def _stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main():
    runtime = APP_ROOT / "runtime"
    environment = os.environ.copy()
    environment["PATH"] = os.pathsep.join(
        (
            str(runtime),
            str(runtime / "DLLs"),
            str(APP_ROOT / "build"),
            environment.get("PATH", ""),
        )
    )
    environment["STREAMLIT_BROWSER_GATHER_USAGE_STATS"] = "false"

    port = _find_port()
    url = "http://127.0.0.1:{}".format(port)
    health_url = url + "/_stcore/health"
    command = [
        str(runtime / "python.exe"),
        "-m",
        "streamlit",
        "run",
        str(APP_ROOT / "python" / "dashboard.py"),
        "--server.address=127.0.0.1",
        "--server.port={}".format(port),
        "--server.headless=true",
        "--browser.serverAddress=127.0.0.1",
        "--browser.gatherUsageStats=false",
    ]

    process = subprocess.Popen(command, cwd=str(APP_ROOT), env=environment)
    try:
        if not _wait_until_ready(process, health_url):
            return_code = process.poll()
            if return_code is None:
                print(
                    "AppMon did not become ready within {} seconds.".format(
                        STARTUP_TIMEOUT_SECONDS
                    ),
                    file=sys.stderr,
                )
                return 1
            print(
                "AppMon server stopped during startup (exit code {}).".format(
                    return_code
                ),
                file=sys.stderr,
            )
            return return_code

        print("AppMon is ready: {}".format(url), flush=True)
        try:
            opened = webbrowser.open(url, new=2)
        except (webbrowser.Error, OSError) as exc:
            print("Could not open a browser automatically: {}".format(exc))
            opened = False
        if not opened:
            print("Open this address in your browser: {}".format(url))

        return process.wait()
    except KeyboardInterrupt:
        return 130
    finally:
        _stop(process)


if __name__ == "__main__":
    sys.exit(main())
