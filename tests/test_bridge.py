"""Bridge tests: ABI sizes, live sampling, and anomaly detection on a real child."""
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))
import bridge  # noqa: E402

LEAKER = (
    "import os,time\n"
    "time.sleep(3)\n"
    "keep=[]\n"
    "for _ in range(60):\n"
    "    keep.append(os.urandom(16*1024*1024)); time.sleep(0.25)\n"
)


def test_abi_sizes_match():
    lib = bridge.load_library()
    assert lib.appmon_sizeof_metrics() == bridge.ctypes.sizeof(bridge.Metrics)
    assert lib.appmon_sizeof_anomaly() == bridge.ctypes.sizeof(bridge.Anomaly)
    assert lib.appmon_sizeof_config() == bridge.ctypes.sizeof(bridge.Config)


class FakeFunction:
    def __init__(self, value=0):
        self.value = value
        self.argtypes = None
        self.restype = None

    def __call__(self, *args):
        return self.value


def fake_library(missing_symbol=None):
    sizes = {
        "appmon_sizeof_config": bridge.ctypes.sizeof(bridge.Config),
        "appmon_sizeof_metrics": bridge.ctypes.sizeof(bridge.Metrics),
        "appmon_sizeof_anomaly": bridge.ctypes.sizeof(bridge.Anomaly),
    }
    library = SimpleNamespace()
    for symbol in (
        "appmon_config_defaults", "init_monitor", "attach_pid", "launch_process",
        "appmon_get_pid", "collect_metrics", "get_anomalies", "export_json_snapshot",
        "stop_monitor", "appmon_strerror", "appmon_version",
        "appmon_sizeof_config", "appmon_sizeof_metrics", "appmon_sizeof_anomaly",
    ):
        if symbol != missing_symbol:
            setattr(library, symbol, FakeFunction(sizes.get(symbol, 0)))
    return library


def test_explicit_custom_library_bypasses_linux_build(monkeypatch, tmp_path):
    custom_library = tmp_path / "custom.so"
    events = []
    monkeypatch.setattr(bridge.sys, "platform", "linux")
    monkeypatch.setattr(
        bridge, "ensure_linux_native_components",
        lambda: events.append("build"),
    )
    monkeypatch.setattr(
        bridge.ctypes, "CDLL",
        lambda path: (events.append(("load", path)), fake_library())[1],
    )

    bridge.load_library(custom_library)

    assert events == [("load", str(custom_library))]


def test_appmon_lib_bypasses_linux_build(monkeypatch, tmp_path):
    custom_library = tmp_path / "custom.so"
    events = []
    monkeypatch.setattr(bridge.sys, "platform", "linux")
    monkeypatch.setenv("APPMON_LIB", str(custom_library))
    monkeypatch.setattr(
        bridge, "ensure_linux_native_components",
        lambda: events.append("build"),
    )
    monkeypatch.setattr(
        bridge.ctypes, "CDLL",
        lambda path: (events.append(("load", path)), fake_library())[1],
    )

    bridge.load_library()

    assert events == [("load", str(custom_library))]


def test_missing_library_has_actionable_error(tmp_path):
    missing_library = tmp_path / "missing-appmon.dll"

    with pytest.raises(bridge.AppmonError, match="missing, incompatible"):
        bridge.load_library(missing_library)


def test_missing_custom_library_has_clear_error(monkeypatch, tmp_path):
    custom_library = tmp_path / "missing-custom.so"
    monkeypatch.setattr(bridge.sys, "platform", "linux")
    monkeypatch.setenv("APPMON_LIB", str(custom_library))
    monkeypatch.setattr(
        bridge, "ensure_linux_native_components",
        lambda: pytest.fail("custom library must bypass default build"),
    )

    with pytest.raises(bridge.AppmonError) as error:
        bridge.load_library()
    assert str(custom_library) in str(error.value)


def test_default_missing_linux_library_triggers_build(monkeypatch, tmp_path):
    events = []
    monkeypatch.setattr(bridge.sys, "platform", "linux")
    monkeypatch.delenv("APPMON_LIB", raising=False)
    monkeypatch.setattr(bridge, "ROOT", tmp_path)
    monkeypatch.chdir(tmp_path)

    def build():
        events.append("build")
        default_library = tmp_path / "build" / "libappmon.so"
        default_library.parent.mkdir(parents=True, exist_ok=True)
        default_library.touch()

    monkeypatch.setattr(
        bridge, "ensure_linux_native_components", build,
    )
    monkeypatch.setattr(
        bridge.ctypes, "CDLL",
        lambda path: (events.append(("load", path)), fake_library())[1],
    )

    bridge.load_library()

    assert events == ["build", ("load", str(tmp_path / "build" / "libappmon.so"))]


def test_windows_default_path_does_not_invoke_linux_builder(monkeypatch, tmp_path):
    dll = tmp_path / "build" / "appmon.dll"
    dll.parent.mkdir()
    dll.touch()
    monkeypatch.setattr(bridge.sys, "platform", "win32")
    monkeypatch.setattr(bridge, "ROOT", tmp_path)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("APPMON_LIB", raising=False)
    monkeypatch.setattr(
        bridge, "ensure_linux_native_components",
        lambda: pytest.fail("Windows must not invoke Linux build logic"),
    )

    assert bridge.find_library() == dll


def test_valid_library_with_required_symbols_loads(monkeypatch, tmp_path):
    library_path = tmp_path / "appmon.so"
    fake = fake_library()
    monkeypatch.setattr(bridge.ctypes, "CDLL", lambda path: fake)

    assert bridge.load_library(library_path) is fake


def test_missing_required_symbol_reports_symbol_and_library(monkeypatch, tmp_path):
    library_path = tmp_path / "incompatible.so"
    monkeypatch.setattr(
        bridge.ctypes, "CDLL", lambda path: fake_library("collect_metrics"))

    with pytest.raises(bridge.AppmonError) as error:
        bridge.load_library(library_path)

    assert "collect_metrics" in str(error.value)
    assert str(library_path) in str(error.value)


def test_call_stack_capture_when_supported():
    lib = bridge.load_library()
    if not hasattr(lib, "appmon_capture_call_stack"):
        pytest.skip("rebuild the C SDK to enable call-stack capture")
    frames = bridge.capture_call_stack(max_frames=8)
    assert frames
    assert all(frame.startswith("0x") for frame in frames)


def test_explicit_allocation_tracking_when_supported():
    mon = bridge.Monitor()
    if not hasattr(mon.lib, "appmon_track_allocation"):
        mon.stop()
        pytest.skip("rebuild the C SDK to enable allocation tracking")
    allocation = bridge.ctypes.create_string_buffer(16)
    address = bridge.ctypes.cast(allocation, bridge.ctypes.c_void_p)
    try:
        assert mon.lib.appmon_track_allocation(mon._h, address, 16) == bridge.APPMON_OK
        assert mon.allocation_stats() == {
            "live_count": 1, "live_bytes": 16, "peak_bytes": 16}
        assert mon.lib.appmon_untrack_allocation(mon._h, address) == bridge.APPMON_OK
        assert mon.allocation_stats() == {
            "live_count": 0, "live_bytes": 0, "peak_bytes": 16}
    finally:
        mon.stop()


def test_self_sampling_and_snapshot():
    mon = bridge.Monitor(interval=0.1)
    mon.attach(os.getpid())
    row = mon.sample_once()
    assert row and row["pid"] == os.getpid() and row["rss_mb"] > 1
    assert row["timestamp"].endswith("Z")
    snap = mon.snapshot()
    assert snap["pid"] == os.getpid() and snap["metrics"]["rss_mb"] > 1
    assert "recent_anomalies" in snap
    mon.stop()


def test_attach_bad_pid_fails():
    mon = bridge.Monitor()
    with pytest.raises(bridge.AppmonError):
        mon.attach(999999999)
    mon.stop()


def test_detects_leak_in_child_process():
    python_exe = getattr(sys, "_base_executable", sys.executable) if os.name == "nt" else sys.executable
    child = subprocess.Popen([python_exe, "-c", LEAKER])
    mon = bridge.Monitor(interval=0.2)
    try:
        mon.attach(child.pid)
        mon.start()
        deadline = time.time() + 30
        while time.time() < deadline and not mon.anomalies():
            time.sleep(0.2)
        kinds = {a["type"] for a in mon.anomalies()}
        assert kinds & {"memory_spike", "memory_growth"}, f"no leak anomaly, got {kinds}"
    finally:
        mon.stop()
        child.kill()
        child.wait()
