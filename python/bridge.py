"""
bridge.py - ctypes bridge to libappmon plus a background polling Monitor.

The struct mirrors below must match sdk/include/appmon.h. At load time the
bridge compares sizeof() against values exported by the C library and refuses
to run on a mismatch, so ABI drift fails loudly instead of corrupting data.
"""
from __future__ import annotations

import ctypes
import json
import logging
import os
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable, Optional

from native_build import ensure_linux_native_components

log = logging.getLogger("appmon.bridge")

TS_LEN = 40
MSG_LEN = 192
ROOT = Path(__file__).resolve().parent.parent

APPMON_OK = 0
APPMON_ERR_EXITED = -5
ANOMALY_NAMES = {1: "memory_spike", 2: "memory_growth", 3: "cpu_spike"}


class Config(ctypes.Structure):
    _fields_ = [
        ("window_size", ctypes.c_int32),
        ("min_samples", ctypes.c_int32),
        ("growth_samples", ctypes.c_int32),
        ("cooldown_samples", ctypes.c_int32),
        ("zscore_threshold", ctypes.c_double),
        ("min_rss_std_mb", ctypes.c_double),
        ("min_cpu_std_pct", ctypes.c_double),
        ("spike_min_delta_mb", ctypes.c_double),
        ("growth_min_mb", ctypes.c_double),
        ("cpu_spike_min_pct", ctypes.c_double),
    ]


class Metrics(ctypes.Structure):
    _fields_ = [
        ("timestamp", ctypes.c_char * TS_LEN),
        ("unix_time_ns", ctypes.c_int64),
        ("pid", ctypes.c_int32),
        ("num_threads", ctypes.c_int32),
        ("num_handles", ctypes.c_int32),
        ("reserved", ctypes.c_int32),
        ("rss_mb", ctypes.c_double),
        ("vms_mb", ctypes.c_double),
        ("cpu_percent", ctypes.c_double),
    ]


class Anomaly(ctypes.Structure):
    _fields_ = [
        ("timestamp", ctypes.c_char * TS_LEN),
        ("type", ctypes.c_int32),
        ("severity", ctypes.c_int32),
        ("pid", ctypes.c_int32),
        ("reserved", ctypes.c_int32),
        ("value", ctypes.c_double),
        ("baseline_mean", ctypes.c_double),
        ("baseline_std", ctypes.c_double),
        ("zscore", ctypes.c_double),
        ("message", ctypes.c_char * MSG_LEN),
    ]


class AppmonError(RuntimeError):
    pass


def find_library() -> Path:
    """Locate a configured library before building the default Linux library."""
    env = os.environ.get("APPMON_LIB")
    if env:
        return Path(env)
    name = "appmon.dll" if sys.platform == "win32" else "libappmon.so"
    for cand in (ROOT / "build" / name, Path.cwd() / "build" / name):
        if cand.exists():
            return cand
    if sys.platform == "linux":
        ensure_linux_native_components()
        for cand in (ROOT / "build" / name, Path.cwd() / "build" / name):
            if cand.exists():
                return cand
    raise AppmonError(f"{name} not found - run `make all` first or set APPMON_LIB")


def load_library(path: Optional[Path] = None) -> ctypes.CDLL:
    library_path = Path(path) if path is not None else find_library()
    try:
        lib = ctypes.CDLL(str(library_path))
    except OSError as exc:
        raise AppmonError(
            f"Could not load native library '{library_path}'. It may be missing, "
            f"incompatible with this system, or have an unavailable dependency: {exc}"
        ) from exc
    required_symbols = (
        "appmon_config_defaults",
        "init_monitor",
        "attach_pid",
        "launch_process",
        "appmon_get_pid",
        "collect_metrics",
        "get_anomalies",
        "export_json_snapshot",
        "stop_monitor",
        "appmon_strerror",
        "appmon_version",
        "appmon_sizeof_config",
        "appmon_sizeof_metrics",
        "appmon_sizeof_anomaly",
    )
    symbols = {}
    for symbol in required_symbols:
        try:
            symbols[symbol] = getattr(lib, symbol)
        except AttributeError as exc:
            raise AppmonError(
                f"Native library '{library_path}' is missing required symbol "
                f"'{symbol}'"
            ) from exc
    allocation_tracker = getattr(lib, "appmon_track_allocation", None)
    if allocation_tracker is not None:
        for symbol in ("appmon_untrack_allocation", "appmon_get_allocation_stats"):
            try:
                symbols[symbol] = getattr(lib, symbol)
            except AttributeError as exc:
                raise AppmonError(
                    f"Native library '{library_path}' is missing required symbol "
                    f"'{symbol}' for allocation tracking"
                ) from exc

    P = ctypes.POINTER
    vp = ctypes.c_void_p

    symbols["appmon_config_defaults"].argtypes = [P(Config)]
    symbols["appmon_config_defaults"].restype = None
    symbols["init_monitor"].argtypes = [P(Config)]
    symbols["init_monitor"].restype = vp
    symbols["attach_pid"].argtypes = [vp, ctypes.c_int]
    symbols["attach_pid"].restype = ctypes.c_int
    symbols["launch_process"].argtypes = [vp, ctypes.c_char_p, P(ctypes.c_char_p)]
    symbols["launch_process"].restype = ctypes.c_int
    symbols["appmon_get_pid"].argtypes = [vp]
    symbols["appmon_get_pid"].restype = ctypes.c_int
    symbols["collect_metrics"].argtypes = [vp, P(Metrics)]
    symbols["collect_metrics"].restype = ctypes.c_int
    symbols["get_anomalies"].argtypes = [vp, P(Anomaly), ctypes.c_int]
    symbols["get_anomalies"].restype = ctypes.c_int
    symbols["export_json_snapshot"].argtypes = [vp, ctypes.c_char_p, ctypes.c_size_t]
    symbols["export_json_snapshot"].restype = ctypes.c_int
    capture_stack = getattr(lib, "appmon_capture_call_stack", None)
    if capture_stack is not None:
        capture_stack.argtypes = [P(vp), ctypes.c_size_t, ctypes.c_size_t]
        capture_stack.restype = ctypes.c_size_t
    track_allocation = allocation_tracker
    if track_allocation is not None:
        track_allocation.argtypes = [vp, vp, ctypes.c_size_t]
        track_allocation.restype = ctypes.c_int
        symbols["appmon_untrack_allocation"].argtypes = [vp, vp]
        symbols["appmon_untrack_allocation"].restype = ctypes.c_int
        symbols["appmon_get_allocation_stats"].argtypes = [
            vp, P(ctypes.c_uint64), P(ctypes.c_uint64), P(ctypes.c_uint64)]
        symbols["appmon_get_allocation_stats"].restype = ctypes.c_int
    symbols["stop_monitor"].argtypes = [vp, ctypes.c_int]
    symbols["stop_monitor"].restype = None
    symbols["appmon_strerror"].argtypes = [ctypes.c_int]
    symbols["appmon_strerror"].restype = ctypes.c_char_p
    symbols["appmon_version"].argtypes = []
    symbols["appmon_version"].restype = ctypes.c_char_p
    for fn in ("appmon_sizeof_config", "appmon_sizeof_metrics", "appmon_sizeof_anomaly"):
        symbols[fn].argtypes = []
        symbols[fn].restype = ctypes.c_int

    expected = (
        (symbols["appmon_sizeof_config"](), ctypes.sizeof(Config), "Config"),
        (symbols["appmon_sizeof_metrics"](), ctypes.sizeof(Metrics), "Metrics"),
        (symbols["appmon_sizeof_anomaly"](), ctypes.sizeof(Anomaly), "Anomaly"),
    )
    for c_size, py_size, name in expected:
        if c_size != py_size:
            raise AppmonError(f"ABI mismatch for {name}: C={c_size} bytes, ctypes={py_size}")
    return lib


def capture_call_stack(max_frames: int = 32, skip: int = 0) -> list[str]:
    """Capture this calling thread's stack addresses; no symbols or remote frames."""
    if isinstance(max_frames, bool) or not isinstance(max_frames, int) or not 1 <= max_frames <= 62:
        raise ValueError("max_frames must be between 1 and 62")
    if isinstance(skip, bool) or not isinstance(skip, int) or skip < 0:
        raise ValueError("skip must be a non-negative integer")
    capture = getattr(load_library(), "appmon_capture_call_stack", None)
    if capture is None:
        raise AppmonError("Call-stack API is unavailable; rebuild the C SDK first")
    frames = (ctypes.c_void_p * max_frames)()
    count = capture(frames, max_frames, skip)
    return [f"0x{frames[i]:x}" for i in range(count) if frames[i]]


def _metrics_to_dict(m: Metrics) -> dict:
    return {
        "timestamp": m.timestamp.decode(),
        "pid": m.pid,
        "rss_mb": round(m.rss_mb, 3),
        "vms_mb": round(m.vms_mb, 3),
        "cpu_percent": round(m.cpu_percent, 2),
        "threads": m.num_threads,
        "handles": m.num_handles,
    }


def _anomaly_to_dict(a: Anomaly) -> dict:
    return {
        "timestamp": a.timestamp.decode(),
        "type": ANOMALY_NAMES.get(a.type, "none"),
        "severity": a.severity,
        "pid": a.pid,
        "value": round(a.value, 3),
        "baseline_mean": round(a.baseline_mean, 3),
        "baseline_std": round(a.baseline_std, 3),
        "zscore": round(a.zscore, 2),
        "message": a.message.decode(errors="replace"),
    }


Listener = Callable[[dict, dict], None]


class Monitor:
    """Thread-safe wrapper: polls the C SDK in a background thread."""

    def __init__(self, interval: float = 0.5, history: int = 900,
                 config: Optional[dict] = None, lib_path: Optional[Path] = None):
        self.lib = load_library(lib_path)
        self.interval = interval
        cfg = Config()
        self.lib.appmon_config_defaults(ctypes.byref(cfg))
        for k, v in (config or {}).items():
            setattr(cfg, k, v)
        self._h = self.lib.init_monitor(ctypes.byref(cfg))
        if not self._h:
            raise AppmonError("init_monitor failed")
        self._hist: deque = deque(maxlen=history)
        self._anoms: deque = deque(maxlen=500)
        self._listeners: list[Listener] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.exited = False
        self.last_error = ""

    # ---- target management -------------------------------------------------
    def attach(self, pid: int) -> None:
        rc = self.lib.attach_pid(self._h, int(pid))
        if rc != APPMON_OK:
            raise AppmonError(f"attach_pid({pid}): {self.lib.appmon_strerror(rc).decode()}")
        self.exited = False

    def launch(self, argv: list[str]) -> int:
        arr = (ctypes.c_char_p * (len(argv) + 1))(*[a.encode() for a in argv], None)
        rc = self.lib.launch_process(self._h, argv[0].encode(), arr)
        if rc != APPMON_OK:
            raise AppmonError(f"launch_process: {self.lib.appmon_strerror(rc).decode()}")
        self.exited = False
        return self.pid

    @property
    def pid(self) -> int:
        return int(self.lib.appmon_get_pid(self._h)) if self._h else 0

    def add_listener(self, fn: Listener) -> None:
        """fn(anomaly_dict, snapshot_dict) is called from the polling thread."""
        self._listeners.append(fn)

    # ---- sampling ----------------------------------------------------------
    def sample_once(self) -> Optional[dict]:
        m = Metrics()
        rc = self.lib.collect_metrics(self._h, ctypes.byref(m))
        if rc == APPMON_ERR_EXITED:
            self.exited = True
            return None
        if rc != APPMON_OK:
            self.last_error = self.lib.appmon_strerror(rc).decode()
            return None
        row = _metrics_to_dict(m)
        with self._lock:
            self._hist.append(row)
        buf = (Anomaly * 16)()
        n = self.lib.get_anomalies(self._h, buf, 16)
        if n:
            snap = self.snapshot()
            for i in range(n):
                an = _anomaly_to_dict(buf[i])
                with self._lock:
                    self._anoms.append(an)
                for fn in list(self._listeners):
                    try:
                        fn(an, snap)
                    except Exception:  # listener bugs must never kill sampling
                        log.exception("listener failed")
        return row

    def _run(self) -> None:
        while not self._stop.is_set():
            self.sample_once()
            self._stop.wait(self.interval)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="appmon-poll", daemon=True)
        self._thread.start()

    def stop(self, kill_child: bool = False) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        if self._h:
            self.lib.stop_monitor(self._h, 1 if kill_child else 0)
            self._h = None

    # ---- accessors ---------------------------------------------------------
    def history(self) -> list[dict]:
        with self._lock:
            return list(self._hist)

    def anomalies(self) -> list[dict]:
        with self._lock:
            return list(self._anoms)

    def snapshot(self) -> dict:
        size = 16384
        while True:
            buf = ctypes.create_string_buffer(size)
            n = self.lib.export_json_snapshot(self._h, buf, size)
            if n < 0:
                raise AppmonError("export_json_snapshot failed")
            if n < size:
                return json.loads(buf.value.decode())
            size = n + 1

    def allocation_stats(self) -> dict:
        """Return opt-in C-client allocation registrations; does not hook malloc/free."""
        if not self._h:
            raise AppmonError("monitor is stopped")
        get_stats = getattr(self.lib, "appmon_get_allocation_stats", None)
        if get_stats is None:
            raise AppmonError("Allocation tracking API is unavailable; rebuild the C SDK first")
        count, live, peak = ctypes.c_uint64(), ctypes.c_uint64(), ctypes.c_uint64()
        rc = get_stats(self._h, ctypes.byref(count), ctypes.byref(live), ctypes.byref(peak))
        if rc != APPMON_OK:
            raise AppmonError(f"appmon_get_allocation_stats: {self.lib.appmon_strerror(rc).decode()}")
        return {"live_count": count.value, "live_bytes": live.value, "peak_bytes": peak.value}
