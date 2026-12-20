"""Read-only machine-wide CPU and memory sampling."""
from __future__ import annotations

import datetime as dt

import psutil

class SystemMetricsSampler:
    """Read-only machine-wide CPU and memory sampler using psutil."""
    def sample(self) -> dict:
        stamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        memory = psutil.virtual_memory()
        return {
            "timestamp": stamp,
            "cpu_percent": psutil.cpu_percent(interval=None),
            "memory_total_mb": round(memory.total / (1024 * 1024), 2),
            "memory_used_mb": round(memory.used / (1024 * 1024), 2),
            "memory_percent": memory.percent,
        }
