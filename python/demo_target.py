"""Bounded synthetic memory leak used by the live dashboard demo."""
from __future__ import annotations

import argparse
import os
import signal
import time


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--start-after-s", type=int, default=6)
    parser.add_argument("--chunk-mb", type=int, default=12)
    parser.add_argument("--interval-ms", type=int, default=500)
    parser.add_argument("--max-mb", type=int, default=240)
    args = parser.parse_args()

    stopped = False

    def stop(_signum, _frame):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    if hasattr(signal, "SIGINT"):
        signal.signal(signal.SIGINT, stop)

    healthy = os.environ.get("APPMON_RESTARTED") == "1"
    chunk_mb = max(1, args.chunk_mb)
    interval_s = max(10, args.interval_ms) / 1000
    print(f"[boot] order-service v2.3.1 started; session_cache.ttl="
          f"{'300s (restored)' if healthy else 'inf'}", flush=True)
    if healthy:
        print("[boot] restarted with safe cache config - leak disabled", flush=True)

    cache = []
    elapsed_s = 0.0
    total_mb = 0
    ticks = 0
    while not stopped:
        time.sleep(interval_s)
        elapsed_s += interval_s
        ticks += 1
        if not healthy and elapsed_s >= args.start_after_s and total_mb + chunk_mb <= args.max_mb:
            cache.append(os.urandom(chunk_mb * 1024 * 1024))
            total_mb += chunk_mb
            print(f"cache_insert: session_cache entries={len(cache)} "
                  f"resident_cache={total_mb}MB (no eviction policy)", flush=True)
            if len(cache) % 3 == 0:
                print("WARN session_cache: eviction disabled, ttl=inf, hit_ratio=0.02", flush=True)
        elif ticks % 4 == 0:
            print(f"[ok] heartbeat tick={ticks} healthy", flush=True)

    print("[shutdown] termination received, flushing and exiting", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
