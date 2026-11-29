"""Sentetik Qt sınamasının ve Wireshark alt süreçlerinin RSS değerlerini örnekler."""

import argparse
from pathlib import Path
import subprocess
import time


def process_rows():
    output = subprocess.check_output(
        ["ps", "-axo", "pid=,ppid=,rss=,comm="], text=True,
    )
    for line in output.splitlines():
        pid, parent, rss, command = line.split(maxsplit=3)
        yield int(pid), int(parent), int(rss), Path(command).name


def measure(command, interval_ms):
    process = subprocess.Popen(command)
    peaks = {}
    pids = {}
    try:
        while process.poll() is None:
            for pid, parent, rss, name in process_rows():
                if pid == process.pid:
                    name = "arayüz sınaması"
                elif parent != process.pid or name not in {"tshark", "dumpcap", "mergecap"}:
                    continue
                peaks[name] = max(peaks.get(name, 0), rss)
                pids.setdefault(name, set()).add(pid)
            time.sleep(interval_ms / 1000)
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    print(f"RSS örnek aralığı {interval_ms} ms")
    for name, peak in sorted(peaks.items()):
        print(f"{name} · tepe {peak} KiB · {len(pids[name])} süreç")
    return process.returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interval-ms", type=int, default=40)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not args.command or args.interval_ms < 1:
        parser.error("Bir sınama komutu ve pozitif örnek aralığı verin.")
    raise SystemExit(measure(args.command, args.interval_ms))
