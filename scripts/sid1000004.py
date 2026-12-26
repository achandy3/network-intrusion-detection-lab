"""Investigation 05. Summarize an existing Suricata EVE log without writing files.

Run as a normal Ubuntu user. Only the fixed log reader may request sudo.
The minute is taken from the event's own timestamp as recorded, not flow.start.
"""

import json
import subprocess
from collections import Counter
from pathlib import Path


LOG = Path("/var/log/suricata/eve.json.1")
MINUTE = "2026-11-18T22:21"
SID = 1000004


def summarize(lines):
    ports = Counter()
    in_minute = unreadable = missing_port = total_lines = 0
    for line in lines:
        if not line.strip():
            continue
        total_lines += 1
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            unreadable += 1
            continue
        if not isinstance(event, dict) or not isinstance(event.get("timestamp"), str):
            unreadable += 1
            continue
        if not event["timestamp"].startswith(MINUTE + ":"):
            continue
        in_minute += 1
        alert = event.get("alert")
        if event.get("event_type") != "alert" or not isinstance(alert, dict):
            continue
        if alert.get("signature_id") != SID:
            continue
        port = event.get("dest_port")
        if type(port) is int and 0 <= port <= 65535:
            ports[port] += 1
        else:
            missing_port += 1

    if not total_lines:
        raise ValueError("No records to analyze")
    print(f"EVE | {LOG.name} | {MINUTE} (as logged)")
    print(f"Events in minute: {in_minute}")
    print(f"SID {SID} alerts: {sum(ports.values()) + missing_port}")
    print(f"Distinct destination ports: {len(ports)}")
    print("Destination port    Alerts")
    for port, count in sorted(ports.items()):
        print(f"{port:>16}    {count:>6}")
    print(f"Missing or invalid port: {missing_port}")
    print(f"Skipped lines (whole file, invalid JSON or missing timestamp): {unreadable}")
    print("Counts reflect rule matches. Cause is unverified.")


def main():
    try:
        stream = LOG.open("rb")
    except PermissionError:
        # Keep Python unprivileged. Only cat reads the protected file as root.
        print("Ubuntu may request your password to read the rotated log.", flush=True)
        with subprocess.Popen(
            ["/usr/bin/sudo", "/usr/bin/cat", "--", str(LOG)],
            stdout=subprocess.PIPE,
        ) as reader:
            summarize(reader.stdout)
            if reader.wait() != 0:
                raise OSError("Incomplete read")
    else:
        with stream:
            summarize(stream)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError):
        raise SystemExit("Log missing, empty or unreadable. Disregard any counts above.")
