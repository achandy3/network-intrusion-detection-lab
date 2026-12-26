"""Read-only cross-check for Investigation 05. Run as an ordinary Ubuntu user."""

import json
import subprocess
from collections import Counter
from pathlib import Path

LOG = Path("/var/log/suricata/eve.json.1")
MINUTE = "2026-11-18T22:21"
SID = 1000004


def analyze(lines):
    """Count each line once. Never print raw fields, identifiers or errors."""
    needle = MINUTE.encode("ascii")
    counts = Counter()
    flows = set()
    pairs = set()
    for line in lines:
        if not line.strip():
            continue
        counts["lines"] += 1
        hit = needle in line
        counts["text"] += hit
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            obj = None
        if not isinstance(obj, dict) or not isinstance(obj.get("timestamp"), str):
            counts["skipped"] += 1
            counts["skipped_hit"] += hit
            continue

        if not obj["timestamp"].startswith(MINUTE + ":"):
            if hit:
                flow = obj.get("flow")
                if isinstance(flow, dict) and any(
                    isinstance(flow.get(k), str) and MINUTE in flow[k]
                    for k in ("start", "end")
                ):
                    counts["flow_hit"] += 1
                else:
                    counts["other_hit"] += 1
            continue

        counts["minute"] += 1
        counts["minute_hit"] += hit
        alert = obj.get("alert")
        if (obj.get("event_type") != "alert" or not isinstance(alert, dict)
                or alert.get("signature_id") != SID):
            continue
        counts["alerts"] += 1
        if obj.get("proto") == "TCP":
            counts["tcp"] += 1
        if obj.get("in_iface") == "enp0s8":
            counts["host_only"] += 1
        pair = (obj.get("src_ip"), obj.get("dest_ip"))
        if all(isinstance(v, str) and v for v in pair):
            pairs.add(pair)
            counts["with_pair"] += 1
        flow_id = obj.get("flow_id")
        if type(flow_id) is int or (isinstance(flow_id, str) and flow_id.isdecimal()):
            flows.add(str(flow_id))
            counts["with_flow"] += 1

    if not counts["lines"]:
        raise ValueError("Empty input")
    counts["pairs"] = len(pairs)
    counts["flows"] = len(flows)
    return counts


def read_counts():
    try:
        handle = LOG.open("rb")
    except PermissionError:
        # Only the fixed file reader runs with elevated permissions.
        with subprocess.Popen(
            ["/usr/bin/sudo", "/usr/bin/cat", "--", str(LOG)],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ) as reader:
            counts = analyze(reader.stdout)
            if reader.wait() != 0:
                raise OSError("Incomplete read")
            return counts
    with handle:
        return analyze(handle)


def report(c):
    print(f"Investigation 05 | {MINUTE} (as logged)")
    print(f"Lines containing the minute: {c['text']}")
    print(f"  Event timestamp in minute: {c['minute_hit']}")
    print(f"  Outside minute, flow start/end matches: {c['flow_hit']}")
    print(f"  Outside minute, other text matches: {c['other_hit']}")
    print(f"  Skipped lines containing the minute: {c['skipped_hit']}")
    print(f"Skipped lines in whole file: {c['skipped']}")
    print(f"Parsed events in minute: {c['minute']}")
    n = c["alerts"]
    print(f"SID {SID} alerts in minute: {n}")
    if n:
        print(f"TCP: {c['tcp']}/{n} | Recorded on enp0s8: {c['host_only']}/{n}")
        print(f"Distinct source/destination pairs: {c['pairs']} (available: {c['with_pair']}/{n})")
        print(f"Distinct flow IDs: {c['flows']} (available: {c['with_flow']}/{n})")


if __name__ == "__main__":
    try:
        report(read_counts())
    except (OSError, ValueError):
        raise SystemExit("Could not read the complete log. No results reported.")
