#!/usr/bin/env python3
import argparse
import json
import re
import subprocess
import time
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone

SSH_FAIL_RE = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from ([0-9a-fA-F.:]+)"
)
SSH_INVALID_RE = re.compile(r"Invalid user (\S+) from ([0-9a-fA-F.:]+)")
UFW_SRC_RE = re.compile(r"SRC=([0-9a-fA-F.:]+)")
UFW_DPT_RE = re.compile(r"DPT=(\d+)")


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def send_events(url, token, events):
    payload = json.dumps({"events": events}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "x-agent-token": token,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status
    except Exception as exc:
        print(f"[agent] send error: {exc}", flush=True)
        return None


def main():
    p = argparse.ArgumentParser(description="Honeypot Remote Server Agent")
    p.add_argument("--url", required=True, help="Ingest API URL")
    p.add_argument("--token", required=True, help="Agent token from dashboard")
    p.add_argument("--ssh-port", type=int, default=22, help="Monitored SSH port")
    args = p.parse_args()

    print(f"[agent] starting -> {args.url}", flush=True)
    send_events(args.url, args.token, [{
        "ts": now_iso(),
        "src_ip": "127.0.0.1",
        "protocol": "ssh",
        "dst_port": args.ssh_port,
        "eventid": "agent.heartbeat",
        "raw": {"source": "remote_agent"},
    }])

    proc = subprocess.Popen(
        ["journalctl", "-f", "-n", "0", "-o", "short-iso"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )

    seen_ports = defaultdict(dict)
    last_alert = {}

    for line in proc.stdout:
        ts = now_iso()

        m = SSH_FAIL_RE.search(line) or SSH_INVALID_RE.search(line)
        if m:
            user, ip = m.group(1), m.group(2)
            send_events(args.url, args.token, [{
                "ts": ts,
                "src_ip": ip,
                "protocol": "ssh",
                "dst_port": args.ssh_port,
                "eventid": "ssh.login.failed",
                "username": user,
                "raw": {"source": "remote_agent", "line": line.strip()[:300]},
            }])
            continue

        if "[UFW BLOCK]" in line:
            s = UFW_SRC_RE.search(line)
            d = UFW_DPT_RE.search(line)
            if not s or not d:
                continue
            ip, dpt = s.group(1), int(d.group(1))
            now = time.time()
            seen_ports[ip][dpt] = now
            seen_ports[ip] = {
                pt: t for pt, t in seen_ports[ip].items() if now - t <= 60
            }
            if len(seen_ports[ip]) >= 5 and now - last_alert.get(ip, 0) > 60:
                last_alert[ip] = now
                send_events(args.url, args.token, [{
                    "ts": ts,
                    "src_ip": ip,
                    "protocol": "portscan",
                    "dst_port": dpt,
                    "eventid": "ufw.portscan",
                    "raw": {"source": "remote_agent", "ports": sorted(seen_ports[ip].keys())},
                }])


if __name__ == "__main__":
    main()
