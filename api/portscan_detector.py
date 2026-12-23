import collections
import datetime
import json
import re
import subprocess
import time
import urllib.request

ENV_FILE = "/home/soc/dashboard/api/agent.env"
WINDOW_SEC = 60          # نافذة المراقبة بالثواني
MIN_PORTS = 5            # أقل عدد بورتات مختلفة لاعتباره مسح Nmap
COOLDOWN_SEC = 60        # عدم تكرار التنبيه لنفس الـ IP خلال دقيقة

def load_env(path):
    cfg = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip()
    return cfg

CFG = load_env(ENV_FILE)
INGEST_URL = CFG["API_INGEST_URL"]
TOKEN = CFG["AGENT_TOKEN"]

RE_BLOCK = re.compile(r"\[UFW BLOCK\].*?\bSRC=([0-9a-fA-F.:]+).*?\bPROTO=(\w+)(?:.*?\bDPT=(\d+))?")

def detect_scan_type(line, proto):
    if proto == "UDP":
        return "UDP Scan (-sU)"
    has_syn = " SYN " in f" {line} "
    has_fin = " FIN " in f" {line} "
    has_psh = " PSH " in f" {line} "
    has_urg = " URG " in f" {line} "
    has_ack = " ACK " in f" {line} "
    if has_fin and has_psh and has_urg:
        return "Xmas Scan (-sX)"
    if has_fin and not has_syn and not has_ack:
        return "FIN Scan (-sF)"
    if not has_syn and not has_fin and not has_psh and not has_urg and not has_ack:
        return "Null Scan (-sN)"
    if has_syn and not has_ack:
        return "SYN Scan (-sS)"
    return f"{proto} Probe"

def send_alert(src_ip, proto, scan_type, ports, eventid):
    ports_sorted = sorted(set(ports))
    preview = ",".join(str(p) for p in ports_sorted[:12])
    suffix = "..." if len(ports_sorted) > 12 else ""
    summary = f"{scan_type}: {len(ports_sorted)} ports [{preview}{suffix}] in {WINDOW_SEC}s"
    event = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "src_ip": src_ip,
        "protocol": "portscan",
        "dst_port": int(ports_sorted[0]) if ports_sorted else 0,
        "eventid": eventid,
        "command": summary[:200],
        "raw": {
            "mitre": "T1595",
            "scan_type": scan_type,
            "proto": proto,
            "port_count": len(ports_sorted),
            "ports": ports_sorted[:30],
        },
    }
    try:
        body = json.dumps({"events": [event]}).encode("utf-8")
        req = urllib.request.Request(
            INGEST_URL,
            data=body,
            headers={"Content-Type": "application/json", "x-agent-token": TOKEN},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10):
            print(f"[alert] {src_ip} -> {summary}", flush=True)
    except Exception as e:
        print(f"[warn] ingest failed: {e}", flush=True)

def main():
    history = collections.defaultdict(list)   # src_ip -> [(ts, port, scan_type)]
    last_alert = {}
    print("[ok] UFW Nmap/PortScan detector started (T1595)", flush=True)

    proc = subprocess.Popen(
        ["journalctl", "-k", "-f", "-n", "0", "-o", "cat"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    for line in proc.stdout:
        if "[UFW BLOCK]" not in line:
            continue
        m = RE_BLOCK.search(line)
        if not m:
            continue
        src_ip, proto, dpt_str = m.group(1), m.group(2), m.group(3)
        dpt = int(dpt_str) if dpt_str else 0
        scan_type = detect_scan_type(line, proto)
        now = time.time()

        # تنظيف القراءات الأقدم من نافذة المراقبة
        recent = [(t, p, st) for (t, p, st) in history[src_ip] if now - t <= WINDOW_SEC]
        recent.append((now, dpt, scan_type))
        history[src_ip] = recent

        unique_ports = {p for (_, p, _) in recent if p > 0}
        is_stealth = scan_type in ("Xmas Scan (-sX)", "FIN Scan (-sF)", "Null Scan (-sN)")

        if (len(unique_ports) >= MIN_PORTS or is_stealth) and (now - last_alert.get(src_ip, 0) >= COOLDOWN_SEC):
            last_alert[src_ip] = now
            eventid = "nmap.stealth.scan" if is_stealth else "nmap.scan.detected"
            send_alert(src_ip, proto, scan_type, unique_ports or {dpt}, eventid)

if __name__ == "__main__":
    main()
