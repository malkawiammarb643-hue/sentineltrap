import json
import os
import sqlite3
import sys
import urllib.request

BASE = "/home/soc/dashboard/api"
ENV_FILE = os.path.join(BASE, "agent.env")
STATE_FILE = os.path.join(BASE, "sync_state.txt")
DB_URI = "file:/home/cowrie/attacks.db?mode=ro"
BATCH_SIZE = 500

def load_env(path):
    cfg = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip()
    return cfg

def get_last_id():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            txt = f.read().strip()
            if txt.isdigit():
                return int(txt)
    return 0

def save_last_id(last_id):
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        f.write(str(last_id))

def post_batch(url, token, events):
    body = json.dumps({"events": events}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "x-agent-token": token,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))

def main():
    limit = None
    if len(sys.argv) == 3 and sys.argv[1] == "--limit":
        limit = int(sys.argv[2])

    cfg = load_env(ENV_FILE)
    url = cfg["API_INGEST_URL"]
    token = cfg["AGENT_TOKEN"]
    last_id = get_last_id()

    con = sqlite3.connect(DB_URI, uri=True, timeout=10)
    con.row_factory = sqlite3.Row
    total = 0

    try:
        while True:
            take = BATCH_SIZE
            if limit is not None:
                rem = limit - total
                if rem <= 0:
                    break
                take = min(BATCH_SIZE, rem)

            rows = con.execute(
                """SELECT id, ts, src_ip, session, eventid, username, password, command, url, raw
                   FROM events WHERE id > ? ORDER BY id ASC LIMIT ?""",
                (last_id, take),
            ).fetchall()

            if not rows:
                break

            events = []
            max_id = last_id
            for r in rows:
                max_id = r["id"]
                if not r["src_ip"] or not r["eventid"]:
                    continue
                raw_obj = None
                if r["raw"]:
                    try:
                        raw_obj = json.loads(r["raw"])
                    except Exception:
                        raw_obj = {"raw_text": r["raw"]}

                events.append({
                    "ts": r["ts"],
                    "src_ip": r["src_ip"],
                    "protocol": "ssh",
                    "dst_port": 22,
                    "session": r["session"],
                    "eventid": r["eventid"],
                    "username": r["username"],
                    "password": r["password"],
                    "command": r["command"],
                    "url": r["url"],
                    "raw": raw_obj,
                })

            if events:
                post_batch(url, token, events)
                total += len(events)

            last_id = max_id
            save_last_id(last_id)
            print(f"Synced {total} events (last_id={last_id})", flush=True)
    finally:
        con.close()

    print(f"Done! Total synced this run: {total}")

if __name__ == "__main__":
    main()
