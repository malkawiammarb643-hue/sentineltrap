import datetime
import json
import os
import socket
import struct
import threading
import urllib.request
import uuid

ENV_FILE = "/home/soc/dashboard/api/agent.env"
FTP_PORT = 2121
MYSQL_PORT = 33306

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

def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def send_event(event):
    def _post():
        try:
            body = json.dumps({"events": [event]}).encode("utf-8")
            req = urllib.request.Request(
                INGEST_URL,
                data=body,
                headers={"Content-Type": "application/json", "x-agent-token": TOKEN},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10):
                pass
        except Exception as e:
            print(f"[warn] send_event failed: {e}", flush=True)
    threading.Thread(target=_post, daemon=True).start()

def handle_ftp(conn, addr):
    src_ip = addr[0]
    sid = uuid.uuid4().hex[:12]
    username = None
    send_event({
        "ts": now_iso(), "src_ip": src_ip, "protocol": "ftp",
        "dst_port": 21, "session": sid, "eventid": "ftp.connect",
    })
    try:
        conn.settimeout(20)
        conn.sendall(b"220 ProFTPD 1.3.5e Server (Debian) ready.\r\n")
        buf = b""
        for _ in range(12):
            chunk = conn.recv(1024)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                cmd = line.decode("utf-8", errors="replace").strip()
                if not cmd:
                    continue
                upper = cmd.upper()
                if upper.startswith("USER "):
                    username = cmd[5:].strip()[:120]
                    send_event({
                        "ts": now_iso(), "src_ip": src_ip, "protocol": "ftp",
                        "dst_port": 21, "session": sid, "eventid": "ftp.command",
                        "username": username, "command": f"USER {username}",
                    })
                    conn.sendall(f"331 Password required for {username}\r\n".encode())
                elif upper.startswith("PASS "):
                    password = cmd[5:].strip()[:120]
                    send_event({
                        "ts": now_iso(), "src_ip": src_ip, "protocol": "ftp",
                        "dst_port": 21, "session": sid, "eventid": "ftp.login.failed",
                        "username": username, "password": password,
                    })
                    conn.sendall(b"530 Login incorrect.\r\n")
                elif upper.startswith("QUIT"):
                    conn.sendall(b"221 Goodbye.\r\n")
                    return
                else:
                    send_event({
                        "ts": now_iso(), "src_ip": src_ip, "protocol": "ftp",
                        "dst_port": 21, "session": sid, "eventid": "ftp.command",
                        "command": cmd[:200],
                    })
                    conn.sendall(b"500 Unknown command.\r\n")
    except Exception:
        pass
    finally:
        conn.close()

def mysql_handshake_packet():
    version = b"8.0.35-0ubuntu0.24.04.1\x00"
    payload = (
        b"\x0a" + version + struct.pack("<I", 42)
        + b"12345678\x00" + b"\xff\xf7" + b"\x21" + b"\x02\x00"
        + b"\x0f\x81" + b"\x15" + b"\x00" * 10
        + b"123456789012\x00" + b"mysql_native_password\x00"
    )
    return struct.pack("<I", len(payload))[:3] + b"\x00" + payload

def mysql_access_denied(user):
    msg = f"Access denied for user '{user or ''}'@'localhost' (using password: YES)".encode("utf-8", errors="replace")
    payload = b"\xff" + struct.pack("<H", 1045) + b"#28000" + msg
    return struct.pack("<I", len(payload))[:3] + b"\x02" + payload

def handle_mysql(conn, addr):
    src_ip = addr[0]
    sid = uuid.uuid4().hex[:12]
    send_event({
        "ts": now_iso(), "src_ip": src_ip, "protocol": "mysql",
        "dst_port": 3306, "session": sid, "eventid": "mysql.connect",
    })
    try:
        conn.settimeout(15)
        conn.sendall(mysql_handshake_packet())
        data = conn.recv(1024)
        username = None
        if len(data) > 36:
            # Skip 4-byte MySQL packet header + 32-byte client capability/charset/reserved
            rest = data[36:]
            if b"\x00" in rest:
                raw_user = rest.split(b"\x00", 1)[0]
                username = raw_user.decode("utf-8", errors="replace")[:120]
            send_event({
                "ts": now_iso(), "src_ip": src_ip, "protocol": "mysql",
                "dst_port": 3306, "session": sid, "eventid": "mysql.login.failed",
                "username": username,
            })
            conn.sendall(mysql_access_denied(username))
    except Exception:
        pass
    finally:
        conn.close()

def serve(port, handler, name):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(64)
    print(f"[ok] {name} honeypot listening on 0.0.0.0:{port}", flush=True)
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handler, args=(conn, addr), daemon=True).start()

if __name__ == "__main__":
    t1 = threading.Thread(target=serve, args=(FTP_PORT, handle_ftp, "FTP"), daemon=True)
    t2 = threading.Thread(target=serve, args=(MYSQL_PORT, handle_mysql, "MySQL"), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
