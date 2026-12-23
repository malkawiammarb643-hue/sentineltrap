require("dotenv").config();
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const { createClient } = require("@supabase/supabase-js");

const app = express();
app.use(cors());
app.use(express.json({ limit: "2mb" }));
app.set("trust proxy", 1);

const SESSION_COOKIE = "sentinel_session";
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const loginAttempts = new Map();

function parseCookie(header, name) {
  if (!header) return null;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) return decodeURIComponent(part.slice(idx + 1).trim());
  }
  return null;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(":") || typeof password !== "string") return false;
  const [salt, keyHex] = stored.split(":");
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(keyHex, "hex");
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

const USERS_FILE = "/home/soc/dashboard/api/users.json";
function findUser(username) {
  if (username === (process.env.ADMIN_USER || "admin")) {
    return { username, role: "admin", pass_hash: process.env.ADMIN_PASS_HASH };
  }
  try {
    if (fs.existsSync(USERS_FILE)) {
      const list = JSON.parse(fs.readFileSync(USERS_FILE, "utf8"));
      return list.find((u) => u.username === username) || null;
    }
  } catch {}
  return null;
}

function signSession(username, role) {
  const secret = process.env.SESSION_SECRET || "";
  const payload = Buffer.from(JSON.stringify({ u: username, r: role, exp: Date.now() + SESSION_TTL_MS })).toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function verifySession(token) {
  const secret = process.env.SESSION_SECRET || "";
  if (!token || !secret || !token.includes(".")) return null;
  const [payload, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", secret).update(payload).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data.exp || Date.now() > data.exp) return null;
    return { user: data.u, role: data.r || "admin" };
  } catch {
    return null;
  }
}

app.post("/api/auth/login", (req, res) => {
  const ip = req.ip || "unknown";
  const now = Date.now();
  const entry = loginAttempts.get(ip) || { count: 0, resetAt: now + 15 * 60 * 1000 };
  if (now > entry.resetAt) { entry.count = 0; entry.resetAt = now + 15 * 60 * 1000; }
  if (entry.count >= 3) {
    return res.status(429).json({ error: "Too many login attempts. Locked for 15 minutes." });
  }

  const { username, password } = req.body || {};
  const found = findUser(String(username || "").trim());
  const okPass = found && verifyPassword(password, found.pass_hash);
  if (!found || !okPass) {
    entry.count += 1;
    loginAttempts.set(ip, entry);
    return res.status(401).json({ error: "Invalid username or password" });
  }

  loginAttempts.delete(ip);
  const token = signSession(found.username, found.role);
  res.setHeader(
    "Set-Cookie",
    `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Secure; Max-Age=${SESSION_TTL_MS / 1000}`
  );
  res.json({ authenticated: true, user: found.username, role: found.role });
});

app.post("/api/auth/logout", (req, res) => {
  res.setHeader(
    "Set-Cookie",
    `${SESSION_COOKIE}=; HttpOnly; Path=/; SameSite=Lax; Secure; Max-Age=0`
  );
  res.json({ ok: true });
});

app.get("/api/auth/me", (req, res) => {
  const sess = verifySession(parseCookie(req.headers.cookie, SESSION_COOKIE));
  if (!sess) return res.status(401).json({ authenticated: false });
  res.json({ authenticated: true, user: sess.user, role: sess.role });
});

const PUBLIC_API_PATHS = new Set(["/api/health", "/api/ingest", "/api/auth/login", "/api/auth/logout", "/api/auth/me"]);
app.use((req, res, next) => {
  if (!req.path.startsWith("/api/") || PUBLIC_API_PATHS.has(req.path)) return next();
  const sess = verifySession(parseCookie(req.headers.cookie, SESSION_COOKIE));
  if (!sess) return res.status(401).json({ error: "Authentication required" });
  req.authUser = sess.user;
  req.authRole = sess.role;

  // RBAC enforcement
  if (req.method === "POST" && req.path === "/api/servers" && sess.role !== "admin") {
    return res.status(403).json({ error: "Forbidden: admin role required" });
  }
  if (req.method === "POST" && /^\/api\/files\/.+\/scan$/.test(req.path) && sess.role !== "admin") {
    return res.status(403).json({ error: "Forbidden: admin role required" });
  }
  if (req.method === "GET" && /^\/api\/files\/.+\/analyze$/.test(req.path) && !["admin", "analyst"].includes(sess.role)) {
    return res.status(403).json({ error: "Forbidden: analyst or admin role required" });
  }
  if (req.path === "/api/files" && !["admin", "analyst"].includes(sess.role)) {
    return res.status(403).json({ error: "Forbidden: analyst or admin role required" });
  }
  if (req.path === "/api/suricata" && !["admin", "analyst"].includes(sess.role)) {
    return res.status(403).json({ error: "Forbidden: analyst or admin role required" });
  }
  if (req.method === "POST" && /^\/api\/ip\/.+\/ai$/.test(req.path) && !["admin", "analyst"].includes(sess.role)) {
    return res.status(403).json({ error: "Forbidden: analyst or admin role required" });
  }
  if (req.path.startsWith("/api/ip/") && !["admin", "analyst"].includes(sess.role)) {
    return res.status(403).json({ error: "Forbidden: analyst or admin role required" });
  }
  next();
});

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY
);

const sha256 = (text) => crypto.createHash("sha256").update(text).digest("hex");

const fs = require("fs");
const { execFileSync } = require("child_process");
const CACHE_FILE = "/home/soc/dashboard/api/stats_snapshot.json";
const statsCache = new Map();
try {
  if (fs.existsSync(CACHE_FILE)) {
    const saved = JSON.parse(fs.readFileSync(CACHE_FILE, "utf8"));
    for (const [k, v] of Object.entries(saved)) statsCache.set(k, v);
    console.log(`Loaded ${statsCache.size} cached stats from disk`);
  }
} catch {}

function saveStatsCache() {
  try {
    const obj = Object.fromEntries(statsCache.entries());
    fs.writeFileSync(CACHE_FILE, JSON.stringify(obj));
  } catch {}
}

async function cachedRpc(key, fn, ttlMs = 300000) {
  const hit = statsCache.get(key);
  if (hit && Date.now() - hit.ts < ttlMs) return hit.data;
  try {
    const data = await fn();
    if (data && (!Array.isArray(data) || data.length > 0)) {
      statsCache.set(key, { data, ts: Date.now() });
      saveStatsCache();
    }
    return data;
  } catch (e) {
    if (hit) return hit.data;
    throw e;
  }
}

const ALLOWED_TOP = new Set(["passwords", "usernames", "ips", "commands", "ports"]);

async function lookupGeo(ip) {
  try {
    const r = await fetch(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,city,lat,lon,as,isp,org,mobile,proxy,hosting`,
      { signal: AbortSignal.timeout(5000) }
    );
    const d = await r.json();
    if (d.status !== "success") return null;
    return {
      ip,
      country: d.country || null,
      country_code: d.countryCode || null,
      city: d.city || null,
      lat: d.lat ?? null,
      lon: d.lon ?? null,
      asn: d.as || null,
      isp: d.isp || d.org || null,
      is_proxy: Boolean(d.proxy),
      is_hosting: Boolean(d.hosting),
      is_mobile: Boolean(d.mobile),
      updated_at: new Date().toISOString(),
    };
  } catch {
    return null;
  }
}

async function lookupAbuse(ip) {
  if (!process.env.ABUSEIPDB_API_KEY) return null;
  try {
    const r = await fetch(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
      {
        headers: { Key: process.env.ABUSEIPDB_API_KEY, Accept: "application/json" },
        signal: AbortSignal.timeout(5000),
      }
    );
    const d = await r.json();
    return d?.data?.abuseConfidenceScore ?? null;
  } catch {
    return null;
  }
}

app.get("/api/health", (req, res) => {
  res.json({ ok: true, service: "honeypot-api" });
});

// 1. إدارة السيرفرات
app.get("/api/servers", async (req, res) => {
  const { data, error } = await supabase
    .from("servers")
    .select("id, name, ip_address, location, ports, status, last_seen, created_at")
    .order("created_at", { ascending: true });

  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.post("/api/servers", async (req, res) => {
  const { name, ip_address, location, ports } = req.body;
  if (!name || !ip_address) {
    return res.status(400).json({ error: "name and ip_address are required" });
  }

  const rawToken = "hp_" + crypto.randomBytes(24).toString("hex");
  const { data, error } = await supabase
    .from("servers")
    .insert({
      name,
      ip_address,
      location: location || null,
      ports: Array.isArray(ports) && ports.length ? ports : ["22"],
      agent_token_hash: sha256(rawToken),
    })
    .select("id, name, ip_address, location, ports, status, created_at")
    .single();

  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json({ server: data, agent_token: rawToken });
});

// 2. استقبال الأحداث من السيرفرات
app.post("/api/ingest", async (req, res) => {
  const token = req.headers["x-agent-token"];
  if (!token) return res.status(401).json({ error: "missing x-agent-token" });

  const { data: srv, error: srvErr } = await supabase
    .from("servers")
    .select("id")
    .eq("agent_token_hash", sha256(token))
    .single();

  if (srvErr || !srv) return res.status(403).json({ error: "invalid token" });

  const events = Array.isArray(req.body.events) ? req.body.events : [];
  if (!events.length) return res.status(400).json({ error: "events array required" });

  const rows = events.map((e) => ({
    server_id: srv.id,
    ts: e.ts || new Date().toISOString(),
    src_ip: e.src_ip,
    protocol: e.protocol || "ssh",
    dst_port: Number(e.dst_port) || 22,
    session: e.session || null,
    eventid: e.eventid,
    username: e.username || null,
    password: e.password || null,
    command: e.command || null,
    url: e.url || null,
    raw: e.raw || e,
  }));

  const { error: insErr } = await supabase.from("events").insert(rows);
  if (insErr) return res.status(500).json({ error: insErr.message });

  await supabase
    .from("servers")
    .update({ last_seen: new Date().toISOString() })
    .eq("id", srv.id);

  res.json({ inserted: rows.length });
});

// 3. الإحصائيات السريعة (RPC)
app.get("/api/summary", async (req, res) => {
  const key = `sum:${req.query.server_id||""}:${req.query.protocol||""}`;
  try {
    const out = await cachedRpc(key, async () => {
      if (!req.query.server_id && !req.query.protocol) {
        const { data: c, error: cErr } = await supabase
          .from("summary_cache")
          .select("events,unique_ips,sessions,commands,first_seen,last_seen")
          .eq("id", 1)
          .single();
        if (!cErr && c) return c;
      }
      const { data, error } = await supabase.rpc("get_summary", {
        p_server_id: req.query.server_id || null,
        p_protocol: req.query.protocol || null,
      });
      if (error) throw error;
      return data && data[0] ? data[0] : {};
    });
    res.json(out);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get("/api/top/:what", async (req, res) => {
  const { what } = req.params;
  if (!ALLOWED_TOP.has(what)) return res.status(404).json({ error: "unknown metric" });
  const key = `top:${what}:${req.query.server_id||""}:${req.query.protocol||""}`;
  try {
    const out = await cachedRpc(key, async () => {
      const { data, error } = await supabase.rpc("get_top_stats", {
        p_what: what,
        p_server_id: req.query.server_id || null,
        p_protocol: req.query.protocol || null,
      });
      if (error) throw error;
      return data || [];
    });
    res.json(out);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get("/api/timeline", async (req, res) => {
  const key = `tl:${req.query.server_id||""}:${req.query.protocol||""}`;
  try {
    const out = await cachedRpc(key, async () => {
      const { data, error } = await supabase.rpc("get_timeline", {
        p_server_id: req.query.server_id || null,
        p_protocol: req.query.protocol || null,
      });
      if (error) throw error;
      return data || [];
    });
    res.json(out);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get("/api/recent", async (req, res) => {
  let query = supabase
    .from("events")
    .select("id, server_id, ts, src_ip, protocol, dst_port, eventid, username, password, command")
    .order("id", { ascending: false })
    .limit(20);

  if (req.query.server_id) query = query.eq("server_id", req.query.server_id);
  if (req.query.protocol) query = query.eq("protocol", req.query.protocol);

  const { data, error } = await query;
  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

// 4. فحص الـ IP (كاش + جلب GeoIP تلقائي + AbuseIPDB إن توفر المفتاح)
function incCount(map, key) {
  if (!key) return;
  map.set(key, (map.get(key) || 0) + 1);
}
function topEntries(map, limit = 10) {
  return [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, limit).map(([name, count]) => ({ name, count }));
}
function readSuricataForIp(ip) {
  const evePath = "/var/log/suricata/eve.json";
  try {
    if (!fs.existsSync(evePath)) return [];
    const stat = fs.statSync(evePath);
    const readSize = Math.min(stat.size, 512 * 1024);
    const buf = Buffer.alloc(readSize);
    const fd = fs.openSync(evePath, "r");
    fs.readSync(fd, buf, 0, readSize, stat.size - readSize);
    fs.closeSync(fd);
    const lines = buf.toString("utf8").split("\n");
    if (stat.size > readSize) lines.shift();
    const out = [];
    for (let i = lines.length - 1; i >= 0 && out.length < 15; i--) {
      const l = lines[i].trim();
      if (!l || !l.includes(ip)) continue;
      try {
        const ev = JSON.parse(l);
        if (ev.src_ip === ip || ev.dest_ip === ip) {
          out.push({
            ts: ev.timestamp,
            event_type: ev.event_type,
            dest_port: ev.dest_port || null,
            proto: ev.proto || "-",
            signature: ev.alert?.signature || ev.ssh?.client?.software_version || ev.dns?.rrname || ev.http?.hostname || "-",
            severity: ev.alert?.severity ?? null,
          });
        }
      } catch {}
    }
    return out;
  } catch { return []; }
}

app.get("/api/ip/:ip", async (req, res) => {
  const ip = req.params.ip.trim();
  const [{ data: existing }, { count, error: cntErr }, { data: recentEvs }, { data: files }] = await Promise.all([
    supabase.from("ip_cache").select("*").eq("ip", ip).maybeSingle(),
    supabase.from("events").select("id", { count: "exact", head: true }).eq("src_ip", ip),
    supabase.from("events")
      .select("ts, protocol, dst_port, eventid, username, password, command")
      .eq("src_ip", ip)
      .order("ts", { ascending: false })
      .limit(500),
    supabase.from("file_scans")
      .select("filename, sha256, file_type, size_bytes, first_seen, vt_malicious, vt_total")
      .eq("src_ip", ip)
      .order("first_seen", { ascending: false })
      .limit(20),
  ]);

  if (cntErr) return res.status(500).json({ error: cntErr.message });

  let info = existing;
  if (!info || !info.isp) {
    const geo = await lookupGeo(ip);
    const abuse = await lookupAbuse(ip);
    if (geo) {
      if (abuse !== null) geo.abuse_score = abuse;
      await supabase.from("ip_cache").upsert(geo, { onConflict: "ip" });
      info = geo;
    }
  } else if (info.abuse_score === null || info.abuse_score === undefined) {
    const abuse = await lookupAbuse(ip);
    if (abuse !== null) {
      info = { ...info, abuse_score: abuse };
      await supabase.from("ip_cache").update({ abuse_score: abuse }).eq("ip", ip);
    }
  }

  const evs = recentEvs || [];
  const protoMap = new Map();
  const userMap = new Map();
  const passMap = new Map();
  const cmdSet = new Set();
  const mitre = new Set();
  let failCount = 0;

  for (const e of evs) {
    incCount(protoMap, `${e.protocol || "unknown"} (${e.dst_port || "-"})`);
    incCount(userMap, e.username);
    incCount(passMap, e.password);
    if (e.command && cmdSet.size < 25) cmdSet.add(e.command);

    const eid = e.eventid || "";
    const cmd = (e.command || "").toLowerCase();
    const u = (e.username || "").toLowerCase();
    if (e.protocol === "portscan" || eid.includes("portscan")) mitre.add("T1595 — Active Scanning");
    if (eid.includes("login.failed")) failCount++;
    if (["root", "admin", "ubuntu", "support", "guest", "test", "pi"].includes(u)) mitre.add("T1078.001 — Default Accounts");
    if (eid === "cowrie.command.input") mitre.add("T1059.004 — Unix Shell");
    if (/\b(uname|whoami|id|lscpu|nproc|cat \/etc|\/proc\/)\b/.test(cmd)) mitre.add("T1082 — System Info Discovery");
    if (/\b(wget|curl|tftp|scp|chmod \+x)\b/.test(cmd)) mitre.add("T1105 — Ingress Tool Transfer");
    if (eid.includes("direct-tcpip")) mitre.add("T1090 / T1572 — Proxy / Tunneling");
  }
  if (failCount >= 5) mitre.add("T1110 — Brute Force");
  if ((files || []).length > 0) mitre.add("T1105 — Ingress Tool Transfer");

  // Behavioral Attack Classification (heuristics + evidence)
  const uniqUsers = userMap.size;
  const uniqPass = passMap.size;
  const cmdJoined = [...cmdSet].join(" \n ").toLowerCase();
  const hasDropper = /busybox|echo\s+-ne\s+["']?\\x|>>\s*\.[a-z0-9]|chmod\s+\+x|\b(wget|curl|tftp)\b/.test(cmdJoined);
  const hasPortscan = [...mitre].some((m) => m.startsWith("T1595"));
  const hasTunnel = [...mitre].some((m) => m.startsWith("T1090"));

  let ratePerMin = 0;
  if (evs.length >= 2) {
    const tNewest = new Date(evs[0].ts).getTime();
    const tOldest = new Date(evs[evs.length - 1].ts).getTime();
    const spanMin = Math.max(1, (tNewest - tOldest) / 60000);
    ratePerMin = Number((failCount / spanMin).toFixed(1));
  }

  const evidence = [];
  let primary = "Manual / Low-Volume Probe";
  let severity = "LOW";
  let confidence = "Medium";

  if (hasDropper || (files || []).length > 0) {
    primary = "IoT / Mirai-Style Malware Dropper";
    severity = "CRITICAL";
    confidence = "High";
    if (/busybox/.test(cmdJoined)) evidence.push("Executed /bin/busybox commands (common IoT botnet marker)");
    if (/echo\s+-ne/.test(cmdJoined)) evidence.push("Used hex byte dropper via 'echo -ne' to write binary payload");
    if (/wget|curl|tftp/.test(cmdJoined)) evidence.push("Attempted remote payload download (wget/curl/tftp)");
    if ((files || []).length > 0) evidence.push(`Uploaded ${(files || []).length} captured file(s)`);
  } else if (hasTunnel) {
    primary = "Proxy / Tunneling Abuse";
    severity = "HIGH";
    confidence = "High";
    evidence.push("Sent cowrie.direct-tcpip.request forwarding attempts");
  } else if (uniqUsers >= 6 && uniqUsers > uniqPass * 2) {
    primary = "Password Spraying (T1110.003)";
    severity = "HIGH";
    confidence = "High";
    evidence.push(`Tested ${uniqUsers} distinct usernames against only ${uniqPass} distinct password(s)`);
  } else if (failCount >= 5) {
    primary = "Dictionary / Brute Force (Hydra/Medusa pattern)";
    severity = "HIGH";
    confidence = failCount >= 20 ? "High" : "Medium";
    evidence.push(`${failCount} failed login attempts (~${ratePerMin}/min in sampled window)`);
    evidence.push(`${uniqUsers} username(s) x ${uniqPass} password(s)`);
  } else if (hasPortscan) {
    primary = "Active Port Scanner (Nmap/Masscan pattern)";
    severity = "MEDIUM";
    confidence = "High";
    evidence.push("Triggered UFW [UFW BLOCK] multi-port scan detection (T1595)");
  } else {
    evidence.push(`${evs.length} recent event(s), ${failCount} failed login(s), ${cmdSet.size} command(s)`);
  }

  const attack_profile = { primary, severity, confidence, rate_per_min: ratePerMin, evidence };

  res.json({
    attack_profile,
    ip,
    total_events: count || 0,
    first_seen: evs.length ? evs[evs.length - 1].ts : null,
    last_seen: evs.length ? evs[0].ts : null,
    geo_and_reputation: info || null,
    protocols: topEntries(protoMap, 10),
    usernames: topEntries(userMap, 10),
    passwords: topEntries(passMap, 10),
    commands: [...cmdSet],
    mitre: [...mitre],
    files: files || [],
    timeline: evs.slice(0, 25),
    suricata: readSuricataForIp(ip),
  });
});

// 5. نقاط الخريطة (من جدول ip_cache)
function isPrivateIp(ip) {
  if (!ip) return true;
  return /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.|::1$|fc|fd|fe80)/i.test(ip);
}

app.get("/api/map", async (req, res) => {
  try {
    let q = supabase
      .from("events")
      .select("src_ip, ts, protocol, dst_port")
      .order("ts", { ascending: false })
      .limit(1000);
    if (req.query.server_id) q = q.eq("server_id", req.query.server_id);
    if (req.query.protocol) q = q.eq("protocol", req.query.protocol);

    const { data: evs, error: evErr } = await q;
    if (evErr) return res.status(500).json({ error: evErr.message });

    const latestByIp = new Map();
    for (const e of (evs || [])) {
      if (isPrivateIp(e.src_ip)) continue;
      if (!latestByIp.has(e.src_ip)) {
        latestByIp.set(e.src_ip, { ts: e.ts, protocol: e.protocol, dst_port: e.dst_port });
      }
      if (latestByIp.size >= 40) break;
    }

    const ips = [...latestByIp.keys()];
    if (!ips.length) return res.json([]);

    const { data: cached } = await supabase
      .from("ip_cache")
      .select("ip, country, country_code, city, lat, lon, asn, isp, is_proxy, is_hosting, is_mobile, abuse_score")
      .in("ip", ips);

    const geoMap = new Map((cached || []).map((r) => [r.ip, r]));
    const missing = ips.filter((ip) => !geoMap.has(ip)).slice(0, 12);

    if (missing.length) {
      const resolved = await Promise.all(missing.map((ip) => lookupGeo(ip)));
      const valid = resolved.filter(Boolean);
      if (valid.length) {
        await supabase.from("ip_cache").upsert(valid, { onConflict: "ip" });
        for (const row of valid) geoMap.set(row.ip, row);
      }
    }

    const out = [];
    for (const [ip, meta] of latestByIp.entries()) {
      const g = geoMap.get(ip);
      if (g && g.lat != null && g.lon != null) {
        out.push({ ...g, last_seen: meta.ts, protocol: meta.protocol, dst_port: meta.dst_port });
      }
    }
    res.json(out);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// 6. الملفات المرفوعة وفحص هاش VirusTotal (فحص الهاش فقط بدون رفع الملف)
app.get("/api/files", async (req, res) => {
  const { data, error } = await supabase
    .from("file_scans")
    .select("*")
    .order("first_seen", { ascending: false })
    .limit(50);

  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.post("/api/files/:sha/scan", async (req, res) => {
  const sha = req.params.sha.trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(sha)) {
    return res.status(400).json({ error: "invalid sha256" });
  }
  if (!process.env.VT_API_KEY) {
    return res.status(400).json({ error: "VT_API_KEY not configured in .env" });
  }
  try {
    const r = await fetch(`https://www.virustotal.com/api/v3/files/${sha}`, {
      headers: { "x-apikey": process.env.VT_API_KEY },
      signal: AbortSignal.timeout(8000),
    });
    if (r.status === 404) return res.json({ status: "not_found_on_vt", sha256: sha });
    const d = await r.json();
    const stats = d?.data?.attributes?.last_analysis_stats;
    if (!stats) return res.status(502).json({ error: "unexpected VT response" });

    const vt_malicious = stats.malicious || 0;
    const vt_total = Object.values(stats).reduce((a, b) => a + (Number(b) || 0), 0);
    const scanned_at = new Date().toISOString();

    await supabase
      .from("file_scans")
      .update({ vt_malicious, vt_total, scanned_at })
      .eq("sha256", sha);

    res.json({ sha256: sha, vt_malicious, vt_total, scanned_at });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get("/api/suricata", (req, res) => {
  const evePath = "/var/log/suricata/eve.json";
  const wantType = String(req.query.type || "alert").toLowerCase();
  try {
    if (!fs.existsSync(evePath)) return res.json({ events: [], alert_count: 0, total_tail: 0 });
    const stat = fs.statSync(evePath);
    const readSize = Math.min(stat.size, 512 * 1024);
    const buf = Buffer.alloc(readSize);
    const fd = fs.openSync(evePath, "r");
    fs.readSync(fd, buf, 0, readSize, stat.size - readSize);
    fs.closeSync(fd);

    const lines = buf.toString("utf8").split("\n");
    if (stat.size > readSize) lines.shift(); // drop partial first line

    let alertCount = 0;
    const matched = [];
    for (let i = lines.length - 1; i >= 0; i--) {
      const line = lines[i].trim();
      if (!line) continue;
      let ev;
      try { ev = JSON.parse(line); } catch { continue; }
      if (ev.event_type === "alert") alertCount++;
      if (wantType !== "all" && ev.event_type !== wantType) continue;
      if (matched.length < 100) {
        matched.push({
          ts: ev.timestamp,
          event_type: ev.event_type,
          src_ip: ev.src_ip || "-",
          src_port: ev.src_port || null,
          dest_ip: ev.dest_ip || "-",
          dest_port: ev.dest_port || null,
          proto: ev.proto || "-",
          signature: ev.alert?.signature || ev.ssh?.client?.software_version || ev.dns?.rrname || ev.http?.hostname || ev.tls?.sni || "-",
          category: ev.alert?.category || "-",
          severity: ev.alert?.severity ?? null,
        });
      }
    }
    res.json({ events: matched, alert_count: alertCount, total_tail: lines.length, file_size: stat.size });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get("/api/files/:sha/analyze", async (req, res) => {
  const sha = String(req.params.sha || "").trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(sha)) {
    return res.status(400).json({ error: "Invalid SHA-256 hash" });
  }
  const filePath = `/home/cowrie/cowrie/var/lib/cowrie/downloads/${sha}`;
  try {
    const { data: dbRec } = await supabase
      .from("file_scans")
      .select("sha256, filename, file_type, size_bytes, src_ip, first_seen, vt_malicious, vt_total")
      .eq("sha256", sha)
      .maybeSingle();

    if (!fs.existsSync(filePath)) {
      return res.json({
        sha256: sha,
        available_on_disk: false,
        db_record: dbRec || null,
        note: "File metadata found, but binary not readable by API user.",
      });
    }

    const stat = fs.statSync(filePath);
    let fileType = "unknown";
    try {
      fileType = execFileSync("/usr/bin/file", ["-b", filePath], { timeout: 5000 }).toString("utf8").trim();
    } catch {}

    let rawStrings = "";
    try {
      rawStrings = execFileSync("/usr/bin/strings", ["-n", "6", filePath], {
        timeout: 5000,
        maxBuffer: 2 * 1024 * 1024,
      }).toString("utf8");
    } catch {}

    const lines = rawStrings.split("\n").map((s) => s.trim()).filter(Boolean);
    const urls = [...new Set(rawStrings.match(/https?:\/\/[^\s"'<>]+/gi) || [])].slice(0, 20);
    const ips = [...new Set(rawStrings.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [])]
      .filter((ip) => ip !== "0.0.0.0" && ip !== "127.0.0.1")
      .slice(0, 20);

    const kwList = ["wget", "curl", "chmod", "busybox", "/bin/sh", "/bin/bash", "/tmp/", "/dev/shm", "crontab", "authorized_keys", "/etc/passwd", "/etc/shadow", "iptables", "pkill", "killall", "sshd", "python", "perl", "tftp"];
    const lower = rawStrings.toLowerCase();
    const keywords = kwList.filter((k) => lower.includes(k));

    res.json({
      sha256: sha,
      available_on_disk: true,
      file_type: fileType,
      size_bytes: stat.size,
      urls,
      ips,
      keywords,
      sample_strings: lines.slice(0, 25).map((s) => s.slice(0, 120)),
      total_strings: lines.length,
      db_record: dbRec || null,
    });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.get("/api/mitre", async (req, res) => {
  try {
    const out = await cachedRpc("mitre:live", async () => {
      let local = { brute: 0, defaults: 0, shell: 0, discovery: 0, tunneling: 0 };
      try {
        const py = `
import json, sqlite3
con = sqlite3.connect("file:/home/cowrie/attacks.db?mode=ro", uri=True)
q = lambda sql: con.execute(sql).fetchone()[0] or 0
print(json.dumps({
  "brute": q("SELECT COUNT(*) FROM events WHERE eventid LIKE '%login.failed%'"),
  "defaults": q("SELECT COUNT(*) FROM events WHERE LOWER(username) IN ('root','admin','ubuntu','support','guest','test','pi')"),
  "shell": q("SELECT COUNT(*) FROM events WHERE eventid='cowrie.command.input'"),
  "discovery": q("SELECT COUNT(*) FROM events WHERE eventid='cowrie.command.input' AND (command LIKE '%uname%' OR command LIKE '%whoami%' OR command LIKE '%nproc%' OR command LIKE '%lscpu%' OR command LIKE '%/proc/%' OR command LIKE '%cat /etc%' OR command LIKE '% id %' OR command='id')"),
  "tunneling": q("SELECT COUNT(*) FROM events WHERE eventid LIKE '%direct-tcpip%'"),
}))
`;
        const raw = execFileSync("/usr/bin/python3", ["-c", py], { timeout: 10000 }).toString("utf8").trim();
        local = JSON.parse(raw);
      } catch {}

      const ports = statsCache.get("top:ports::")?.data || [];
      const portscanCount = ports
        .filter((p) => String(p.name || "").includes("portscan"))
        .reduce((acc, p) => acc + (Number(p.n) || 0), 0);

      const { count: fileCount } = await supabase
        .from("file_scans")
        .select("sha256", { count: "exact", head: true });

      let suriAlerts = 0;
      try {
        const evePath = "/var/log/suricata/eve.json";
        if (fs.existsSync(evePath)) {
          const st = fs.statSync(evePath);
          const rs = Math.min(st.size, 512 * 1024);
          const buf = Buffer.alloc(rs);
          const fd = fs.openSync(evePath, "r");
          fs.readSync(fd, buf, 0, rs, st.size - rs);
          fs.closeSync(fd);
          suriAlerts = (buf.toString("utf8").match(/"event_type":"alert"/g) || []).length;
        }
      } catch {}

      return {
        techniques: [
          { id: "T1595", tactic: "Reconnaissance", name: "Active Scanning", count: portscanCount + suriAlerts, source: "UFW Portscan + Suricata IDS", desc: "Port scans (Nmap/Masscan) and live Suricata alert hits." },
          { id: "T1110", tactic: "Credential Access", name: "Brute Force", count: local.brute, source: "SQLite attacks.db (login.failed)", desc: "Exact failed login attempts captured across Cowrie honeypots." },
          { id: "T1078.001", tactic: "Initial Access", name: "Default Accounts", count: local.defaults, source: "SQLite attacks.db (auth usernames)", desc: "Attempts using default accounts (root, admin, ubuntu, support, guest, test, pi)." },
          { id: "T1059.004", tactic: "Execution", name: "Unix Shell", count: local.shell, source: "SQLite attacks.db (command.input)", desc: "Exact shell commands executed inside fake honeypot sessions." },
          { id: "T1082", tactic: "Discovery", name: "System Information Discovery", count: local.discovery, source: "SQLite attacks.db (command analysis)", desc: "Commands probing OS, CPU, permissions, /proc/*, or /etc/*." },
          { id: "T1105", tactic: "Command & Control", name: "Ingress Tool Transfer", count: fileCount || 0, source: "Supabase file_scans (static only)", desc: "Unique captured malware/scripts (hash & strings triage only)." },
          { id: "T1090 / T1572", tactic: "Command & Control", name: "Proxy / Protocol Tunneling", count: local.tunneling, source: "SQLite attacks.db (direct-tcpip)", desc: "Live forwarding attempts using the server as an open proxy/tunnel." },
        ],
        total_files: fileCount || 0,
        suricata_alerts_tail: suriAlerts,
      };
    }, 60000);
    res.json(out);
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

let commandsCache = { ts: 0, data: null };

app.get("/api/commands", async (req, res) => {
  if (!["admin", "analyst"].includes(req.authRole)) return res.status(403).json({ error: "Forbidden: admin or analyst role required" });
  const search = String(req.query.q || "").trim().toLowerCase().slice(0, 120);
  const categoryFilter = String(req.query.category || "all").trim().toLowerCase();
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 100, 10), 300);

  try {
    const now = Date.now();
    if (!commandsCache.data || now - commandsCache.ts > 60000) {
      const py = `
import json, sqlite3

def classify(cmd):
    c = cmd.lower().strip()
    if any(k in c for k in ("wget", "curl", "tftp", "ftpget", "echo -ne", "base64", "chmod +x", "chmod 777", "/tmp/", "/dev/shm", "scp ")):
        return "dropper"
    if any(k in c for k in ("kill -9", "killall", "pkill", "rm -rf", "history -c", "unset hist", "/proc/[0-9]")):
        return "evasion"
    if any(k in c for k in ("crontab", "authorized_keys", "passwd", "useradd", "adduser", "systemctl", "chkconfig", "rc.local", "/etc/init")):
        return "persistence"
    if any(k in c for k in ("uname", "whoami", "nproc", "lscpu", "cat /etc", "/proc/cpuinfo", "/proc/meminfo", "hostname", "ifconfig", "ip a", "ls ", "pwd", "free ", "df ")) or c in ("id", "ls", "w"):
        return "recon"
    if any(k in c for k in ("nc ", "netcat", "socat", "ping", "nslookup", "dig ", "iptables", "ufw")):
        return "network"
    if any(k in c for k in ("/bin/busybox", "linuxshell", "ping ;sh")) or c in ("system", "shell", "sh", "enable", "busybox"):
        return "iot_shell"
    return "other"

con = sqlite3.connect("file:/home/cowrie/attacks.db?mode=ro", uri=True)
rows = con.execute("""
    SELECT command, COUNT(*) AS cnt, COUNT(DISTINCT src_ip) AS ips
    FROM events
    WHERE eventid='cowrie.command.input' AND command IS NOT NULL AND TRIM(command) != ''
    GROUP BY command
    ORDER BY cnt DESC
    LIMIT 1000
""").fetchall()

total = con.execute("SELECT COUNT(*) FROM events WHERE eventid='cowrie.command.input' AND command IS NOT NULL AND TRIM(command) != ''").fetchone()[0] or 0
uniq = con.execute("SELECT COUNT(DISTINCT command) FROM events WHERE eventid='cowrie.command.input' AND command IS NOT NULL AND TRIM(command) != ''").fetchone()[0] or 0

cats = {}
items = []
for cmd, cnt, ips in rows:
    cat = classify(cmd)
    cats[cat] = cats.get(cat, 0) + cnt
    items.append({
        "command": cmd,
        "count": cnt,
        "unique_ips": ips,
        "category": cat,
    })

print(json.dumps({
    "total_commands": total,
    "unique_commands": uniq,
    "categories": cats,
    "items": items,
}))
`;
      const out = execFileSync("python3", ["-c", py], { encoding: "utf8", maxBuffer: 10 * 1024 * 1024 });
      commandsCache = { ts: now, data: JSON.parse(out) };
    }

    let items = commandsCache.data.items;
    if (categoryFilter && categoryFilter !== "all") {
      items = items.filter((r) => r.category === categoryFilter);
    }
    if (search) {
      items = items.filter((r) => r.command.toLowerCase().includes(search));
    }

    res.json({
      total_commands: commandsCache.data.total_commands,
      unique_commands: commandsCache.data.unique_commands,
      categories: commandsCache.data.categories,
      matched: items.length,
      items: items.slice(0, limit),
    });
  } catch (err) {
    console.error("commands error:", err.message);
    res.status(500).json({ error: "Failed to load commands" });
  }
});

app.post("/api/ip/:ip/ai", async (req, res) => {
  const ip = String(req.params.ip || "").trim();
  const report = req.body || {};
  const safeIp = /^[0-9a-fA-F.:]+$/.test(ip) ? ip : "UNKNOWN";
  const ufwRule = `sudo ufw insert 1 deny from ${safeIp} to any`;
  const profile = report.attack_profile || {};
  const geo = report.geo_and_reputation || {};
  const mitre = Array.isArray(report.mitre) ? report.mitre : [];
  const cmds = Array.isArray(report.commands) ? report.commands.slice(0, 15) : [];
  const users = Array.isArray(report.usernames) ? report.usernames.slice(0, 6).map((x) => `${x.name} (${x.count})`) : [];
  const passes = Array.isArray(report.passwords) ? report.passwords.slice(0, 6).map((x) => `${x.name} (${x.count})`) : [];
  const files = Array.isArray(report.files) ? report.files.slice(0, 5) : [];

  const apiKey = process.env.GEMINI_API_KEY;
  if (apiKey) {
    try {
      const prompt = [
        "You are a senior SOC analyst reviewing a passive honeypot (SentinelTrap) investigation.",
        "Write a concise, factual threat briefing in English (max 160 words) with these exact 4 short sections:",
        "1. Summary (what this IP did)",
        "2. Likely Tooling / Intent",
        "3. Risk Level (and why)",
        "4. Recommended Defense",
        "Never invent facts not present in the JSON. Evidence JSON:",
        JSON.stringify({
          ip: safeIp,
          total_events: report.total_events || 0,
          country: geo.country,
          city: geo.city,
          isp: geo.isp,
          asn: geo.asn,
          network_type: geo.is_proxy ? "VPN/Proxy" : geo.is_hosting ? "Hosting/VPS" : geo.is_mobile ? "Mobile" : "Residential/ISP",
          classification: profile.primary,
          severity: profile.severity,
          evidence: profile.evidence,
          mitre,
          top_usernames: users,
          top_passwords: passes,
          sample_commands: cmds,
          uploaded_files: files.map((f) => ({ filename: f.filename, type: f.file_type, size: f.size_bytes })),
        }),
      ].join("\n");

      const r = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=${encodeURIComponent(apiKey)}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }] }),
          signal: AbortSignal.timeout(15000),
        }
      );
      const d = await r.json();
      const textOut = d?.candidates?.[0]?.content?.parts?.[0]?.text;
      if (r.ok && textOut) {
        return res.json({ mode: "gemini", model: "gemini-3.5-flash-lite", analysis: textOut.trim(), ufw_rule: ufwRule });
      }
    } catch {}
  }

  // Transparent rule-based fallback when GEMINI_API_KEY is not configured
  const netType = geo.is_proxy ? "VPN/Proxy (masked origin)" : geo.is_hosting ? "Hosting/VPS (likely automated bot)" : geo.is_mobile ? "Mobile network (CGNAT/dynamic IP)" : "Residential/ISP";
  const lines = [
    `1. Summary: ${safeIp} (${geo.country || "Unknown"} / ${geo.city || "-"}, ${geo.isp || "-"} — ${netType}) generated ${Number(report.total_events || 0).toLocaleString()} events.`,
    `2. Classification & Intent: ${profile.primary || "Probe"} [${profile.severity || "LOW"} / Confidence: ${profile.confidence || "Medium"}]. ${(profile.evidence || []).join("; ") || "Low-volume activity observed."}`,
    `3. Techniques & Artifacts: MITRE = ${mitre.length ? mitre.join(", ") : "None flagged"}. Commands sampled = ${cmds.length}. Uploaded files = ${files.length}.`,
    `4. Recommended Defense: Monitor passively in SentinelTrap; if blocking is required in production, apply the UFW deny rule below and review fail2ban thresholds.`,
  ];
  res.json({
    mode: "heuristic",
    note: "Add GEMINI_API_KEY to ~/dashboard/api/.env for live Gemini AI briefings.",
    analysis: lines.join("\n\n"),
    ufw_rule: ufwRule,
  });
});

const port = process.env.PORT || 5000;
app.listen(port, "127.0.0.1", () => {
  console.log(`Honeypot API listening on http://127.0.0.1:${port}`);
});
