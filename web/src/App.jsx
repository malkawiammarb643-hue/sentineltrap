import { useEffect, useRef, useState } from "react";
import Login from "./Login";
import L from "leaflet";
import "leaflet/dist/leaflet.css";
import {
  Shield, Server, Search, FileWarning, RefreshCw, Activity, LogOut, ScrollText,
  Globe, Terminal, KeyRound, Users, Network, Plus, ExternalLink
} from "lucide-react";

const SERVER_POS = [50.11, 8.68]; // Contabo EU (approximate hub)

function buildCurve(from, to, steps = 24) {
  const lat1 = from[0], lon1 = from[1];
  const lat2 = to[0], lon2 = to[1];
  const midLat = (lat1 + lat2) / 2;
  const midLon = (lon1 + lon2) / 2;
  const dist = Math.hypot(lat2 - lat1, lon2 - lon1);
  const ctrlLat = midLat + Math.min(22, dist * 0.28);
  const pts = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    const u = 1 - t;
    pts.push([
      u * u * lat1 + 2 * u * t * ctrlLat + t * t * lat2,
      u * u * lon1 + 2 * u * t * midLon + t * t * lon2,
    ]);
  }
  return pts;
}

function BarCard({ title, icon: Icon, rows, onClickName, subtitleField }) {
  const max = Math.max(1, ...rows.map((r) => Number(r.n) || 0));
  return (
    <div className="card">
      <h3>{Icon && <Icon size={16} color="#38bdf8" />} {title}</h3>
      {rows.length === 0 ? (
        <div className="muted">No data yet.</div>
      ) : (
        rows.map((r, i) => (
          <div className="bar-row" key={i}>
            <span
              className={`bar-name ${onClickName ? "link" : ""}`}
              onClick={() => onClickName && onClickName(r.name)}
              title={r.name}
            >
              {r.name}
            </span>
            <span>
              <strong>{Number(r.n).toLocaleString()}</strong>
              {subtitleField && r.unique_ips != null && (
                <span className="muted"> ({r.unique_ips} IPs)</span>
              )}
            </span>
            <div className="bar-track">
              <div className="bar-fill" style={{ width: `${(Number(r.n) / max) * 100}%` }} />
            </div>
          </div>
        ))
      )}
    </div>
  );
}

function AttackMap({ points, onSelectIp }) {
  const elRef = useRef(null);
  const mapRef = useRef(null);
  const layerRef = useRef(null);

  useEffect(() => {
    if (!elRef.current || mapRef.current) return;
    const map = L.map(elRef.current, { maxBounds: [[-85, -180], [85, 180]], maxBoundsViscosity: 1.0, minZoom: 2 }).setView([28, 22], 2);
    L.tileLayer("https://tile.openstreetmap.org/{z}/{x}/{y}.png", {
      attribution: "&copy; OpenStreetMap contributors",
      maxZoom: 18,
      noWrap: true,
    }).addTo(map);
    layerRef.current = L.layerGroup().addTo(map);
    mapRef.current = map;
    return () => { map.remove(); mapRef.current = null; };
  }, []);

  useEffect(() => {
    if (!layerRef.current) return;
    layerRef.current.clearLayers();

    // Server hub marker
    L.circleMarker(SERVER_POS, {
      radius: 8, color: "#22c55e", fillColor: "#22c55e", fillOpacity: 0.9, weight: 2,
    }).bindPopup("<b>Main Honeypot Server</b><br/>Contabo EU (77.216.250.54)").addTo(layerRef.current);

    for (const p of points) {
      if (p.lat == null || p.lon == null) continue;
      const from = [p.lat, p.lon];
      const curve = buildCurve(from, SERVER_POS);
      L.polyline(curve, {
        color: "#38bdf8",
        weight: 1.6,
        opacity: 0.65,
        dashArray: "6 8",
        className: "attack-arc",
      }).addTo(layerRef.current);

      const m = L.circleMarker(from, {
        radius: 5.5, color: "#ef4444", fillColor: "#f97316", fillOpacity: 0.85, weight: 1.5,
      });
      const tag = p.is_proxy
        ? `<span style="color:#f59e0b;font-weight:600">VPN / Proxy</span>`
        : p.is_hosting
        ? `<span style="color:#a78bfa;font-weight:600">Hosting / VPS</span>`
        : p.is_mobile
        ? `<span style="color:#38bdf8;font-weight:600">Mobile</span>`
        : `<span style="color:#4ade80;font-weight:600">Residential / ISP</span>`;
      m.bindPopup(`<b>${p.ip}</b><br/>${p.city || ""}, ${p.country || ""}<br/><b>ISP:</b> ${p.isp || "-"}<br/><b>Type:</b> ${tag}<br/><small>${p.asn || ""}</small>`);
      m.on("click", () => onSelectIp && onSelectIp(p.ip));
      m.addTo(layerRef.current);
    }
  }, [points, onSelectIp]);

  return <div ref={elRef} className="map-box" />;
}

function TimelineCard({ rows }) {
  const ordered = [...rows].reverse();
  const max = Math.max(1, ...ordered.map((r) => Number(r.n) || 0));
  return (
    <div className="card" style={{ marginBottom: 16 }}>
      <h3><Activity size={16} color="#38bdf8" /> Attack Timeline (Last 48 Hours)</h3>
      {ordered.length === 0 ? (
        <div className="muted">No timeline data yet.</div>
      ) : (
        <>
          <div className="timeline-bars">
            {ordered.map((r, i) => (
              <div className="tl-col" key={i} title={`${r.hour} UTC — ${Number(r.n).toLocaleString()} events`}
                   style={{ height: "100%", display: "flex", alignItems: "flex-end", background: "transparent" }}>
                <div className="tl-col-inner" style={{ height: `${Math.max(4, (Number(r.n) / max) * 100)}%` }} />
              </div>
            ))}
          </div>
          <div style={{ display: "flex", justifyContent: "space-between", marginTop: 6 }} className="muted mono">
            <span>{ordered[0]?.hour}</span>
            <span>Peak: {max.toLocaleString()}/hr</span>
            <span>{ordered[ordered.length - 1]?.hour}</span>
          </div>
        </>
      )}
    </div>
  );
}

export default function App() {
  const [authChecked, setAuthChecked] = useState(false);
  const [authUser, setAuthUser] = useState(null);
  const [authRole, setAuthRole] = useState(null);
  const [logoOk, setLogoOk] = useState(true);
  const [tab, setTab] = useState("overview");
  const [servers, setServers] = useState([]);
  const [serverId, setServerId] = useState("");
  const [protocol, setProtocol] = useState("");
  const [summary, setSummary] = useState(null);
  const [topUsers, setTopUsers] = useState([]);
  const [topPass, setTopPass] = useState([]);
  const [topCmds, setTopCmds] = useState([]);
  const [topIps, setTopIps] = useState([]);
  const [topPorts, setTopPorts] = useState([]);
  const [timeline, setTimeline] = useState([]);
  const [recent, setRecent] = useState([]);
  const [mapPts, setMapPts] = useState([]);
  const [files, setFiles] = useState([]);
  const [suriLogs, setSuriLogs] = useState([]);
  const [suriMeta, setSuriMeta] = useState({ alert_count: 0, file_size: 0 });
  const [suriType, setSuriType] = useState("alert");
  const [suriLoading, setSuriLoading] = useState(false);
  const [fileAnalysis, setFileAnalysis] = useState(null);
  const [fileAnalyzing, setFileAnalyzing] = useState(false);
  const [mitreData, setMitreData] = useState([]);
  const [aiResult, setAiResult] = useState(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [loading, setLoading] = useState(false);
  const [live, setLive] = useState(true);
  const [lastUpdated, setLastUpdated] = useState("");

  const [ipQuery, setIpQuery] = useState("121.12.254.40");
  const [ipResult, setIpResult] = useState(null);
  const [ipLoading, setIpLoading] = useState(false);

  const [newName, setNewName] = useState("");
  const [newIp, setNewIp] = useState("");
  const [newLoc, setNewLoc] = useState("");
  const [newPorts, setNewPorts] = useState("22,23,21,3306");
  const [createdToken, setCreatedToken] = useState(null);

  const qs = () => {
    const p = new URLSearchParams();
    if (serverId) p.set("server_id", serverId);
    if (protocol) p.set("protocol", protocol);
    const s = p.toString();
    return s ? `?${s}` : "";
  };

  async function loadAll(silent = false) {
    if (!silent) setLoading(true);
    const q = qs();
    try {
      const [srv, sum, u, pw, c, ip, pt, tl, rec, mp, fl] = await Promise.all([
        fetch("/api/servers").then((r) => r.json()),
        fetch(`/api/summary${q}`).then((r) => r.json()),
        fetch(`/api/top/usernames${q}`).then((r) => r.json()),
        fetch(`/api/top/passwords${q}`).then((r) => r.json()),
        fetch(`/api/top/commands${q}`).then((r) => r.json()),
        fetch(`/api/top/ips${q}`).then((r) => r.json()),
        fetch(`/api/top/ports${q}`).then((r) => r.json()),
        fetch(`/api/timeline${q}`).then((r) => r.json()),
        fetch(`/api/recent${q}`).then((r) => r.json()),
        fetch(`/api/map${q}`).then((r) => r.json()),
        ["admin", "analyst"].includes(authRole) ? fetch("/api/files").then((r) => r.json()) : Promise.resolve([]),
      ]);
      setServers(Array.isArray(srv) ? srv : []);
      setSummary(sum);
      setTopUsers(Array.isArray(u) ? u : []);
      setTopPass(Array.isArray(pw) ? pw : []);
      setTopCmds(Array.isArray(c) ? c : []);
      setTopIps(Array.isArray(ip) ? ip : []);
      setTopPorts(Array.isArray(pt) ? pt : []);
      setTimeline(Array.isArray(tl) ? tl : []);
      setRecent(Array.isArray(rec) ? rec : []);
      setMapPts(Array.isArray(mp) ? mp : []);
      setFiles(Array.isArray(fl) ? fl : []);
      setLastUpdated(new Date().toLocaleTimeString());
    } finally {
      if (!silent) setLoading(false);
    }
  }

  useEffect(() => {
    fetch("/api/auth/me", { credentials: "include" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => { if (d && d.authenticated) { setAuthUser(d.user); setAuthRole(d.role || "admin"); } else { setAuthUser(null); setAuthRole(null); } })
      .catch(() => setAuthUser(null))
      .finally(() => setAuthChecked(true));
  }, []);

  useEffect(() => {
    if (!authUser) return;
    loadAll();
  }, [authUser, serverId, protocol]);

  useEffect(() => {
    if (!live || !authUser) return;
    const id = setInterval(() => loadAll(true), 30000);
    return () => clearInterval(id);
  }, [live, authUser, serverId, protocol]);

  async function loadSuricata(t = suriType) {
    if (!["admin", "analyst"].includes(authRole)) return;
    setSuriLoading(true);
    try {
      const r = await fetch(`/api/suricata?type=${encodeURIComponent(t)}`, { credentials: "include" });
      if (!r.ok) return;
      const d = await r.json();
      setSuriLogs(Array.isArray(d.events) ? d.events : []);
      setSuriMeta({ alert_count: d.alert_count || 0, file_size: d.file_size || 0 });
    } finally {
      setSuriLoading(false);
    }
  }

  useEffect(() => {
    if (tab === "suricata" && ["admin", "analyst"].includes(authRole)) {
      loadSuricata(suriType);
    }
  }, [tab, suriType, authRole]);

  async function analyzeFile(sha) {
    setFileAnalyzing(true);
    setFileAnalysis(null);
    try {
      const r = await fetch(`/api/files/${encodeURIComponent(sha)}/analyze`, { credentials: "include" });
      const d = await r.json();
      setFileAnalysis(d);
    } finally {
      setFileAnalyzing(false);
    }
  }

  const [commandsData, setCommandsData] = useState(null);
  const [commandsQuery, setCommandsQuery] = useState("");
  const [commandsCategory, setCommandsCategory] = useState("all");
  const [commandsLoading, setCommandsLoading] = useState(false);

  async function loadCommands(qVal = commandsQuery, catVal = commandsCategory) {
    setCommandsLoading(true);
    try {
      const qs = new URLSearchParams({ q: qVal, category: catVal, limit: "150" });
      const r = await fetch(`/api/commands?${qs}`, { credentials: "include" });
      if (r.ok) setCommandsData(await r.json());
    } catch {
      // ignore transient network errors
    } finally {
      setCommandsLoading(false);
    }
  }

  useEffect(() => {
    if (tab === "commands" && authUser) {
      loadCommands(commandsQuery, commandsCategory);
    }
  }, [tab, authUser, commandsCategory]);

  useEffect(() => {
    if (tab === "mitre" && authUser) {
      fetch("/api/mitre", { credentials: "include" })
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => setMitreData(d && Array.isArray(d.techniques) ? d.techniques : []))
        .catch(() => {});
    }
  }, [tab, authUser]);

  async function analyzeIpWithAi() {
    if (!ipResult?.ip) return;
    setAiLoading(true);
    setAiResult(null);
    try {
      const r = await fetch(`/api/ip/${encodeURIComponent(ipResult.ip)}/ai`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify(ipResult),
      });
      const d = await r.json();
      setAiResult(d);
    } finally {
      setAiLoading(false);
    }
  }

  async function handleLogout() {
    await fetch("/api/auth/logout", { method: "POST", credentials: "include" }).catch(() => {});
    setAuthUser(null);
    setAuthRole(null);
    setTab("overview");
  }

  async function inspectIp(ip) {
    const target = (ip || ipQuery).trim();
    if (!target) return;
    setIpQuery(target);
    setTab("ip");
    setIpLoading(true);
    setAiResult(null);
    try {
      const d = await fetch(`/api/ip/${encodeURIComponent(target)}`).then((r) => r.json());
      setIpResult(d);
    } finally {
      setIpLoading(false);
    }
  }

  async function addServer(e) {
    e.preventDefault();
    setCreatedToken(null);
    const ports = newPorts.split(",").map((x) => x.trim()).filter(Boolean);
    const res = await fetch("/api/servers", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: newName, ip_address: newIp, location: newLoc, ports }),
    }).then((r) => r.json());
    if (res.agent_token) {
      setCreatedToken({ name: res.server.name, token: res.agent_token });
      setNewName(""); setNewIp(""); setNewLoc("");
      loadAll();
    }
  }

  if (!authChecked) {
    return (
      <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", background: "#0b1120", color: "#94a3b8" }}>
        Loading SentinelTrap...
      </div>
    );
  }
  if (!authUser) {
    return <Login onLogin={({ user, role }) => { setAuthUser(user); setAuthRole(role); setTab("overview"); }} />;
  }

  return (
    <div className="app">
      <header className="header">
        <div className="brand">
          {logoOk ? (
            <img src="/logo.jpg" alt="SentinelTrap" onError={() => setLogoOk(false)} style={{ width: 32, height: 32, borderRadius: 8, objectFit: "cover", border: "1px solid rgba(56,189,248,0.35)" }} />
          ) : (
            <Shield size={26} color="#38bdf8" />
          )}
          <h1>SentinelTrap</h1>
          <button
            className="badge"
            onClick={() => setLive((v) => !v)}
            style={{ background: live ? "rgba(34,197,94,0.15)" : "rgba(156,163,175,0.15)", color: live ? "#22c55e" : "#9ca3af" }}
            title="Toggle 10-second live auto-refresh"
          >
            {live && <span className="live-dot" />}
            {live ? "LIVE (30s)" : "PAUSED"}
          </button>
          {lastUpdated && <span className="muted mono" style={{ fontSize: 12 }}>Updated: {lastUpdated}</span>}
        </div>
        <div className="controls">
          <select value={serverId} onChange={(e) => setServerId(e.target.value)}>
            <option value="">All Servers ({servers.length})</option>
            {servers.map((s) => (
              <option key={s.id} value={s.id}>{s.name}</option>
            ))}
          </select>
          <select value={protocol} onChange={(e) => setProtocol(e.target.value)}>
            <option value="">All Protocols</option>
            <option value="ssh">SSH (22)</option>
            <option value="telnet">Telnet (23)</option>
            <option value="ftp">FTP (21)</option>
            <option value="mysql">MySQL (3306)</option>
            <option value="portscan">Nmap / Port Scan (T1595)</option>
          </select>
          <button onClick={() => loadAll(false)}>
            <RefreshCw size={15} /> {loading ? "Loading..." : "Refresh"}
          </button>
          {authRole && <span className="pill" style={{ background: "rgba(56,189,248,0.16)", color: "#7dd3fc", textTransform: "uppercase", fontSize: 11 }}>{authUser}: {authRole}</span>}
          <button onClick={handleLogout} title={`Logout (${authUser})`} style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            <LogOut size={14} /> Logout
          </button>
        </div>
      </header>

      <nav className="tabs">
        <button className={`tab ${tab === "overview" ? "active" : ""}`} onClick={() => setTab("overview")}>
          <Globe size={15} /> Overview
        </button>
        {["admin", "socops"].includes(authRole) && (
          <button className={`tab ${tab === "servers" ? "active" : ""}`} onClick={() => setTab("servers")}>
            <Server size={15} /> Servers ({servers.length})
          </button>
        )}
        {["admin", "analyst"].includes(authRole) && (
          <button className={`tab ${tab === "ip" ? "active" : ""}`} onClick={() => setTab("ip")}>
            <Search size={15} /> IP Inspector
          </button>
        )}
        {["admin", "analyst"].includes(authRole) && (
          <button className={`tab ${tab === "files" ? "active" : ""}`} onClick={() => setTab("files")}>
            <FileWarning size={15} /> Files / Triage ({files.length})
          </button>
        )}
        {["admin", "analyst"].includes(authRole) && (
          <button className={`tab ${tab === "suricata" ? "active" : ""}`} onClick={() => setTab("suricata")}>
            <ScrollText size={15} /> IDS Logs (Suricata)
          </button>
        )}
        <button className={`tab ${tab === "mitre" ? "active" : ""}`} onClick={() => setTab("mitre")}>
          <Activity size={15} /> MITRE &amp; Behavior
        </button>
        {["admin", "analyst"].includes(authRole) && (
          <button className={`tab ${tab === "commands" ? "active" : ""}`} onClick={() => setTab("commands")}>
            <Search size={15} /> Commands
          </button>
        )}
      </nav>

      {tab === "overview" && (
        <>
          <div className="grid-4">
            <div className="card"><div className="kpi-label">Total Events</div><div className="kpi-val">{Number(summary?.events || 0).toLocaleString()}</div></div>
            <div className="card"><div className="kpi-label">Unique Attacker IPs</div><div className="kpi-val">{Number(summary?.unique_ips || 0).toLocaleString()}</div></div>
            <div className="card"><div className="kpi-label">Sessions</div><div className="kpi-val">{Number(summary?.sessions || 0).toLocaleString()}</div></div>
            <div className="card"><div className="kpi-label">Commands Executed</div><div className="kpi-val">{Number(summary?.commands || 0).toLocaleString()}</div></div>
          </div>

          <div className="card" style={{ marginBottom: 16 }}>
            <h3><Globe size={16} color="#38bdf8" /> Live Attack Map — Trajectories to EU Server ({mapPts.length} IPs)</h3>
            <AttackMap points={mapPts} onSelectIp={inspectIp} />
          </div>

          <TimelineCard rows={timeline} />

          <div className="grid-2">
            <BarCard title="Top Attacking IPs (click to inspect)" icon={Network} rows={topIps} onClickName={inspectIp} />
            <BarCard title="Targeted Protocols & Ports" icon={Server} rows={topPorts} />
            <BarCard title="Top Usernames" icon={Users} rows={topUsers} subtitleField />
            <BarCard title="Top Passwords" icon={KeyRound} rows={topPass} subtitleField />
          </div>

          <div className="card" style={{ marginBottom: 16 }}>
            <BarCard title="Top Commands (by unique IPs)" icon={Terminal} rows={topCmds} subtitleField />
          </div>

          <div className="card">
            <h3>Recent Live Events</h3>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Time (UTC)</th><th>Source IP</th><th>Port</th><th>Event</th><th>User / Pass / Command</th></tr>
                </thead>
                <tbody>
                  {recent.map((e) => (
                    <tr key={e.id}>
                      <td className="mono">{(e.ts || "").replace("T", " ").slice(0, 19)}</td>
                      <td><span className="link mono" onClick={() => inspectIp(e.src_ip)}>{e.src_ip}</span></td>
                      <td><span className="pill">{e.protocol}:{e.dst_port}</span></td>
                      <td className="mono">{e.eventid}</td>
                      <td className="mono">{e.command || (e.username ? `${e.username} / ${e.password || ""}` : "-")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {tab === "servers" && (
        <>
          {authRole === "admin" && (
          <div className="card" style={{ marginBottom: 16 }}>
            <h3><Plus size={16} color="#38bdf8" /> Add New Honeypot Server</h3>
            <form onSubmit={addServer}>
              <div className="form-row">
                <input required placeholder="Server Name (e.g. External Linux Server)" value={newName} onChange={(e) => setNewName(e.target.value)} />
                <input required placeholder="IP Address" value={newIp} onChange={(e) => setNewIp(e.target.value)} />
                <input placeholder="Location (e.g. Germany / EU)" value={newLoc} onChange={(e) => setNewLoc(e.target.value)} />
                <input placeholder="Ports (e.g. 22,23,21,3306)" value={newPorts} onChange={(e) => setNewPorts(e.target.value)} />
              </div>
              <button className="primary" type="submit"><Plus size={15} /> Register Server & Generate Token</button>
            </form>
            {createdToken && (() => {
              const cmd = `curl -fsSL ${window.location.origin}/agent/remote_agent.py -o /tmp/remote_agent.py && sudo python3 /tmp/remote_agent.py --url ${window.location.origin}/api/ingest --token ${createdToken.token}`;
              return (
                <div className="token-box">
                  <strong>Token for {createdToken.name} (copy now — shown once only):</strong>
                  <div className="mono" style={{ marginTop: 6, wordBreak: "break-all" }}>{createdToken.token}</div>
                  <div style={{ marginTop: 12, fontSize: 13 }}><strong>Run on any external Linux server to start monitoring:</strong></div>
                  <div className="mono" style={{ marginTop: 6, padding: 8, background: "rgba(0,0,0,0.35)", borderRadius: 6, fontSize: 12, wordBreak: "break-all" }}>{cmd}</div>
                  <button
                    type="button"
                    className="primary"
                    style={{ marginTop: 8, padding: "6px 12px", fontSize: 12 }}
                    onClick={() => navigator.clipboard?.writeText(cmd)}
                  >
                    Copy Setup Command
                  </button>
                </div>
              );
            })()}
          </div>

          )}
          <div className="card">
            <h3>Registered Servers</h3>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Name</th><th>IP</th><th>Location</th><th>Ports</th><th>Status</th><th>Last Seen</th></tr></thead>
                <tbody>
                  {servers.map((s) => (
                    <tr key={s.id}>
                      <td><strong>{s.name}</strong></td>
                      <td className="mono">{s.ip_address}</td>
                      <td>{s.location || "-"}</td>
                      <td>{(s.ports || []).map((p) => <span key={p} className="pill" style={{ marginRight: 4 }}>{p}</span>)}</td>
                      <td>{(() => {
                        if (!s.last_seen) return <span className="pill">Never</span>;
                        const ageMin = (Date.now() - new Date(s.last_seen).getTime()) / 60000;
                        if (ageMin <= 10) return <span className="pill" style={{ background: "rgba(34,197,94,0.18)", color: "#4ade80" }}>Online</span>;
                        return <span className="pill" style={{ background: "rgba(234,179,8,0.18)", color: "#facc15" }}>Idle</span>;
                      })()}</td>
                      <td className="mono">{s.last_seen ? s.last_seen.replace("T", " ").slice(0, 19) : "never"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {tab === "ip" && (
        <div className="card">
          <h3><Search size={16} color="#38bdf8" /> IP Reputation & GeoIP Inspector</h3>
          <div style={{ display: "flex", gap: 8, marginBottom: 16 }}>
            <input style={{ flex: 1 }} placeholder="Enter IP address..." value={ipQuery} onChange={(e) => setIpQuery(e.target.value)} />
            <button className="primary" onClick={() => inspectIp(ipQuery)}>{ipLoading ? "Checking..." : "Inspect IP"}</button>
            {ipResult && (
              <button className="primary" style={{ background: "#7c3aed" }} onClick={analyzeIpWithAi} disabled={aiLoading}>
                {aiLoading ? "Analyzing..." : "Analyze with AI"}
              </button>
            )}
          </div>
          {ipResult && (
            <div className="grid-4">
              <div className="card"><div className="kpi-label">Events in Honeypot</div><div className="kpi-val">{ipResult.total_events}</div></div>
              <div className="card"><div className="kpi-label">Country / City</div><div style={{ fontSize: 18, fontWeight: 600 }}>{ipResult.geo_and_reputation ? `${ipResult.geo_and_reputation.country || "-"} / ${ipResult.geo_and_reputation.city || "-"}` : "Unknown"}</div></div>
              <div className="card"><div className="kpi-label">ASN</div><div className="mono">{ipResult.geo_and_reputation?.asn || "-"}</div></div>
              <div className="card"><div className="kpi-label">ISP</div><div style={{ fontSize: 15, fontWeight: 600 }}>{ipResult.geo_and_reputation?.isp || "-"}</div></div>
              <div className="card"><div className="kpi-label">Network Type</div><div style={{ marginTop: 6 }}>{(() => {
                const g = ipResult.geo_and_reputation;
                if (!g) return <span className="pill">Unknown</span>;
                if (g.is_proxy) return <span className="pill" style={{ background: "rgba(245,158,11,0.18)", color: "#fbbf24" }}>VPN / Proxy</span>;
                if (g.is_hosting) return <span className="pill" style={{ background: "rgba(167,139,250,0.18)", color: "#c4b5fd" }}>Hosting / VPS</span>;
                if (g.is_mobile) return <span className="pill" style={{ background: "rgba(56,189,248,0.18)", color: "#7dd3fc" }}>Mobile</span>;
                return <span className="pill" style={{ background: "rgba(34,197,94,0.18)", color: "#4ade80" }}>Residential / ISP</span>;
              })()}</div></div>
              <div className="card"><div className="kpi-label">AbuseIPDB Score</div><div className="kpi-val">{ipResult.geo_and_reputation?.abuse_score ?? "N/A"}</div></div>

              {aiResult && (
                <div className="card" style={{ gridColumn: "1 / -1", border: "1px solid rgba(139,92,246,0.45)", background: "rgba(30,27,75,0.45)" }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8, marginBottom: 8 }}>
                    <div className="kpi-label" style={{ margin: 0, color: "#c4b5fd" }}>AI Threat Analyst Briefing</div>
                    <span className="pill" style={{
                      background: aiResult.mode === "gemini" ? "rgba(34,197,94,0.2)" : "rgba(245,158,11,0.2)",
                      color: aiResult.mode === "gemini" ? "#4ade80" : "#fcd34d",
                    }}>
                      {aiResult.mode === "gemini" ? `Gemini AI (${aiResult.model})` : "Heuristic Mode (add GEMINI_API_KEY)"}
                    </span>
                  </div>
                  <div style={{ whiteSpace: "pre-wrap", fontSize: 13, lineHeight: 1.55, color: "#e2e8f0" }}>
                    {aiResult.analysis}
                  </div>
                  {aiResult.note && <div className="muted" style={{ fontSize: 11, marginTop: 8 }}>{aiResult.note}</div>}
                  {aiResult.ufw_rule && (
                    <div style={{ marginTop: 10, display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                      <code className="mono" style={{ background: "rgba(0,0,0,0.4)", padding: "5px 9px", borderRadius: 6, fontSize: 12 }}>{aiResult.ufw_rule}</code>
                      <button style={{ fontSize: 11, padding: "5px 9px" }} onClick={() => navigator.clipboard?.writeText(aiResult.ufw_rule)}>Copy UFW Rule</button>
                    </div>
                  )}
                </div>
              )}

              {ipResult.attack_profile && (
                <div className="card" style={{
                  gridColumn: "1 / -1",
                  border: ipResult.attack_profile.severity === "CRITICAL"
                    ? "1px solid rgba(239,68,68,0.45)"
                    : ipResult.attack_profile.severity === "HIGH"
                    ? "1px solid rgba(245,158,11,0.4)"
                    : "1px solid rgba(56,189,248,0.3)",
                }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8, marginBottom: 8 }}>
                    <div className="kpi-label" style={{ margin: 0 }}>Attack Classification (Behavioral Analysis)</div>
                    <div style={{ display: "flex", gap: 6 }}>
                      <span className="pill" style={{
                        background: ipResult.attack_profile.severity === "CRITICAL" ? "rgba(239,68,68,0.22)" : ipResult.attack_profile.severity === "HIGH" ? "rgba(245,158,11,0.2)" : "rgba(56,189,248,0.18)",
                        color: ipResult.attack_profile.severity === "CRITICAL" ? "#fca5a5" : ipResult.attack_profile.severity === "HIGH" ? "#fcd34d" : "#7dd3fc",
                      }}>{ipResult.attack_profile.severity}</span>
                      <span className="pill">Confidence: {ipResult.attack_profile.confidence}</span>
                      {ipResult.attack_profile.rate_per_min > 0 && (
                        <span className="pill">{ipResult.attack_profile.rate_per_min} fail/min</span>
                      )}
                    </div>
                  </div>
                  <div style={{ fontSize: 18, fontWeight: 700, marginBottom: 8 }}>{ipResult.attack_profile.primary}</div>
                  <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13, color: "#cbd5e1" }}>
                    {(ipResult.attack_profile.evidence || []).map((ev, i) => (
                      <li key={i} style={{ marginBottom: 3 }}>{ev}</li>
                    ))}
                  </ul>
                </div>
              )}

              {(ipResult.mitre || []).length > 0 && (
                <div className="card" style={{ gridColumn: "1 / -1" }}>
                  <div className="kpi-label" style={{ marginBottom: 8 }}>MITRE ATT&amp;CK Techniques Detected</div>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                    {ipResult.mitre.map((m) => (
                      <span key={m} className="pill" style={{ background: "rgba(239,68,68,0.16)", color: "#fca5a5" }}>{m}</span>
                    ))}
                  </div>
                </div>
              )}

              {(ipResult.protocols || []).length > 0 && (
                <div className="card">
                  <div className="kpi-label" style={{ marginBottom: 8 }}>Targeted Protocols &amp; Ports</div>
                  {ipResult.protocols.map((x) => (
                    <div key={x.name} style={{ display: "flex", justifyContent: "space-between", fontSize: 13, marginBottom: 4 }}>
                      <span className="mono">{x.name}</span><strong>{x.count}</strong>
                    </div>
                  ))}
                </div>
              )}

              {(ipResult.usernames || []).length > 0 && (
                <div className="card">
                  <div className="kpi-label" style={{ marginBottom: 8 }}>Top Usernames Tried</div>
                  {ipResult.usernames.slice(0, 8).map((x) => (
                    <div key={x.name} style={{ display: "flex", justifyContent: "space-between", fontSize: 13, marginBottom: 4 }}>
                      <span className="mono">{x.name}</span><strong>{x.count}</strong>
                    </div>
                  ))}
                </div>
              )}

              {(ipResult.passwords || []).length > 0 && (
                <div className="card">
                  <div className="kpi-label" style={{ marginBottom: 8 }}>Top Passwords Tried</div>
                  {ipResult.passwords.slice(0, 8).map((x) => (
                    <div key={x.name} style={{ display: "flex", justifyContent: "space-between", fontSize: 13, marginBottom: 4 }}>
                      <span className="mono">{x.name}</span><strong>{x.count}</strong>
                    </div>
                  ))}
                </div>
              )}

              {(ipResult.commands || []).length > 0 && (
                <div className="card" style={{ gridColumn: "1 / -1" }}>
                  <div className="kpi-label" style={{ marginBottom: 8 }}>Commands Executed ({ipResult.commands.length})</div>
                  <div className="mono" style={{ background: "rgba(0,0,0,0.35)", padding: 10, borderRadius: 8, fontSize: 12, maxHeight: 220, overflowY: "auto" }}>
                    {ipResult.commands.map((cmd, idx) => (
                      <div key={idx} style={{ padding: "2px 0", borderBottom: "1px solid rgba(255,255,255,0.05)" }}>$ {cmd}</div>
                    ))}
                  </div>
                </div>
              )}

              {(ipResult.files || []).length > 0 && (
                <div className="card" style={{ gridColumn: "1 / -1" }}>
                  <div className="kpi-label" style={{ marginBottom: 8 }}>Files Uploaded / Captured ({ipResult.files.length})</div>
                  <div className="table-wrap">
                    <table>
                      <thead><tr><th>Filename</th><th>Type</th><th>Size</th><th>SHA-256</th></tr></thead>
                      <tbody>
                        {ipResult.files.map((f) => (
                          <tr key={f.sha256}>
                            <td className="mono">{f.filename || "-"}</td>
                            <td style={{ fontSize: 12 }}>{f.file_type || "-"}</td>
                            <td className="mono">{f.size_bytes ?? "-"}</td>
                            <td className="mono" style={{ fontSize: 11 }}>{(f.sha256 || "").slice(0, 18)}...</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {(ipResult.suricata || []).length > 0 && (
                <div className="card" style={{ gridColumn: "1 / -1" }}>
                  <div className="kpi-label" style={{ marginBottom: 8 }}>Suricata IDS Correlation ({ipResult.suricata.length})</div>
                  <div className="table-wrap">
                    <table>
                      <thead><tr><th>Time</th><th>Type</th><th>Port</th><th>Proto</th><th>Signature / Detail</th></tr></thead>
                      <tbody>
                        {ipResult.suricata.map((s, idx) => (
                          <tr key={idx}>
                            <td className="mono" style={{ fontSize: 12 }}>{(s.ts || "").replace("T", " ").slice(0, 19)}</td>
                            <td><span className="pill">{s.event_type}</span></td>
                            <td className="mono">{s.dest_port || "-"}</td>
                            <td>{s.proto}</td>
                            <td style={{ fontSize: 12 }}>{s.signature}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {(ipResult.timeline || []).length > 0 && (
                <div className="card" style={{ gridColumn: "1 / -1" }}>
                  <div className="kpi-label" style={{ marginBottom: 8 }}>Step-by-Step Action Timeline (Latest {ipResult.timeline.length})</div>
                  <div className="table-wrap">
                    <table>
                      <thead><tr><th>Time</th><th>Protocol</th><th>Event</th><th>User / Command</th></tr></thead>
                      <tbody>
                        {ipResult.timeline.map((t, idx) => (
                          <tr key={idx}>
                            <td className="mono" style={{ fontSize: 12 }}>{(t.ts || "").replace("T", " ").slice(0, 19)}</td>
                            <td><span className="pill">{t.protocol} ({t.dst_port})</span></td>
                            <td className="mono" style={{ fontSize: 12 }}>{t.eventid}</td>
                            <td className="mono" style={{ fontSize: 12 }}>{t.command ? `$ ${t.command}` : (t.username || "-")}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {tab === "suricata" && (
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, marginBottom: 14 }}>
            <h3 style={{ margin: 0 }}><ScrollText size={16} color="#38bdf8" /> Suricata IDS Live Logs (eve.json)</h3>
            <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <span className="pill" style={{ background: "rgba(239,68,68,0.16)", color: "#fca5a5" }}>Alerts: {suriMeta.alert_count}</span>
              <span className="pill">{(suriMeta.file_size / 1024).toFixed(0)} KB</span>
              <select value={suriType} onChange={(e) => setSuriType(e.target.value)}>
                <option value="alert">Alerts Only</option>
                <option value="all">All Events</option>
                <option value="ssh">SSH</option>
                <option value="dns">DNS</option>
                <option value="http">HTTP</option>
                <option value="tls">TLS</option>
                <option value="flow">Network Flows</option>
              </select>
              <button className="primary" onClick={() => loadSuricata(suriType)}>
                <RefreshCw size={14} /> {suriLoading ? "Loading..." : "Refresh Logs"}
              </button>
            </div>
          </div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Time</th><th>Type</th><th>Severity</th><th>Source IP</th><th>Port</th><th>Proto</th><th>Signature / Detail</th></tr></thead>
              <tbody>
                {suriLogs.length === 0 ? (
                  <tr><td colSpan={7} className="muted" style={{ textAlign: "center", padding: 20 }}>No matching Suricata logs in the latest tail yet — try switching filter to "All Events" or "Network Flows".</td></tr>
                ) : suriLogs.map((ev, i) => (
                  <tr key={i}>
                    <td className="mono" style={{ fontSize: 12 }}>{(ev.ts || "").replace("T", " ").slice(0, 19)}</td>
                    <td><span className="pill">{ev.event_type}</span></td>
                    <td>{ev.severity === 1 ? <span className="pill" style={{ background: "rgba(239,68,68,0.2)", color: "#fca5a5" }}>HIGH</span> : ev.severity === 2 ? <span className="pill" style={{ background: "rgba(245,158,11,0.2)", color: "#fcd34d" }}>MED</span> : ev.severity === 3 ? <span className="pill" style={{ background: "rgba(56,189,248,0.2)", color: "#7dd3fc" }}>LOW</span> : <span className="muted">-</span>}</td>
                    <td className="mono">
                      {ev.src_ip && ev.src_ip !== "-" ? (
                        <button style={{ background: "none", border: "none", color: "#38bdf8", cursor: "pointer", padding: 0, fontFamily: "inherit" }} onClick={() => { setIpQuery(ev.src_ip); setTab("ip"); inspectIp(ev.src_ip); }}>
                          {ev.src_ip}
                        </button>
                      ) : "-"}
                    </td>
                    <td className="mono">{ev.dest_port || "-"}</td>
                    <td>{ev.proto}</td>
                    <td style={{ fontSize: 12 }}>{ev.signature}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === "commands" && ["admin", "analyst"].includes(authRole) && (() => {
        const catMeta = {
          all: { label: "All", color: "#38bdf8", bg: "rgba(56,189,248,0.16)" },
          iot_shell: { label: "IoT / Shell", color: "#f97316", bg: "rgba(249,115,22,0.16)" },
          dropper: { label: "Dropper", color: "#ef4444", bg: "rgba(239,68,68,0.18)" },
          evasion: { label: "Evasion", color: "#e879f9", bg: "rgba(232,121,249,0.16)" },
          recon: { label: "Recon", color: "#38bdf8", bg: "rgba(56,189,248,0.16)" },
          persistence: { label: "Persistence", color: "#facc15", bg: "rgba(250,204,21,0.16)" },
          network: { label: "Network", color: "#4ade80", bg: "rgba(74,222,128,0.16)" },
          other: { label: "Other", color: "#94a3b8", bg: "rgba(148,163,184,0.16)" },
        };
        const cats = (commandsData && commandsData.categories) || {};
        const items = (commandsData && commandsData.items) || [];
        return (
          <div className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, marginBottom: 14 }}>
              <h3 style={{ margin: 0 }}><Search size={16} color="#38bdf8" /> Global Attacker Commands Explorer (SQLite)</h3>
              <form
                onSubmit={(e) => { e.preventDefault(); loadCommands(commandsQuery, commandsCategory); }}
                style={{ display: "flex", gap: 8, flexWrap: "wrap" }}
              >
                <input
                  value={commandsQuery}
                  onChange={(e) => setCommandsQuery(e.target.value)}
                  placeholder="Search wget, chmod, busybox, /etc..."
                  style={{ minWidth: 260, padding: "8px 12px", borderRadius: 8, border: "1px solid rgba(148,163,184,0.28)", background: "#0f172a", color: "#e2e8f0" }}
                />
                <button type="submit" style={{ padding: "8px 14px", borderRadius: 8, border: "none", background: "#0284c7", color: "#fff", cursor: "pointer", fontWeight: 600 }}>
                  {commandsLoading ? "Loading..." : "Search"}
                </button>
              </form>
            </div>

            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: 10, marginBottom: 14 }}>
              <div className="card" style={{ padding: 12 }}>
                <div style={{ fontSize: 12, color: "#94a3b8" }}>Total Commands</div>
                <div style={{ fontSize: 22, fontWeight: 700 }}>{commandsData ? commandsData.total_commands.toLocaleString() : "—"}</div>
              </div>
              <div className="card" style={{ padding: 12 }}>
                <div style={{ fontSize: 12, color: "#94a3b8" }}>Unique Commands</div>
                <div style={{ fontSize: 22, fontWeight: 700 }}>{commandsData ? commandsData.unique_commands.toLocaleString() : "—"}</div>
              </div>
              <div className="card" style={{ padding: 12 }}>
                <div style={{ fontSize: 12, color: "#94a3b8" }}>Matched (Top 1,000)</div>
                <div style={{ fontSize: 22, fontWeight: 700 }}>{commandsData ? commandsData.matched.toLocaleString() : "—"}</div>
              </div>
            </div>

            <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginBottom: 14 }}>
              {Object.entries(catMeta).map(([key, meta]) => {
                const active = commandsCategory === key;
                const count = key === "all" ? null : (cats[key] || 0);
                return (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setCommandsCategory(key)}
                    style={{
                      padding: "6px 12px",
                      borderRadius: 999,
                      border: active ? `1px solid ${meta.color}` : "1px solid rgba(148,163,184,0.25)",
                      background: active ? meta.bg : "rgba(15,23,42,0.6)",
                      color: active ? meta.color : "#cbd5e1",
                      cursor: "pointer",
                      fontSize: 12,
                      fontWeight: 600,
                    }}
                  >
                    {meta.label}{count !== null ? ` (${count.toLocaleString()})` : ""}
                  </button>
                );
              })}
            </div>

            <div style={{ overflowX: "auto" }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
                <thead>
                  <tr style={{ textAlign: "left", borderBottom: "1px solid rgba(148,163,184,0.2)", color: "#94a3b8" }}>
                    <th style={{ padding: "8px 10px", width: 42 }}>#</th>
                    <th style={{ padding: "8px 10px", width: 120 }}>Category</th>
                    <th style={{ padding: "8px 10px" }}>Command</th>
                    <th style={{ padding: "8px 10px", width: 100, textAlign: "right" }}>Count</th>
                    <th style={{ padding: "8px 10px", width: 100, textAlign: "right" }}>Unique IPs</th>
                  </tr>
                </thead>
                <tbody>
                  {items.length === 0 ? (
                    <tr>
                      <td colSpan={5} style={{ padding: 18, color: "#94a3b8", textAlign: "center" }}>
                        {commandsLoading ? "Loading commands from SQLite..." : "No matching commands found."}
                      </td>
                    </tr>
                  ) : items.map((row, idx) => {
                    const meta = catMeta[row.category] || catMeta.other;
                    return (
                      <tr key={idx} style={{ borderBottom: "1px solid rgba(148,163,184,0.1)" }}>
                        <td style={{ padding: "8px 10px", color: "#64748b" }}>{idx + 1}</td>
                        <td style={{ padding: "8px 10px" }}>
                          <span className="pill" style={{ background: meta.bg, color: meta.color, fontSize: 11 }}>{meta.label}</span>
                        </td>
                        <td style={{ padding: "8px 10px", fontFamily: "monospace", wordBreak: "break-all", color: "#e2e8f0" }}>
                          {row.command}
                        </td>
                        <td style={{ padding: "8px 10px", textAlign: "right", fontWeight: 600 }}>{row.count.toLocaleString()}</td>
                        <td style={{ padding: "8px 10px", textAlign: "right", color: "#38bdf8" }}>{row.unique_ips.toLocaleString()}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        );
      })()}

      {tab === "mitre" && (
        <div className="card">
          <h3><Activity size={16} color="#38bdf8" /> MITRE ATT&amp;CK Behavior Matrix (Live Telemetry)</h3>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(290px, 1fr))", gap: 12 }}>
            {mitreData.map((m) => (
              <div key={m.id} className="card" style={{ border: "1px solid rgba(56,189,248,0.22)" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                  <span className="pill" style={{ background: "rgba(239,68,68,0.18)", color: "#fca5a5" }}>{m.id}</span>
                  <span className="muted" style={{ fontSize: 11 }}>{m.tactic}</span>
                </div>
                <div style={{ fontSize: 16, fontWeight: 700, marginBottom: 4 }}>{m.name}</div>
                <div className="kpi-val" style={{ fontSize: 24, marginBottom: 6 }}>{Number(m.count || 0).toLocaleString()}</div>
                <div className="muted" style={{ fontSize: 12, marginBottom: 6 }}>{m.desc}</div>
                <div style={{ fontSize: 11, color: "#7dd3fc" }}>Source: {m.source}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === "files" && (
        <div className="card">
          <h3><FileWarning size={16} color="#f59e0b" /> Captured Files (Hash Triage Only — Never Executed)</h3>
          {fileAnalyzing && <div className="muted" style={{ marginBottom: 12 }}>Running safe static analysis (file + strings)...</div>}
          {fileAnalysis && (
            <div style={{ marginBottom: 16, padding: 14, borderRadius: 10, border: "1px solid rgba(56,189,248,0.35)", background: "rgba(15,23,42,0.75)" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                <strong>Static Triage Report — <span className="mono">{(fileAnalysis.sha256 || "").slice(0, 16)}...</span></strong>
                <button onClick={() => setFileAnalysis(null)} style={{ fontSize: 12 }}>Close</button>
              </div>
              {!fileAnalysis.available_on_disk ? (
                <div className="muted">{fileAnalysis.note || "File not accessible on disk."}</div>
              ) : (
                <div style={{ display: "grid", gap: 10 }}>
                  <div style={{ fontSize: 13 }}><strong>File Type:</strong> {fileAnalysis.file_type} &nbsp;|&nbsp; <strong>Size:</strong> {fileAnalysis.size_bytes} bytes &nbsp;|&nbsp; <strong>Strings:</strong> {fileAnalysis.total_strings}</div>
                  {fileAnalysis.db_record?.src_ip && (
                    <div style={{ fontSize: 13 }}>
                      <strong>Source IP:</strong>{" "}
                      <button style={{ background: "none", border: "none", color: "#38bdf8", cursor: "pointer", padding: 0, fontFamily: "inherit" }} onClick={() => { setIpQuery(fileAnalysis.db_record.src_ip); setTab("ip"); inspectIp(fileAnalysis.db_record.src_ip); }}>
                        {fileAnalysis.db_record.src_ip}
                      </button>
                    </div>
                  )}
                  {(fileAnalysis.keywords || []).length > 0 && (
                    <div>
                      <div className="kpi-label" style={{ marginBottom: 4 }}>Suspicious Keywords Found</div>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                        {fileAnalysis.keywords.map((k) => (
                          <span key={k} className="pill" style={{ background: "rgba(245,158,11,0.2)", color: "#fcd34d" }}>{k}</span>
                        ))}
                      </div>
                    </div>
                  )}
                  {(fileAnalysis.urls || []).length > 0 && (
                    <div className="mono" style={{ fontSize: 12 }}><strong>URLs:</strong> {fileAnalysis.urls.join(" , ")}</div>
                  )}
                  {(fileAnalysis.ips || []).length > 0 && (
                    <div className="mono" style={{ fontSize: 12 }}><strong>Embedded IPs:</strong> {fileAnalysis.ips.join(" , ")}</div>
                  )}
                  {(fileAnalysis.sample_strings || []).length > 0 && (
                    <div className="mono" style={{ background: "rgba(0,0,0,0.4)", padding: 10, borderRadius: 8, fontSize: 11, maxHeight: 160, overflowY: "auto" }}>
                      {fileAnalysis.sample_strings.map((s, idx) => <div key={idx}>{s}</div>)}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
          <div className="table-wrap">
            <table>
              <thead><tr><th>Filename</th><th>Type / Size</th><th>Source IP</th><th>SHA-256</th><th>Triage</th></tr></thead>
              <tbody>
                {files.map((f) => (
                  <tr key={f.sha256}>
                    <td className="mono">{f.filename || "-"}</td>
                    <td>{f.file_type || "-"}</td>
                    <td>{f.src_ip ? <span className="link mono" onClick={() => inspectIp(f.src_ip)}>{f.src_ip}</span> : "-"}</td>
                    <td className="mono">{f.sha256.slice(0, 16)}...</td>
                    <td>
                      <a className="link" href={f.vt_link} target="_blank" rel="noreferrer">
                        {f.vt_total != null ? `${f.vt_malicious}/${f.vt_total}` : "Lookup"} <ExternalLink size={12} />
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
