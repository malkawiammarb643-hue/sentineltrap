import { useState } from "react";
import { Shield, Lock, Eye, EyeOff } from "lucide-react";

export default function Login({ onLogin }) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [logoOk, setLogoOk] = useState(true);

  async function handleSubmit(e) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ username: username.trim(), password }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || "Login failed");
        return;
      }
      onLogin({ user: data.user || username.trim(), role: data.role || 'admin' });
    } catch {
      setError("Network error. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div style={{
      minHeight: "100vh",
      display: "flex",
      alignItems: "center",
      justifyContent: "center",
      background: "radial-gradient(circle at top, #13223b 0%, #0b1120 60%)",
      padding: 20,
    }}>
      <div className="card" style={{
        width: "100%",
        maxWidth: 400,
        padding: 28,
        border: "1px solid rgba(56,189,248,0.22)",
        boxShadow: "0 20px 60px rgba(0,0,0,0.5)",
      }}>
        <div style={{ textAlign: "center", marginBottom: 22 }}>
          {logoOk ? (
            <img
              src="/logo.jpg"
              alt="SentinelTrap"
              onError={() => setLogoOk(false)}
              style={{
                width: 84,
                height: 84,
                borderRadius: 18,
                objectFit: "cover",
                border: "1px solid rgba(56,189,248,0.35)",
                marginBottom: 12,
              }}
            />
          ) : (
            <Shield size={56} color="#38bdf8" style={{ marginBottom: 12 }} />
          )}
          <h1 style={{ fontSize: 24, margin: 0, letterSpacing: "0.4px" }}>SentinelTrap</h1>
          <p className="muted" style={{ fontSize: 13, marginTop: 6 }}>
            SOC Honeypot &amp; Threat Intelligence Platform
          </p>
        </div>

        <form onSubmit={handleSubmit} style={{ display: "grid", gap: 14 }}>
          <div>
            <label className="muted" style={{ fontSize: 12, display: "block", marginBottom: 6 }}>
              Username
            </label>
            <input
              required
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="admin"
              style={{ width: "100%", boxSizing: "border-box" }}
            />
          </div>

          <div>
            <label className="muted" style={{ fontSize: 12, display: "block", marginBottom: 6 }}>
              Password
            </label>
            <div style={{ position: "relative" }}>
              <input
                required
                type={showPw ? "text" : "password"}
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                style={{ width: "100%", boxSizing: "border-box", paddingRight: 38 }}
              />
              <button
                type="button"
                onClick={() => setShowPw((v) => !v)}
                style={{
                  position: "absolute",
                  right: 8,
                  top: "50%",
                  transform: "translateY(-50%)",
                  background: "transparent",
                  border: "none",
                  color: "#94a3b8",
                  cursor: "pointer",
                  padding: 4,
                }}
                aria-label="Toggle password visibility"
              >
                {showPw ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
            </div>
          </div>

          {error && (
            <div style={{
              background: "rgba(239,68,68,0.14)",
              border: "1px solid rgba(239,68,68,0.35)",
              color: "#fca5a5",
              padding: "9px 12px",
              borderRadius: 8,
              fontSize: 13,
            }}>
              {error}
            </div>
          )}

          <button
            className="primary"
            type="submit"
            disabled={loading}
            style={{ width: "100%", justifyContent: "center", padding: "10px 14px", marginTop: 4 }}
          >
            <Lock size={15} /> {loading ? "Signing in..." : "Sign In"}
          </button>
        </form>
      </div>
    </div>
  );
}
