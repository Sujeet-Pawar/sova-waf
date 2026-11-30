import { useEffect, useState } from "react";
import { api, getToken } from "../api";

export default function Overview() {
  const [stats, setStats] = useState({ total: 0, by_action: {} });
  useEffect(() => {
    api("/api/stats").then(setStats).catch(() => {});
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws/events?token=${encodeURIComponent(getToken())}`);
    ws.onmessage = (event) => {
      if (JSON.parse(event.data).type === "event") api("/api/stats").then(setStats).catch(() => {});
    };
    return () => ws.close();
  }, []);
  const by = stats.by_action || {};
  return (
    <div>
      <h1>Overview</h1>
      <div className="grid">
        <div className="stat">
          <span>Inspected</span>
          <b>{stats.total || 0}</b>
        </div>
        {["allow", "flag", "challenge", "block"].map((k) => (
          <div className="stat" key={k}>
            <span>{k}</span>
            <b>{by[k] || 0}</b>
          </div>
        ))}
      </div>
      <p className="muted" style={{ marginTop: 24, maxWidth: 640 }}>
        One engine serves the reverse proxy and the browser extension. Register public origins under Sites, or load the
        extension to inspect browsing traffic. YouTube playback uses a media fast-path so range requests are not blocked.
      </p>
    </div>
  );
}
