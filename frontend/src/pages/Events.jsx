import Explanation from "../Explanation";
import { Fragment } from "react";
import { useEffect, useState } from "react";
import { api, getToken } from "../api";

export default function Events() {
  const [rows, setRows] = useState([]);
  const [sel, setSel] = useState(null);
  const [action, setAction] = useState("");
  const [search, setSearch] = useState("");
  useEffect(() => {
    api("/api/events?limit=80").then(setRows).catch(() => {});
    const token = getToken();
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws/events?token=${token}`);
    ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.type === "event") setRows((r) => [msg.data, ...r].slice(0, 80));
    };
    return () => ws.close();
  }, []);
  return (
    <div>
      <h1>Security events</h1>
      <label>Verdict <select value={action} onChange={e => setAction(e.target.value)}>
        <option value="">All</option>
        {["allow", "flag", "challenge", "block"].map(value => <option key={value}>{value}</option>)}
      </select></label>
      <label htmlFor="event-search">Search requests</label>
      <input id="event-search" className="event-search" type="search" value={search}
        onChange={e => setSearch(e.target.value)} placeholder="Request ID, URL, method, or rule" />
      <table className="table">
        <thead>
          <tr>
            <th>action</th>
            <th>method</th>
            <th>url</th>
            <th>fused</th>
            <th>ms</th>
            <th>Why?</th>
          </tr>
        </thead>
        <tbody>
          {rows.filter(r => (!action || r.action === action) &&
            (!search || [r.id, r.url, r.method, r.action, JSON.stringify(r.explanation || {})]
              .some(value => String(value || "").toLowerCase().includes(search.trim().toLowerCase()))))
            .map((r) => (
            <Fragment key={r.id}>
            <tr>
              <td>
                <span className={`pill ${r.action}`}>{r.action}</span>
              </td>
              <td>{r.method}</td>
              <td>{(r.url || "").slice(0, 80)}</td>
              <td>{r.explanation?.reason === "hard_rule" ? "Skipped" : Number(r.fused || 0).toFixed(3)}</td>
              <td>{Number(r.latency_ms || 0).toFixed(1)}</td>
              <td><button onClick={() => setSel(r)}>Why?</button></td>
            </tr>
            </Fragment>
          ))}
        </tbody>
      </table>
      {sel && <div className="explanation-backdrop" onMouseDown={e => { if (e.target === e.currentTarget) setSel(null); }}>
        <section className="explanation-dialog" role="dialog" aria-modal="true" aria-label="Request explanation">
          <button className="dialog-close" onClick={() => setSel(null)}>Close</button>
          <p>{sel.method} {sel.url}</p><p>Request ID: {sel.id}</p>
          <Explanation action={sel.action} explanation={sel.explanation} />
          {sel.explanation?.reason !== "hard_rule" && <p>Scores · rule {Number(sel.rule || 0).toFixed(3)} · forest {Number(sel.iforest || 0).toFixed(3)} · transformer {Number(sel.transformer || 0).toFixed(3)}</p>}
          <button onClick={() => api("/api/feedback", { method: "POST", body: { request_id: sel.id, label: "true_positive" } })}>Mark attack</button>{" "}
          <button onClick={() => api("/api/feedback", { method: "POST", body: { request_id: sel.id, label: "false_positive" } })}>Mark genuine request</button>
        </section>
      </div>}
    </div>
  );
}
