import Explanation from "../Explanation";
import { useEffect, useState } from "react";
import { api } from "../api";

export default function Tester() {
  const [presets, setPresets] = useState([]);
  const [method, setMethod] = useState("GET");
  const [url, setUrl] = useState("https://www.youtube.com/watch?v=6C-xmYnZ_Rc");
  const [headers, setHeaders] = useState('{"user-agent":"Mozilla/5.0"}');
  const [body, setBody] = useState("");
  const [result, setResult] = useState(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    api("/api/presets").then(setPresets).catch(() => {});
  }, []);

  function apply(p) {
    setMethod(p.method);
    setUrl(p.url);
    setHeaders(JSON.stringify(p.headers || {}, null, 2));
    setBody(p.body || "");
  }

  async function run(e) {
    e.preventDefault();
    setErr("");
    let hdrs = {};
    try {
      hdrs = headers ? JSON.parse(headers) : {};
    } catch {
      setErr("Headers must be JSON");
      return;
    }
    try {
      const data = await api("/api/inspect", {
        method: "POST",
        body: { method, url, headers: hdrs, body },
      });
      setResult(data);
    } catch (ex) {
      setErr(ex.message);
    }
  }

  return (
    <div>
      <h1>Request tester</h1>
      <p className="muted">Presets include the YouTube URL and a JWT API call that must be allowed.</p>
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
        {presets.map((p) => (
          <button key={p.name} onClick={() => apply(p)}>
            {p.name}
          </button>
        ))}
      </div>
      <form onSubmit={run}>
        <div className="row">
          <div>
            <label>Method</label>
            <select value={method} onChange={(e) => setMethod(e.target.value)}>
              {["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].map((m) => (
                <option key={m}>{m}</option>
              ))}
            </select>
          </div>
          <div>
            <label>URL</label>
            <input value={url} onChange={(e) => setUrl(e.target.value)} />
          </div>
        </div>
        <label style={{ marginTop: 12 }}>Headers (JSON)</label>
        <textarea rows={5} value={headers} onChange={(e) => setHeaders(e.target.value)} />
        <label style={{ marginTop: 12 }}>Body</label>
        <textarea rows={4} value={body} onChange={(e) => setBody(e.target.value)} />
        {err && <p className="pill block">{err}</p>}
        <button className="primary" style={{ marginTop: 12 }} type="submit">
          Inspect
        </button>
      </form>
      {result && (
        <div className="why">
          <div className="panel">
            <div className={`pill ${result.action}`}>{result.action}</div>
            <p>
              fused {result.hard_rule ? "skipped" : result.fused?.toFixed?.(3) ?? result.fused} · {result.latency_ms?.toFixed?.(1)} ms
            </p>
            {!result.hard_rule && <p className="muted">
              rule {result.scores?.rule?.toFixed?.(3)} · forest {result.scores?.iforest?.toFixed?.(3)} · transformer{" "}
              {result.scores?.transformer?.toFixed?.(3)}
            </p>}
          </div>
          <div className="panel">
            <Explanation action={result.action} explanation={result.explanation} />
          </div>
        </div>
      )}
    </div>
  );
}
