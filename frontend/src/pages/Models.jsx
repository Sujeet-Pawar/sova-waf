import { useEffect, useState } from "react";
import { api } from "../api";

export default function Models() {
  const [status, setStatus] = useState(null);
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);

  function refresh() {
    api("/api/models/status").then(setStatus).catch(() => {});
  }
  useEffect(refresh, []);

  async function train() {
    setBusy(true);
    setMsg("Training started (fast mode by default). This can take a few minutes.");
    try {
      const r = await api("/api/models/train", { method: "POST" });
      setMsg(JSON.stringify(r, null, 2));
      refresh();
    } catch (ex) {
      setMsg(ex.message);
    } finally {
      setBusy(false);
    }
  }

  async function promote() {
    try {
      const r = await api("/api/models/promote", { method: "POST" });
      setMsg("Promoted " + (r.path || "ok"));
      refresh();
    } catch (ex) {
      setMsg(ex.message);
    }
  }

  return (
    <div>
      <h1>Models</h1>
      <p className="muted">Training creates a candidate. Promotion requires all hard negatives to Allow and checks AUC against the current version on a frozen holdout.</p>
      <div className="panel" style={{ marginBottom: 16 }}>
        <div className="muted">Loaded</div>
        <p>
          Isolation Forest {status?.iforest ? "yes" : "no"} · Transformer {status?.transformer ? "yes" : "no"}
        </p>
        <div className="mono">{JSON.stringify(status?.fusion || {}, null, 2)}</div>
      </div>
      <button className="primary" disabled={busy} onClick={train}>
        {busy ? "Training…" : "Train (notebooks 01–04)"}
      </button>{" "}
      <button onClick={promote}>Promote</button>{" "}
      <button disabled={busy} onClick={() => api("/api/models/rollback", { method: "POST" }).then(() => { setMsg("Rolled back"); refresh(); }).catch(ex => setMsg(ex.message))}>Rollback</button>{" "}
      <button onClick={() => api("/api/models/reload", { method: "POST" }).then(refresh)}>Reload live engine</button>
      {msg && <pre className="mono panel" style={{ marginTop: 16 }}>{msg}</pre>}
    </div>
  );
}
