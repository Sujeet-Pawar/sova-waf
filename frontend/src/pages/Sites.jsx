import { useEffect, useState } from "react";
import { api } from "../api";

export default function Sites() {
  const [rows, setRows] = useState([]);
  const [id, setId] = useState("httpbin");
  const [origin, setOrigin] = useState("https://httpbin.org");
  const [name, setName] = useState("httpbin");
  const [err, setErr] = useState("");

  function load() {
    api("/api/sites").then(setRows).catch(() => {});
  }
  useEffect(load, []);

  async function add(e) {
    e.preventDefault();
    setErr("");
    try {
      await api("/api/sites", { method: "POST", body: { id, name, origin, fail_closed: true } });
      load();
    } catch (ex) {
      setErr(ex.message);
    }
  }

  return (
    <div>
      <h1>Sites</h1>
      <p className="muted">
        Register a public origin. Traffic to <span className="mono">/p/{"{id}"}/...</span> is inspected then forwarded.
        Private/loopback origins are refused unless SOVA_ALLOW_PRIVATE_ORIGINS is set.
      </p>
      <form onSubmit={add} className="row" style={{ margin: "16px 0", alignItems: "end" }}>
        <div>
          <label>Id</label>
          <input value={id} onChange={(e) => setId(e.target.value)} />
        </div>
        <div>
          <label>Origin</label>
          <input value={origin} onChange={(e) => setOrigin(e.target.value)} />
        </div>
        <div>
          <label>Name</label>
          <input value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        <button className="primary" type="submit">
          Register
        </button>
      </form>
      {err && <p className="pill block">{err}</p>}
      <table className="table">
        <thead>
          <tr>
            <th>id</th>
            <th>origin</th>
            <th>proxy</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {rows.map((s) => (
            <tr key={s.id}>
              <td>{s.id}</td>
              <td>{s.origin}</td>
              <td>
                <a href={`/p/${s.id}/`} target="_blank" rel="noreferrer">
                  /p/{s.id}/
                </a>
              </td>
              <td>
                <button onClick={() => api(`/api/sites/${s.id}`, { method: "DELETE" }).then(load)}>
                  Remove
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
