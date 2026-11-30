import { useEffect, useState } from "react";
import { api } from "../api";

export default function Alerts() {
  const [rows, setRows] = useState([]);
  useEffect(() => {
    api("/api/alerts").then(setRows).catch(() => {});
  }, []);
  return (
    <div>
      <h1>Alerts</h1>
      <table className="table">
        <thead>
          <tr>
            <th>when</th>
            <th>severity</th>
            <th>message</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((a) => (
            <tr key={a.id}>
              <td>{new Date((a.ts || 0) * 1000).toLocaleString()}</td>
              <td>{a.severity}</td>
              <td>{a.message}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {!rows.length && <p className="muted">No blocks yet. Use the request tester or the extension.</p>}
    </div>
  );
}
