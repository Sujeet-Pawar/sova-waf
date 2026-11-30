import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, setToken } from "../api";

export default function Login() {
  const [username, setU] = useState("admin");
  const [password, setP] = useState("sova-admin");
  const [err, setErr] = useState("");
  const nav = useNavigate();
  async function onSubmit(e) {
    e.preventDefault();
    setErr("");
    try {
      const data = await api("/api/auth/login", { method: "POST", body: { username, password } });
      setToken(data.token);
      nav("/");
    } catch (ex) {
      setErr(ex.message);
    }
  }
  return (
    <div className="login">
      <form onSubmit={onSubmit}>
        <h1>SOVA-WAF</h1>
        <p className="muted">Inspect real internet requests. JWT and media paths are treated as normal traffic.</p>
        <label>Username</label>
        <input value={username} onChange={(e) => setU(e.target.value)} />
        <label style={{ marginTop: 12 }}>Password</label>
        <input type="password" value={password} onChange={(e) => setP(e.target.value)} />
        {err && <p className="pill block">{err}</p>}
        <button className="primary" style={{ marginTop: 16, width: "100%" }} type="submit">
          Enter console
        </button>
      </form>
    </div>
  );
}
