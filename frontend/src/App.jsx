import { NavLink, Navigate, Route, Routes, useNavigate } from "react-router-dom";
import { clearToken, getToken } from "./api";
import Login from "./pages/Login.jsx";
import Overview from "./pages/Overview.jsx";
import Events from "./pages/Events.jsx";
import Tester from "./pages/Tester.jsx";
import Sites from "./pages/Sites.jsx";
import Alerts from "./pages/Alerts.jsx";
import Models from "./pages/Models.jsx";

function Guard({ children }) {
  if (!getToken()) return <Navigate to="/login" replace />;
  return children;
}

function Shell() {
  const nav = useNavigate();
  return (
    <div className="shell">
      <aside className="nav">
        <div className="brand">SOVA-WAF</div>
        <NavLink to="/">Overview</NavLink>
        <NavLink to="/events">Security events</NavLink>
        <NavLink to="/tester">Request tester</NavLink>
        <NavLink to="/sites">Sites</NavLink>
        <NavLink to="/alerts">Alerts</NavLink>
        <NavLink to="/models">Models</NavLink>
        <button
          style={{ marginTop: "auto" }}
          onClick={() => {
            clearToken();
            nav("/login");
          }}
        >
          Sign out
        </button>
      </aside>
      <div className="main">
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/events" element={<Events />} />
          <Route path="/tester" element={<Tester />} />
          <Route path="/sites" element={<Sites />} />
          <Route path="/alerts" element={<Alerts />} />
          <Route path="/models" element={<Models />} />
        </Routes>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route
        path="/*"
        element={
          <Guard>
            <Shell />
          </Guard>
        }
      />
    </Routes>
  );
}
