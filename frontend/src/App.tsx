import { useCallback, useEffect, useState } from "react";
import {
  LuAward,
  LuFileCheck,
  LuGauge,
  LuLandmark,
  LuLogOut,
  LuRefreshCw,
  LuScrollText,
  LuSettings,
  LuUsers,
} from "react-icons/lu";
import type { IconType } from "react-icons";
import { NavLink, Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { api, ApiError, whenSignedOut } from "./api";
import Acme from "./pages/Acme";
import Audit from "./pages/Audit";
import Authorities from "./pages/Authorities";
import Certificates from "./pages/Certificates";
import Dashboard from "./pages/Dashboard";
import Login from "./pages/Login";
import { ChangePassword, SetPassword } from "./pages/Password";
import Settings from "./pages/Settings";
import Templates from "./pages/Templates";
import Tenants from "./pages/Tenants";
import { Session } from "./session";
import type { Me, Role } from "./types";
import { Alert, Button, Empty, message } from "./ui";

const PAGES: { path: string; label: string; icon: IconType; page: JSX.Element; role?: Role }[] = [
  { path: "/", label: "Overview", icon: LuGauge, page: <Dashboard /> },
  { path: "/certificates", label: "Certificates", icon: LuFileCheck, page: <Certificates /> },
  { path: "/authorities", label: "Authorities", icon: LuLandmark, page: <Authorities /> },
  { path: "/templates", label: "Templates", icon: LuAward, page: <Templates /> },
  { path: "/acme", label: "ACME", icon: LuRefreshCw, page: <Acme /> },
  { path: "/audit", label: "Audit log", icon: LuScrollText, page: <Audit />, role: "auditor" },
  { path: "/settings", label: "Access", icon: LuSettings, page: <Settings />, role: "admin" },
];

export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  const location = useLocation();

  const load = useCallback(async () => {
    try {
      setMe(await api.get<Me>("/me"));
      setError(null);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) setMe(null);
      else setError(message(e));
    }
  }, []);
  useEffect(() => {
    whenSignedOut(() => setMe(null));
    void load();
  }, [load]);

  if (error) {
    return (
      <main>
        <Alert>{error}</Alert>
        <Button onClick={load}>Try again</Button>
      </main>
    );
  }
  // Before anything else: a link may be opened while someone is signed in.
  if (location.pathname === "/set-password") return <SetPassword onSignedIn={load} />;
  if (me === undefined) return null;
  if (me === null) {
    if (location.pathname === "/login") return <Login onSignedIn={load} />;
    const next = encodeURIComponent(location.pathname + location.search);
    return <Navigate to={next === "%2F" ? "/login" : `/login?next=${next}`} replace />;
  }
  return (
    <Session.Provider value={me}>
      <Shell me={me} onSignOut={() => setMe(null)} />
    </Session.Provider>
  );
}

function Shell({ me, onSignOut }: { me: Me; onSignOut: () => void }) {
  const navigate = useNavigate();
  const [changing, setChanging] = useState(false);
  const pages = me.tenant
    ? PAGES.filter((p) => !p.role || me.roles.includes(p.role))
    : [{ path: "/", label: "Tenants", icon: LuUsers, page: <Tenants /> }];

  async function signOut() {
    await api.post("/auth/logout").catch(() => {});
    onSignOut();
    navigate("/login");
  }

  return (
    <div className="shell">
      <div className="side">
        <img src="/mjolnir-horizontal-dark.svg" alt="Mjolnir" />
        <p className="where">{me.tenant?.name ?? "Operator"}</p>
        <nav aria-label="Main">
          {pages.map(({ path, label, icon: Icon }) => (
            <NavLink key={path} to={path} end={path === "/"}>
              <Icon aria-hidden /> {label}
            </NavLink>
          ))}
        </nav>
        <div className="who">
          <span>{me.name}</span>
          {me.has_password && (
            <Button className="small" onClick={() => setChanging(true)}>Change password</Button>
          )}
          <Button className="small" onClick={signOut}>
            <LuLogOut aria-hidden /> Sign out
          </Button>
        </div>
      </div>
      <main>
        <Routes>
          {pages.map((p) => (
            <Route key={p.path} path={p.path} element={p.page} />
          ))}
          <Route path="/login" element={<Navigate to="/" replace />} />
          <Route
            path="*"
            element={me.tenant ? <Empty title="There is nothing here" /> : <Navigate to="/" replace />}
          />
        </Routes>
        {changing && <ChangePassword onClose={() => setChanging(false)} />}
      </main>
    </div>
  );
}
