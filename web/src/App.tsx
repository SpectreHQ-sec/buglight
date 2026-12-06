import { useEffect, useState } from "react";
import {
  Activity,
  BarChart3,
  Bug,
  Cog,
  FileText,
  LayoutDashboard,
  Lightbulb,
  Radio,
  Network,
  Share2,
} from "lucide-react";
import { NavLink, Outlet, useParams } from "react-router-dom";
import { api, type Project } from "./api";

const NAV = [
  { to: "overview", label: "Overview", icon: LayoutDashboard },
  { to: "surface", label: "Surface", icon: Network },
  { to: "facts", label: "Facts", icon: Lightbulb },
  { to: "findings", label: "Findings", icon: Bug },
  { to: "map", label: "Map", icon: Share2 },
  { to: "traffic", label: "Traffic", icon: Radio },
  { to: "activity", label: "Activity", icon: Activity },
  { to: "stats", label: "Stats", icon: BarChart3 },
  { to: "reports", label: "Reports", icon: FileText },
  { to: "settings", label: "Settings", icon: Cog },
];

export default function App() {
  const { project } = useParams();
  const [projects, setProjects] = useState<Project[]>([]);

  useEffect(() => {
    api.projects().then(setProjects).catch(console.error);
  }, []);

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="lamp" aria-hidden="true">
            <img src="/buglight.png" alt="" />
          </span>{" "}
          Buglight
        </div>
        <select
          className="project-switcher"
          value={project}
          onChange={(e) => (window.location.href = `/p/${e.target.value}/overview`)}
        >
          {projects.map((p) => (
            <option key={p.name} value={p.name}>
              {p.name}
            </option>
          ))}
        </select>
        <nav>
          {NAV.map(({ to, label, icon: Icon }) => (
            <NavLink key={to} to={to} className={({ isActive }) => (isActive ? "active" : "")}>
              <Icon /> {label}
            </NavLink>
          ))}
        </nav>
      </aside>
      <main className="content">
        <Outlet />
      </main>
    </div>
  );
}
