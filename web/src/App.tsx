import { useEffect, useState, type ReactNode } from "react";
import { NavLink, Outlet, useParams } from "react-router-dom";
import { api, type Project } from "./api";

/** Nav glyphs, hand-drawn to one grid so the set reads as one family.
 *  Stroke weight and size come from the stylesheet (.sidebar nav a svg). */
function Icon({ children }: { children: ReactNode }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8}
         strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {children}
    </svg>
  );
}
const LayoutDashboard = () => (
  <Icon><rect x="3" y="3" width="7" height="7" rx="1" /><rect x="14" y="3" width="7" height="7" rx="1" />
  <rect x="3" y="14" width="7" height="7" rx="1" /><rect x="14" y="14" width="7" height="7" rx="1" /></Icon>
);
const Network = () => (
  <Icon><circle cx="12" cy="12" r="9" /><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18" /></Icon>
);
const Share2 = () => (
  <Icon><circle cx="6" cy="6" r="2.5" /><circle cx="18" cy="9" r="2.5" /><circle cx="9" cy="18" r="2.5" />
  <path d="M8 7l8 1M8 8l0 8M16 11l-6 6" /></Icon>
);
const Bug = () => (
  <Icon><path d="M12 3l8 4v6c0 4-3 7-8 8-5-1-8-4-8-8V7z" /><path d="M9 12l2 2 4-4" /></Icon>
);
const Radio = () => (
  <Icon><path d="M4 7h16M4 12h16M4 17h16" /><circle cx="8" cy="7" r="1.6" fill="currentColor" stroke="none" />
  <circle cx="15" cy="12" r="1.6" fill="currentColor" stroke="none" />
  <circle cx="10" cy="17" r="1.6" fill="currentColor" stroke="none" /></Icon>
);
const Activity = () => (
  <Icon><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></Icon>
);
const Lightbulb = () => (
  <Icon><path d="M5 4h14v16H5z" /><path d="M9 8h6M9 12h6M9 16h3" /></Icon>
);
const FileText = () => (
  <Icon><path d="M6 3h9l4 4v14H6z" /><path d="M14 3v5h5" /></Icon>
);
const BarChart3 = () => (
  <Icon><path d="M5 19V9M10 19V5M15 19v-7M20 19v-4" /></Icon>
);
const Cog = () => (
  <Icon><circle cx="12" cy="12" r="3" /><path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M18.4 5.6l-2.1 2.1M7.7 16.3l-2.1 2.1" /></Icon>
);

// Grouped by what you are doing, not by machinery: the home up top, then recon
// (the target and its wire), analysis (what you know and what it adds up to),
// and system (the operational record and config). The labels give the nav
// structure instead of one flat list.
const NAV = [
  {
    group: null,
    items: [{ to: "overview", label: "Overview", icon: LayoutDashboard }],
  },
  {
    group: "recon",
    items: [
      { to: "surface", label: "Surface", icon: Network },
      { to: "traffic", label: "Traffic", icon: Radio },
    ],
  },
  {
    group: "analysis",
    items: [
      { to: "findings", label: "Findings", icon: Bug },
      { to: "facts", label: "Facts", icon: Lightbulb },
      { to: "map", label: "Map", icon: Share2 },
      { to: "reports", label: "Reports", icon: FileText },
    ],
  },
  {
    group: "system",
    items: [
      { to: "activity", label: "Activity", icon: Activity },
      { to: "stats", label: "Stats", icon: BarChart3 },
      { to: "settings", label: "Settings", icon: Cog },
    ],
  },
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
          buglight
          {project && <small>{project}</small>}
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
          {NAV.map(({ group, items }) => (
            <div key={group ?? "main"} className="nav-group">
              {group && <div className="group">{group}</div>}
              {items.map(({ to, label, icon: Icon }) => (
                <NavLink key={to} to={to} className={({ isActive }) => (isActive ? "active" : "")}>
                  <Icon /> {label}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-foot">
          <span className="pulse idle" aria-hidden="true" /> 127.0.0.1:8733
        </div>
      </aside>
      <main className="content">
        <Outlet />
      </main>
    </div>
  );
}
