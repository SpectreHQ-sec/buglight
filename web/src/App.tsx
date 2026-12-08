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
const Swap = () => (
  <Icon><path d="M16 3l4 4-4 4" /><path d="M20 7H4" />
  <path d="M8 21l-4-4 4-4" /><path d="M4 17h16" /></Icon>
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
  <Icon>
    <path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z" />
    <circle cx="12" cy="12" r="3" />
  </Icon>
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
      { to: "traffic", label: "Traffic", icon: Swap },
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
