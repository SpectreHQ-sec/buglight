import { useEffect, useMemo, useState, type CSSProperties } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import { api, type GraphMap } from "../api";
import Drawer from "../components/Drawer";
import ForceMap, { MAP_DEFAULTS, type MapSettings } from "../components/ForceMap";
import NodeDetailPanel from "../components/NodeDetailPanel";

const LEGEND: { kind: string; color: string; note?: string }[] = [
  { kind: "goal", color: "var(--accent)" },
  { kind: "intent", color: "var(--blue)" },
  { kind: "finding", color: "var(--red)" },
  { kind: "fact", color: "var(--yellow)" },
  {
    kind: "asset",
    color: "var(--faint)",
    note: "anchored and loose alike - hide orphans drops the unconnected",
  },
  { kind: "digest", color: "var(--muted)" },
];

const SLIDERS: {
  key: keyof MapSettings;
  label: string;
  min: number;
  max: number;
  step: number;
  fmt: (v: number) => string;
}[] = [
  { key: "repulsion", label: "repulsion", min: 0.2, max: 3, step: 0.1, fmt: (v) => `${v.toFixed(1)}×` },
  { key: "linkLength", label: "link length", min: 0.4, max: 2.5, step: 0.1, fmt: (v) => `${v.toFixed(1)}×` },
  { key: "spring", label: "spring", min: 0.1, max: 1, step: 0.05, fmt: (v) => v.toFixed(2) },
  { key: "gravity", label: "gravity", min: 0, max: 0.12, step: 0.005, fmt: (v) => v.toFixed(3) },
  { key: "nodeSize", label: "node size", min: 0.5, max: 2.5, step: 0.1, fmt: (v) => `${v.toFixed(1)}×` },
  { key: "linkWidth", label: "link width", min: 0.5, max: 5, step: 0.25, fmt: (v) => `${v.toFixed(2)}px` },
  { key: "labelSize", label: "label size", min: 0.6, max: 2, step: 0.1, fmt: (v) => `${v.toFixed(1)}×` },
];

const STORAGE_PREFIX = "buglight.map.";

type MapPrefs = {
  settings: MapSettings;
  hidden: string[];
  hideOrphans: boolean;
  autoFit: boolean;
  live: boolean;
  showControls: boolean;
};

/** View preferences persist per project in localStorage - the graph data is
 *  shared, how you look at it is yours. */
function loadPrefs(project: string | undefined): Partial<MapPrefs> {
  if (!project) return {};
  try {
    const raw = localStorage.getItem(STORAGE_PREFIX + project);
    return raw ? (JSON.parse(raw) as Partial<MapPrefs>) : {};
  } catch {
    return {};
  }
}

/** The mind map: the goal as the sun, intents around it, what each intent
 *  yielded hanging off it. Physics is for reading structure - the bigger
 *  the gravity well, the more the run poured into it. */
export default function MapPage() {
  const { project } = useParams();
  const [params, setParams] = useSearchParams();
  const [graph, setGraph] = useState<GraphMap | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved] = useState(() => loadPrefs(project));
  const [live, setLive] = useState(saved.live ?? true);
  const [hidden, setHidden] = useState<Set<string>>(new Set(saved.hidden ?? ["digest"]));
  const [hideOrphans, setHideOrphans] = useState(saved.hideOrphans ?? false);
  const [autoFit, setAutoFit] = useState(saved.autoFit ?? true);
  const [settings, setSettings] = useState<MapSettings>({ ...MAP_DEFAULTS, ...saved.settings });
  const [reheat, setReheat] = useState(0);
  const [showControls, setShowControls] = useState(saved.showControls ?? false);

  const selected = params.get("node");

  useEffect(() => {
    if (!project) return;
    const load = () =>
      api
        .graph(project)
        .then((g) => {
          setGraph(g);
          setError(null);
        })
        .catch((e) => setError(String(e)));
    load();
    if (!live) return;
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, [project, live]);

  // view preferences persist per project; the graph itself re-renders freely
  useEffect(() => {
    if (!project) return;
    try {
      localStorage.setItem(
        STORAGE_PREFIX + project,
        JSON.stringify({
          settings,
          hidden: Array.from(hidden),
          hideOrphans,
          autoFit,
          live,
          showControls,
        }),
      );
    } catch {
      // localStorage unavailable or full - preferences just will not persist
    }
  }, [project, settings, hidden, hideOrphans, autoFit, live, showControls]);

  // hints are steering, not structure - they never enter the map.
  // Everything else does, connected or not: the hide-orphans checkbox
  // (the human's call) drops whatever has no relation to anything.
  const mapable = useMemo(() => {
    const nodes = (graph?.nodes ?? []).filter((n) => n.kind !== "hint");
    const keys = new Set(nodes.map((n) => n.key));
    const edges = (graph?.edges ?? []).filter(
      (e) => keys.has(e.src) && keys.has(e.dst),
    );
    return { nodes, edges };
  }, [graph]);

  const view = useMemo(() => {
    const nodes = mapable.nodes.filter((n) => !hidden.has(n.kind));
    const keys = new Set(nodes.map((n) => n.key));
    const edges = mapable.edges.filter((e) => keys.has(e.src) && keys.has(e.dst));
    if (!hideOrphans) return { nodes, edges };
    const linked = new Set<string>();
    for (const e of edges) {
      linked.add(e.src);
      linked.add(e.dst);
    }
    return {
      nodes: nodes.filter((n) => n.kind === "goal" || linked.has(n.key)),
      edges,
    };
  }, [mapable, hidden, hideOrphans]);

  const counts = useMemo(() => {
    const m = new Map<string, number>();
    for (const n of mapable.nodes) m.set(n.kind, (m.get(n.kind) ?? 0) + 1);
    return m;
  }, [mapable]);

  const toggleKind = (kind: string) => {
    setHidden((prev) => {
      const next = new Set(prev);
      if (next.has(kind)) next.delete(kind);
      else next.add(kind);
      return next;
    });
  };

  const select = (id: number | null) => {
    const next = new URLSearchParams(params);
    if (id === null) next.delete("node");
    else next.set("node", String(id));
    setParams(next);
  };

  return (
    <>
      <header className="page-head">
        <h1>Map</h1>
      </header>

      <div className="filters">
        {LEGEND.map(({ kind, color, note }) => (
          <button
            key={kind}
            className={`button small${hidden.has(kind) ? "" : " primary"}`}
            onClick={() => toggleKind(kind)}
            title={note ?? `toggle ${kind}`}
          >
            <span className="legend-dot" style={{ background: color }} /> {kind}{" "}
            <span className="dim">{counts.get(kind) ?? 0}</span>
          </button>
        ))}
        <span className="grow" />
        <label
          className="map-check"
          title="drop everything not connected to anything"
        >
          <input
            type="checkbox"
            checked={hideOrphans}
            onChange={(e) => setHideOrphans(e.target.checked)}
          />
          hide orphans
        </label>
        <label className="map-check" title="keep the whole graph framed and centred">
          <input
            type="checkbox"
            checked={autoFit}
            onChange={(e) => setAutoFit(e.target.checked)}
          />
          auto fit
        </label>
        <button
          className={`button small${live ? " primary" : ""}`}
          onClick={() => setLive(!live)}
          title="live data refresh"
        >
          {live ? "live" : "paused"}
        </button>
        <button
          className={`button small${showControls ? " primary" : ""}`}
          onClick={() => setShowControls((v) => !v)}
        >
          tune layout
        </button>
      </div>

      {showControls && (
      <div className="map-controls">
        {SLIDERS.map((s) => (
          <div key={s.key} className="map-control">
            <label>
              {s.label}
              <span className="dim">{s.fmt(settings[s.key])}</span>
            </label>
            <input
              type="range"
              min={s.min}
              max={s.max}
              step={s.step}
              value={settings[s.key]}
              style={{
                "--pct": `${((settings[s.key] - s.min) / (s.max - s.min)) * 100}%`,
              } as CSSProperties}
              onChange={(e) =>
                setSettings((prev) => ({ ...prev, [s.key]: Number(e.target.value) }))
              }
            />
          </div>
        ))}
        <div className="map-control map-buttons">
          <button
            className="button small"
            onClick={() => setSettings(MAP_DEFAULTS)}
            title="back to the defaults"
          >
            reset
          </button>
          <button
            className="button small"
            onClick={() => setReheat((r) => r + 1)}
            title="release all dropped nodes and re-run the layout"
          >
            re-layout
          </button>
        </div>
      </div>
      )}

      {error && <p className="dim">the map needs the updated server ({error})</p>}
      {!error && !graph && <p className="dim">loading…</p>}
      {!error && graph && view.nodes.length === 0 && (
        <div className="hollow">nothing to map yet</div>
      )}
      {!error && graph && view.nodes.length > 0 && (
        <ForceMap
          nodes={view.nodes}
          edges={view.edges}
          hidden={hidden}
          settings={settings}
          paused={!live}
          reheat={reheat}
          autoFit={autoFit}
          onSelect={(key) => {
            if (key.startsWith("n")) select(Number(key.slice(1)));
          }}
        />
      )}

      {selected && project && (
        <Drawer title={`Node #${selected}`} onClose={() => select(null)}>
          <NodeDetailPanel
            project={project}
            nodeId={Number(selected)}
            onNavigate={(id) => select(id)}
          />
        </Drawer>
      )}
    </>
  );
}
