import { useEffect, useRef } from "react";
import {
  forceCollide,
  forceLink,
  forceManyBody,
  forceSimulation,
  forceX,
  forceY,
  type ForceCollide,
  type ForceLink,
  type ForceManyBody,
  type ForceX,
  type ForceY,
  type Simulation,
  type SimulationLinkDatum,
  type SimulationNodeDatum,
} from "d3-force";
import type { GraphEdge, GraphNode } from "../api";

/** The map: nodes under gravity, goals as the suns. d3-force owns the
 *  physics (charge, springs, collision), canvas owns the pixels - a map
 *  with hundreds of nodes must not live in the DOM. The simulation is
 *  ticked by hand so pause means pause: nothing moves unless a human
 *  moves it. Positions survive live updates - the tour grows the graph
 *  around you without the map exploding back into place. */

export type MapSettings = {
  repulsion: number;
  linkLength: number;
  spring: number;
  gravity: number;
  nodeSize: number;
  linkWidth: number;
  labelSize: number;
};

export const MAP_DEFAULTS: MapSettings = {
  repulsion: 1.6,
  linkLength: 1,
  spring: 0.5,
  gravity: 0.03,
  nodeSize: 1,
  linkWidth: 1.25,
  labelSize: 1,
};

type SimNode = SimulationNodeDatum & {
  key: string;
  kind: string;
  label: string;
  r: number;
  color: string;
  pinned: boolean;
};

type SimLink = SimulationLinkDatum<SimNode> & { rel: string };

// mass and light by kind: the goal is the sun, assets are dust
const KIND: Record<string, { r: number; color: string; charge: number; label: boolean }> = {
  goal: { r: 24, color: "--accent", charge: -800, label: true },
  intent: { r: 13, color: "--blue", charge: -320, label: true },
  finding: { r: 12, color: "--red", charge: -240, label: true },
  fact: { r: 8, color: "--yellow", charge: -130, label: false },
  digest: { r: 7, color: "--muted", charge: -80, label: false },
  asset: { r: 6, color: "--faint", charge: -70, label: false },
};

const LINK_DIST: Record<string, number> = {
  spawns: 115,
  yields: 78,
  proves: 100,
  derived_from: 70,
  covers: 62,
  anchors: 58,
};

function cssVar(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function keyOf(e: string | number | SimNode): string {
  return typeof e === "object" ? e.key : String(e);
}

function simNode(n: GraphNode, pos?: { x: number; y: number }): SimNode {
  const k = KIND[n.kind] ?? KIND.asset;
  return {
    key: n.key,
    kind: n.kind,
    label: n.label || `#${n.id}`,
    r: k.r,
    color: k.color,
    pinned: n.kind === "goal",
    x: pos?.x,
    y: pos?.y,
  };
}

export default function ForceMap({
  nodes,
  edges,
  hidden,
  settings,
  paused,
  reheat,
  onSelect,
  autoFit,
}: {
  nodes: GraphNode[];
  edges: GraphEdge[];
  hidden: Set<string>;
  settings: MapSettings;
  paused: boolean;
  reheat: number;
  onSelect: (key: string) => void;
  autoFit?: boolean;
}) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const wrapRef = useRef<HTMLDivElement>(null);
  const simRef = useRef<Simulation<SimNode, SimLink> | null>(null);
  const linksRef = useRef<SimLink[]>([]);
  const posRef = useRef(new Map<string, { x: number; y: number; pinned: boolean }>());
  const sigRef = useRef("");
  const reheatRef = useRef(reheat);
  const settingsRef = useRef(settings);
  const pausedRef = useRef(paused);
  const selectRef = useRef(onSelect);
  const autoFitRef = useRef(false);
  const viewRef = useRef({ x: 0, y: 0, k: 1 });
  const hoverRef = useRef<string | null>(null);
  const dragRef = useRef<{ key: string | null; px: number; py: number; moved: boolean }>({
    key: null,
    px: 0,
    py: 0,
    moved: false,
  });
  settingsRef.current = settings;
  pausedRef.current = paused;
  selectRef.current = onSelect;
  autoFitRef.current = autoFit ?? false;

  // (re)build the simulation when the shape really changes - a refresh with
  // the same data must not move a single pixel
  useEffect(() => {
    const visible = nodes.filter((n) => !hidden.has(n.kind));
    const keys = new Set(visible.map((n) => n.key));
    const links: SimLink[] = edges
      .filter((e) => keys.has(e.src) && keys.has(e.dst))
      .map((e) => ({ source: e.src, target: e.dst, rel: e.rel }));
    const sig =
      [...keys].sort().join(",") +
      "|" +
      links.map((l) => `${keyOf(l.source)}>${keyOf(l.target)}:${l.rel}`).sort().join(",");
    const doReheat = reheatRef.current !== reheat;
    if (doReheat) {
      posRef.current.clear();
      reheatRef.current = reheat;
    }
    if (!doReheat && sig === sigRef.current && simRef.current) return;
    sigRef.current = sig;

    // save where everything stood before the rebuild
    for (const n of simRef.current?.nodes() ?? []) {
      posRef.current.set(n.key, {
        x: n.x ?? 0,
        y: n.y ?? 0,
        pinned: n.pinned && n.fx != null,
      });
    }

    // seed: known position, else beside a neighbor, else near the center
    const simNodes: SimNode[] = visible.map((n) => {
      const known = posRef.current.get(n.key);
      const node = simNode(n, known ?? undefined);
      if (!known) {
        const firstLink = links.find(
          (l) => keyOf(l.source) === n.key || keyOf(l.target) === n.key,
        );
        const otherKey = firstLink
          ? keyOf(firstLink.source) === n.key
            ? keyOf(firstLink.target)
            : keyOf(firstLink.source)
          : null;
        const knownOther = otherKey ? posRef.current.get(otherKey) : null;
        node.x = (knownOther?.x ?? 0) + (Math.random() - 0.5) * 140;
        node.y = (knownOther?.y ?? 0) + (Math.random() - 0.5) * 140;
      }
      return node;
    });

    // goals are pinned suns - one at the center, several on a wide ring so
    // their gravity wells stay separate instead of tangling into one knot
    const goals = simNodes.filter((n) => n.kind === "goal");
    const ring = Math.max(120, goals.length * 55);
    goals.forEach((g, i) => {
      const a = (2 * Math.PI * i) / Math.max(1, goals.length) - Math.PI / 2;
      g.fx = goals.length === 1 ? 0 : Math.cos(a) * ring;
      g.fy = goals.length === 1 ? 0 : Math.sin(a) * ring;
    });

    for (const n of simNodes) {
      const known = posRef.current.get(n.key);
      if (known?.pinned && n.kind !== "goal") {
        n.fx = n.x;
        n.fy = n.y;
      }
    }

    const s = settingsRef.current;
    const sim = forceSimulation<SimNode>(simNodes)
      .force(
        "link",
        forceLink<SimNode, SimLink>(links)
          .id((d) => d.key)
          .distance((l) => (LINK_DIST[l.rel] ?? 80) * s.linkLength)
          .strength(s.spring),
      )
      .force(
        "charge",
        forceManyBody<SimNode>().strength(
          (d) => (KIND[d.kind] ?? KIND.asset).charge * s.repulsion,
        ),
      )
      .force(
        "collide",
        forceCollide<SimNode>().radius((d) => d.r * s.nodeSize + 4).iterations(2),
      )
      .force("x", forceX(0).strength(s.gravity))
      .force("y", forceY(0).strength(s.gravity))
      .stop();

    linksRef.current = links;
    simRef.current = sim;
    sim.alpha(doReheat ? 1 : 0.5);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nodes, edges, hidden, reheat]);

  // slider changes reach into the live simulation - no rebuild, no jump
  useEffect(() => {
    const sim = simRef.current;
    if (!sim) return;
    const linkF = sim.force("link") as ForceLink<SimNode, SimLink> | undefined;
    linkF
      ?.distance((l) => (LINK_DIST[l.rel] ?? 80) * settings.linkLength)
      .strength(settings.spring);
    (sim.force("charge") as ForceManyBody<SimNode> | undefined)?.strength(
      (d) => (KIND[d.kind] ?? KIND.asset).charge * settings.repulsion,
    );
    (sim.force("collide") as ForceCollide<SimNode> | undefined)?.radius(
      (d) => d.r * settings.nodeSize + 4,
    );
    (sim.force("x") as ForceX<SimNode> | undefined)?.strength(settings.gravity);
    (sim.force("y") as ForceY<SimNode> | undefined)?.strength(settings.gravity);
    if (!pausedRef.current) sim.alpha(Math.max(sim.alpha(), 0.25));
  }, [settings]);

  // pause is a freeze: the sim clock stops, drag stays human motion
  useEffect(() => {
    if (paused) simRef.current?.alpha(0);
  }, [paused]);

  // pixels: one loop owns drawing, the sim only moves
  useEffect(() => {
    const canvas = canvasRef.current;
    const wrap = wrapRef.current;
    if (!canvas || !wrap) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let raf = 0;
    const dpr = window.devicePixelRatio || 1;

    const resize = () => {
      canvas.width = wrap.clientWidth * dpr;
      canvas.height = wrap.clientHeight * dpr;
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(wrap);

    const toWorld = (cx: number, cy: number) => {
      const { x, y, k } = viewRef.current;
      return { x: (cx - x) / k, y: (cy - y) / k };
    };

    const nearest = (wx: number, wy: number): SimNode | null => {
      const sim = simRef.current;
      if (!sim) return null;
      const size = settingsRef.current.nodeSize;
      let best: SimNode | null = null;
      let bestD = Infinity;
      for (const n of sim.nodes()) {
        const d = Math.hypot((n.x ?? 0) - wx, (n.y ?? 0) - wy);
        if (d < (n.r * size + 6) / viewRef.current.k && d < bestD) {
          best = n;
          bestD = d;
        }
      }
      return best;
    };

    const draw = () => {
      const sim = simRef.current;
      const { x, y, k } = viewRef.current;
      const s = settingsRef.current;
      const colors = {
        text: cssVar("--text"),
        bg: cssVar("--bg"),
        muted: cssVar("--muted"),
      };
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.translate(x, y);
      ctx.scale(k, k);
      if (!sim) return;

      const hover = hoverRef.current;
      const near = new Set<string>();
      if (hover) {
        near.add(hover);
        for (const l of linksRef.current) {
          const sn = l.source as SimNode;
          const tn = l.target as SimNode;
          if (sn.key === hover) near.add(tn.key);
          if (tn.key === hover) near.add(sn.key);
        }
      }

      for (const l of linksRef.current) {
        const sn = l.source as SimNode;
        const tn = l.target as SimNode;
        const lit = hover != null && (sn.key === hover || tn.key === hover);
        ctx.globalAlpha = hover ? (lit ? 0.6 : 0.05) : 0.28;
        ctx.strokeStyle = lit ? cssVar("--blue") : colors.muted;
        ctx.lineWidth = ((lit ? s.linkWidth + 0.6 : s.linkWidth) || 1) / k;
        ctx.beginPath();
        ctx.moveTo(sn.x ?? 0, sn.y ?? 0);
        ctx.lineTo(tn.x ?? 0, tn.y ?? 0);
        ctx.stroke();
      }

      for (const n of sim.nodes()) {
        const dim = hover != null && !near.has(n.key);
        const r = n.r * s.nodeSize;
        ctx.globalAlpha = dim ? 0.18 : 1;
        ctx.fillStyle = cssVar(n.color);
        ctx.beginPath();
        ctx.arc(n.x ?? 0, n.y ?? 0, r, 0, 2 * Math.PI);
        ctx.fill();
        if (n.key === hover) {
          ctx.strokeStyle = colors.text;
          ctx.lineWidth = 1.5 / k;
          ctx.stroke();
        }

        const show =
          (KIND[n.kind] ?? KIND.asset).label ||
          (hover != null && near.has(n.key)) ||
          (n.kind === "intent" && k >= 1.1) ||
          k >= 1.6;
        if (show && !dim) {
          const text = n.label.length > 30 ? `${n.label.slice(0, 29)}…` : n.label;
          const fs = (11 * s.labelSize) / Math.sqrt(k);
          const ty = (n.y ?? 0) + r + fs + 2;
          ctx.font = `${fs}px ${cssVar("--mono") || "monospace"}`;
          ctx.globalAlpha = 0.92;
          ctx.textAlign = "center";
          ctx.lineWidth = 3 / k;
          ctx.strokeStyle = colors.bg;
          ctx.strokeText(text, n.x ?? 0, ty);
          ctx.fillStyle = colors.text;
          ctx.fillText(text, n.x ?? 0, ty);
        }
      }
      ctx.globalAlpha = 1;
    };

    // auto-fit: ease the view each frame to frame every node with padding, so
    // the graph stays centred and the camera pulls back as it grows. Manual
    // pan/zoom are suppressed while it is on; the toggle hands control back.
    const fit = () => {
      const sim = simRef.current;
      if (!sim) return;
      const ns = sim.nodes();
      if (!ns.length) return;
      const sz = settingsRef.current.nodeSize;
      let a = Infinity, b = Infinity, c = -Infinity, d = -Infinity;
      for (const n of ns) {
        const r = n.r * sz, x = n.x ?? 0, y = n.y ?? 0;
        if (x - r < a) a = x - r;
        if (x + r > c) c = x + r;
        if (y - r < b) b = y - r;
        if (y + r > d) d = y + r;
      }
      const pad = 90;
      const bw = Math.max(1, c - a), bh = Math.max(1, d - b);
      let tk = Math.min((wrap.clientWidth - 2 * pad) / bw, (wrap.clientHeight - 2 * pad) / bh, 1.1);
      tk = Math.max(0.12, tk);
      const cx = (a + c) / 2, cy = (b + d) / 2;
      const v = viewRef.current, e = 0.08;
      v.k += (tk - v.k) * e;
      v.x += (wrap.clientWidth / 2 - cx * tk - v.x) * e;
      v.y += (wrap.clientHeight / 2 - cy * tk - v.y) * e;
    };

    const loop = () => {
      const sim = simRef.current;
      const busy = dragRef.current.key != null;
      if (sim && (busy || !pausedRef.current) && sim.alpha() > sim.alphaMin()) {
        sim.tick();
      }
      if (autoFitRef.current) fit();
      draw();
      raf = requestAnimationFrame(loop);
    };
    raf = requestAnimationFrame(loop);

    // ---- interaction
    const onMouseMove = (e: MouseEvent) => {
      const rect = canvas.getBoundingClientRect();
      const w = toWorld(e.clientX - rect.left, e.clientY - rect.top);
      const drag = dragRef.current;
      if (drag.key) {
        drag.moved = true;
        const sim = simRef.current;
        const n = sim?.nodes().find((d) => d.key === drag.key);
        if (n) {
          n.fx = w.x;
          n.fy = w.y;
          n.pinned = true;
          sim?.alpha(0.25);
        }
        return;
      }
      if (e.buttons === 1) {
        if (autoFitRef.current) return; // camera is managed while auto-fit is on
        // empty-space drag pans
        const dx = e.clientX - drag.px;
        const dy = e.clientY - drag.py;
        if (Math.abs(dx) + Math.abs(dy) > 2) drag.moved = true;
        viewRef.current.x += dx;
        viewRef.current.y += dy;
        drag.px = e.clientX;
        drag.py = e.clientY;
        return;
      }
      hoverRef.current = nearest(w.x, w.y)?.key ?? null;
      canvas.style.cursor = hoverRef.current ? "pointer" : "grab";
    };

    const onMouseDown = (e: MouseEvent) => {
      const rect = canvas.getBoundingClientRect();
      const w = toWorld(e.clientX - rect.left, e.clientY - rect.top);
      const n = nearest(w.x, w.y);
      dragRef.current = {
        key: n?.key ?? null,
        px: e.clientX,
        py: e.clientY,
        moved: false,
      };
      if (!n) canvas.style.cursor = "grabbing";
    };

    const onMouseUp = () => {
      const drag = dragRef.current;
      const n = drag.key ? simRef.current?.nodes().find((d) => d.key === drag.key) : null;
      if (n && !drag.moved) selectRef.current(n.key);
      if (n && drag.moved) n.pinned = true; // where you drop it, it stays
      dragRef.current = { key: null, px: 0, py: 0, moved: false };
      canvas.style.cursor = "grab";
    };

    const onDblClick = (e: MouseEvent) => {
      const rect = canvas.getBoundingClientRect();
      const w = toWorld(e.clientX - rect.left, e.clientY - rect.top);
      const n = nearest(w.x, w.y);
      if (n && n.kind !== "goal") {
        n.fx = undefined;
        n.fy = undefined;
        n.pinned = false;
        simRef.current?.alpha(0.3);
      }
    };

    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      if (autoFitRef.current) return; // zoom is managed while auto-fit is on
      const rect = canvas.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;
      const v = viewRef.current;
      const next = Math.min(4, Math.max(0.2, v.k * Math.exp(-e.deltaY * 0.0012)));
      v.x = mx - ((mx - v.x) / v.k) * next;
      v.y = my - ((my - v.y) / v.k) * next;
      v.k = next;
    };

    canvas.addEventListener("mousemove", onMouseMove);
    canvas.addEventListener("mousedown", onMouseDown);
    window.addEventListener("mouseup", onMouseUp);
    canvas.addEventListener("dblclick", onDblClick);
    canvas.addEventListener("wheel", onWheel, { passive: false });

    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
      canvas.removeEventListener("mousemove", onMouseMove);
      canvas.removeEventListener("mousedown", onMouseDown);
      window.removeEventListener("mouseup", onMouseUp);
      canvas.removeEventListener("dblclick", onDblClick);
      canvas.removeEventListener("wheel", onWheel);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <div ref={wrapRef} className="map-wrap">
      <canvas ref={canvasRef} />
    </div>
  );
}
