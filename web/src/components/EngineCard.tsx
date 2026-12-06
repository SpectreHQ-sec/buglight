import { useCallback, useEffect, useRef, useState } from "react";
import { api, type EngineStatus, type RunConfig, type RunSettings } from "../api";

/** Engine control: the tour, started and stopped from here. The human holds
 *  these keys; the agents never do. The dial is the project's own
 *  config/run.toml - saved on every change, so a reload shows what was
 *  set last instead of silently falling back to defaults. */
export default function EngineCard({ project }: { project: string }) {
  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [rc, setRc] = useState<RunConfig | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const saveTimer = useRef<number | undefined>(undefined);

  const refresh = useCallback(() => {
    api.engineStatus(project).then(setStatus).catch(console.error);
  }, [project]);

  useEffect(() => {
    refresh();
    const t = setInterval(refresh, 5000);
    return () => clearInterval(t);
  }, [refresh]);

  // the saved dial; nothing is editable (or saved) until it has arrived,
  // so defaults can never overwrite the file on a slow load
  useEffect(() => {
    setRc(null);
    setError(null);
    api
      .runConfig(project)
      .then((r) => {
        setRc(r);
        if (r.config_error) setError(r.config_error);
      })
      .catch((e) => setError(String(e)));
    return () => window.clearTimeout(saveTimer.current);
  }, [project]);

  const set = <K extends keyof RunSettings>(key: K, value: RunSettings[K]) => {
    if (!rc) return;
    const settings = { ...rc.settings, [key]: value };
    setRc({ ...rc, settings });
    window.clearTimeout(saveTimer.current);
    saveTimer.current = window.setTimeout(() => {
      api
        .runConfigSave(project, settings)
        .then(() => setError(null))
        .catch((e) => setError(String(e)));
    }, 400);
  };

  const start = async () => {
    if (!rc) return;
    window.clearTimeout(saveTimer.current); // start saves the same dial
    setBusy(true);
    setError(null);
    try {
      await api.engineStart(project, rc.settings);
      refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.engineStop(project);
      refresh();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const run = status?.run;
  return (
    <div className="card">
      <div className="card-row">
        <span className={`badge badge-${status?.running ? "green" : "none"}`}>
          {status?.running ? "running" : "idle"}
        </span>
        <span>
          engine{" "}
          {run && (
            <span className="dim">
              · run #{run.id} · {run.spent_tokens} tok /{" "}
              {run.budget_tokens ?? "∞"} · {run.spent_turns} turns
            </span>
          )}
        </span>
        {status?.running ? (
          <button className="button" disabled={busy} onClick={stop}>
            stop
          </button>
        ) : (
          <button className="button primary" disabled={busy || !rc} onClick={start}>
            start tour
          </button>
        )}
      </div>
      {!status?.running && rc && (
        <div className="cfg">
          <span className="dim">planner model:</span>
          <select
            value={rc.settings.planner}
            onChange={(e) => set("planner", e.target.value)}
          >
            {/* the saved nick stays selectable even if the roster lost it:
                start then refuses with the reason instead of a blank select */}
            {Array.from(new Set([...rc.llm_profiles, rc.settings.planner])).map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
          <span className="dim">worker model:</span>
          <select
            value={rc.settings.worker}
            onChange={(e) => set("worker", e.target.value)}
          >
            {Array.from(new Set([...rc.llm_profiles, rc.settings.worker])).map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
          <span className="dim">tool filter:</span>
          <select
            value={rc.settings.tool_filter}
            onChange={(e) => set("tool_filter", e.target.value)}
          >
            {/* empty = no filter; the local-model nick turns it on */}
            {Array.from(
              new Set(["", ...rc.llm_profiles, rc.settings.tool_filter]),
            ).map((n) => (
              <option key={n} value={n}>
                {n === "" ? "(off)" : n}
              </option>
            ))}
          </select>
          <span className="dim">parallel workers:</span>
          <select
            value={rc.settings.workers}
            onChange={(e) => set("workers", Number(e.target.value))}
          >
            {Array.from(new Set([1, 2, 3, 4, rc.settings.workers])).map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
          <span className="dim">traffic profile:</span>
          <select value={rc.settings.noise} onChange={(e) => set("noise", e.target.value)}>
            {rc.noise_profiles.map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
          <span className="dim">tokens per tour:</span>
          <input
            type="number"
            min={1000}
            step={1000}
            value={rc.settings.budget_tokens}
            onChange={(e) => set("budget_tokens", Number(e.target.value))}
          />
          <span className="dim">turns per intent:</span>
          <input
            type="number"
            min={1}
            value={rc.settings.turns}
            onChange={(e) => set("turns", Number(e.target.value))}
          />
          <span className="dim">seconds per intent:</span>
          <input
            type="number"
            min={0}
            step={60}
            value={rc.settings.intent_seconds}
            onChange={(e) => set("intent_seconds", Number(e.target.value))}
          />
          <span className="dim">planner patrol (s):</span>
          <input
            type="number"
            min={0}
            step={30}
            value={rc.settings.patrol_seconds}
            onChange={(e) => set("patrol_seconds", Number(e.target.value))}
          />
          <span className="dim">llm trace:</span>
          <input
            type="checkbox"
            checked={rc.settings.llm_trace}
            onChange={(e) => set("llm_trace", e.target.checked)}
          />
        </div>
      )}
      {error && <div className="dim" style={{ color: "var(--red)" }}>{error}</div>}
    </div>
  );
}
