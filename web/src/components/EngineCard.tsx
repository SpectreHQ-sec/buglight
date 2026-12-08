import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, type EngineStatus, type RunConfig } from "../api";

/** Engine control: the tour, started and stopped from here. The human holds
 *  these keys; the agents never do. What a tour runs on is dialed in Settings
 *  (config/run.toml), so there is one place to change it - this card reads the
 *  dial back and an empty start body runs exactly what was saved there. */
export default function EngineCard({ project }: { project: string }) {
  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [rc, setRc] = useState<RunConfig | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(() => {
    api.engineStatus(project).then(setStatus).catch(console.error);
  }, [project]);

  useEffect(() => {
    refresh();
    const t = setInterval(refresh, 5000);
    return () => clearInterval(t);
  }, [refresh]);

  useEffect(() => {
    setRc(null);
    api.runConfig(project).then(setRc).catch((e) => setError(String(e)));
  }, [project]);

  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.engineStart(project); // no overrides: the saved dial runs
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
  const pct =
    run && run.budget_tokens
      ? Math.min(100, Math.round((run.spent_tokens / run.budget_tokens) * 100))
      : null;
  return (
    <div className="card">
      <div className="engine-row">
        <span className="engine-state">
          <span className={`pulse${status?.running ? "" : " idle"}`} aria-hidden="true" />
          {status?.running ? "Running" : "Idle"}
        </span>
        <span className="engine-spring">
          {pct !== null && (
            <span className="meter">
              <i style={{ width: `${pct}%` }} />
            </span>
          )}
        </span>
        {run && (
          <span className="dim" style={{ whiteSpace: "nowrap" }}>
            {run.spent_tokens} / {run.budget_tokens ?? "∞"} tok · {run.spent_turns} turns
          </span>
        )}
        {status?.running ? (
          <button className="button" disabled={busy} onClick={stop}>
            stop
          </button>
        ) : (
          <button className="button primary" disabled={busy} onClick={start}>
            start tour
          </button>
        )}
      </div>
      {rc && (
        <div className="dim" style={{ marginTop: 6 }}>
          dial: planner <code>{rc.settings.planner}</code> · worker{" "}
          <code>{rc.settings.worker}</code> · {rc.settings.workers} workers ·{" "}
          {rc.settings.noise} · <Link to={`/p/${project}/settings`}>change in Settings</Link>
        </div>
      )}
      {error && <div className="dim" style={{ color: "var(--red)" }}>{error}</div>}
    </div>
  );
}
