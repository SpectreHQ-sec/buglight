import { useEffect, useState } from "react";
import { api, type RunConfig, type RunSettings } from "../api";

/** The engine dial (config/run.toml): which model runs each role, and what a
 *  tour may spend. One place to change it - the engine card on Overview only
 *  starts what this card dialed. No secrets here: a model is a nick into the
 *  global roster, and the roster is listed by name only. */
export default function RunDialCard({ project }: { project: string }) {
  const [rc, setRc] = useState<RunConfig | null>(null);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setRc(null);
    setSaved(false);
    setError(null);
    api.runConfig(project).then(setRc).catch((e) => setError(String(e)));
  }, [project]);

  const set = <K extends keyof RunSettings>(key: K, value: RunSettings[K]) => {
    if (!rc) return;
    setRc({ ...rc, settings: { ...rc.settings, [key]: value } });
    setSaved(false);
  };

  const save = async () => {
    if (!rc) return;
    setError(null);
    setSaved(false);
    try {
      const r = await api.runConfigSave(project, rc.settings);
      setRc({ ...rc, settings: r.settings });
      setSaved(true);
    } catch (e) {
      setError(String(e));
    }
  };

  // the saved nick stays selectable even if the roster lost it: the save then
  // keeps it and engine start refuses with the reason instead of a blank select
  const nicks = (nick: string) => Array.from(new Set([...(rc?.llm_profiles ?? []), nick]));

  return (
    <section>
      <div className="section-head">
        <h2>Engine dial</h2>
        <span className="hint">config/run.toml</span>
      </div>
      <div className="card">
        {rc === null ? (
          <p className="dim">{error ?? "loading…"}</p>
        ) : (
          <>
            <div className="settings-grid">
              <label className="field">
                <span>planner model</span>
                <select value={rc.settings.planner} onChange={(e) => set("planner", e.target.value)}>
                  {nicks(rc.settings.planner).map((n) => (
                    <option key={n} value={n}>{n}</option>
                  ))}
                </select>
              </label>
              <label className="field">
                <span>worker model</span>
                <select value={rc.settings.worker} onChange={(e) => set("worker", e.target.value)}>
                  {nicks(rc.settings.worker).map((n) => (
                    <option key={n} value={n}>{n}</option>
                  ))}
                </select>
              </label>
              <label className="field">
                <span>parallel workers</span>
                <select value={rc.settings.workers} onChange={(e) => set("workers", Number(e.target.value))}>
                  {Array.from(new Set([1, 2, 3, 4, rc.settings.workers])).map((n) => (
                    <option key={n} value={n}>{n}</option>
                  ))}
                </select>
              </label>
              <label className="field">
                <span>traffic profile</span>
                <select value={rc.settings.noise} onChange={(e) => set("noise", e.target.value)}>
                  {rc.noise_profiles.map((n) => (
                    <option key={n} value={n}>{n}</option>
                  ))}
                </select>
              </label>
              <label className="field">
                <span>tool filter</span>
                <select value={rc.settings.tool_filter} onChange={(e) => set("tool_filter", e.target.value)}>
                  {/* empty = no filter; the local-model nick turns it on */}
                  {Array.from(new Set(["", ...rc.llm_profiles, rc.settings.tool_filter])).map((n) => (
                    <option key={n} value={n}>{n === "" ? "(off)" : n}</option>
                  ))}
                </select>
              </label>
              <label className="field">
                <span>filter below (chars)</span>
                <input
                  type="number"
                  min={1}
                  step={100}
                  value={rc.settings.tool_filter_min_chars}
                  onChange={(e) => set("tool_filter_min_chars", Number(e.target.value))}
                />
              </label>
              <label className="field">
                <span>tokens per tour</span>
                <input
                  type="number"
                  min={1000}
                  step={1000}
                  value={rc.settings.budget_tokens}
                  onChange={(e) => set("budget_tokens", Number(e.target.value))}
                />
              </label>
              <label className="field">
                <span>turns per intent</span>
                <input
                  type="number"
                  min={1}
                  value={rc.settings.turns}
                  onChange={(e) => set("turns", Number(e.target.value))}
                />
              </label>
              <label className="field">
                <span>seconds per intent</span>
                <input
                  type="number"
                  min={0}
                  step={60}
                  value={rc.settings.intent_seconds}
                  onChange={(e) => set("intent_seconds", Number(e.target.value))}
                />
              </label>
              <label className="field">
                <span>planner patrol (s)</span>
                <input
                  type="number"
                  min={0}
                  step={30}
                  value={rc.settings.patrol_seconds}
                  onChange={(e) => set("patrol_seconds", Number(e.target.value))}
                />
              </label>
              <label className="field checkbox">
                <input
                  type="checkbox"
                  checked={rc.settings.llm_trace}
                  onChange={(e) => set("llm_trace", e.target.checked)}
                />
                <span>llm trace</span>
              </label>
            </div>
            <div className="card-row" style={{ marginTop: 14 }}>
              <span className="dim">
                {saved && <span style={{ color: "var(--green)" }}>saved</span>}
                {error && <span style={{ color: "var(--red)" }}>{error}</span>}
                {!saved && !error && rc.config_error && (
                  <span style={{ color: "var(--red)" }}>{rc.config_error}</span>
                )}
              </span>
              <button className="button primary" onClick={save}>
                save dial
              </button>
            </div>
          </>
        )}
      </div>
    </section>
  );
}
