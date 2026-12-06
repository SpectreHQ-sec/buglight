import { useEffect, useState } from "react";
import { api, type ScopeRule } from "../api";

const KINDS = ["domain", "wildcard", "url", "ip", "regex"];

/** The consent (config/scope.toml) as a rule table: what may be touched, and
 *  what may not. Exclusions win, a target matching no rule is denied by
 *  default, and a save replaces the file whole - the server refuses a rule it
 *  cannot enforce before anything lands. */
export default function ScopeCard({ project }: { project: string }) {
  const [rules, setRules] = useState<ScopeRule[] | null>(null);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setRules(null);
    setSaved(false);
    setError(null);
    api.scopeGet(project).then((r) => setRules(r.rules)).catch((e) => setError(String(e)));
  }, [project]);

  const touch = (next: ScopeRule[]) => {
    setRules(next);
    setSaved(false);
  };

  const update = (i: number, patch: Partial<ScopeRule>) =>
    touch(rules!.map((r, j) => (j === i ? { ...r, ...patch } : r)));

  const save = async () => {
    if (!rules) return;
    setError(null);
    setSaved(false);
    try {
      await api.scopePut(project, rules);
      setSaved(true);
    } catch (e) {
      setError(String(e));
    }
  };

  return (
    <section>
      <div className="section-head">
        <h2>Scope - the consent</h2>
        <span className="hint">config/scope.toml - exclusions win; no rule matches is denied</span>
      </div>
      <div className="card">
        {rules === null ? (
          <p className="dim">{error ?? "loading…"}</p>
        ) : (
          <>
            <div className="rule-row rule-head">
              <span>kind</span>
              <span>value</span>
              <span>scope</span>
              <span>note</span>
              <span />
            </div>
            {rules.map((r, i) => (
              <div className="rule-row" key={i}>
                <select value={r.kind} onChange={(e) => update(i, { kind: e.target.value })}>
                  {KINDS.map((k) => (
                    <option key={k} value={k}>{k}</option>
                  ))}
                </select>
                <input
                  value={r.value}
                  placeholder="acme.test · *.acme.test · https://… · 10.0.0.0/8 · regex"
                  spellCheck={false}
                  onChange={(e) => update(i, { value: e.target.value })}
                />
                <select
                  value={r.in_scope ? "in" : "out"}
                  onChange={(e) => update(i, { in_scope: e.target.value === "in" })}
                >
                  <option value="in">in scope</option>
                  <option value="out">excluded</option>
                </select>
                <input
                  value={r.note}
                  placeholder="per the program brief"
                  onChange={(e) => update(i, { note: e.target.value })}
                />
                <button
                  className="button small"
                  title="remove rule"
                  onClick={() => touch(rules.filter((_, j) => j !== i))}
                >
                  ✕
                </button>
              </div>
            ))}
            {rules.length === 0 && (
              <p className="dim">no rules - everything is out of scope until some are added</p>
            )}
            <div className="card-row" style={{ marginTop: 10 }}>
              <span className="dim">
                {saved && <span style={{ color: "var(--green)" }}>saved - effective immediately</span>}
                {error && <span style={{ color: "var(--red)" }}>{error}</span>}
              </span>
              <span style={{ display: "flex", gap: 7 }}>
                <button
                  className="button"
                  onClick={() =>
                    touch([...rules, { kind: "domain", value: "", in_scope: true, note: "" }])
                  }
                >
                  + add rule
                </button>
                <button className="button primary" onClick={save}>
                  save scope
                </button>
              </span>
            </div>
          </>
        )}
      </div>
    </section>
  );
}
