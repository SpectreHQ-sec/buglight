import { useEffect, useState } from "react";
import { api, type ProjectConfig } from "../api";

type Kind = "identities" | "mailboxes" | "oast";

interface HeaderRow {
  name: string;
  value: string;
}

/** One account kind: which global nicks this engagement may use. The roster
 *  is names only, and a nick the roster lost stays listed until the human
 *  unlists it - a save never silently rewrites history. */
function PickList({
  kind,
  roster,
  selected,
  onToggle,
}: {
  kind: Kind;
  roster: string[];
  selected: string[];
  onToggle: (nick: string) => void;
}) {
  const names = Array.from(new Set([...roster, ...selected])).sort();
  return (
    <div>
      <div className="pick-title">{kind}</div>
      {names.length === 0 ? (
        <p className="dim">none defined in the global config</p>
      ) : (
        names.map((n) => (
          <label className="pick" key={n}>
            <input
              type="checkbox"
              checked={selected.includes(n)}
              onChange={() => onToggle(n)}
            />
            <code>{n}</code>
            {!roster.includes(n) && <span className="dim">not in the global config</span>}
          </label>
        ))
      )}
    </div>
  );
}

/** The engagement's reach (config/config.toml): which global accounts it may
 *  use, by nick - nothing listed means nothing usable - and the egress headers
 *  every request carries (researcher identification, not a secret). */
export default function AccessCard({ project }: { project: string }) {
  const [cfg, setCfg] = useState<ProjectConfig | null>(null);
  const [rows, setRows] = useState<HeaderRow[]>([]);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setCfg(null);
    setSaved(false);
    setError(null);
    api.configGet(project).then((r) => {
      setCfg(r);
      setRows(Object.entries(r.egress_headers).map(([name, value]) => ({ name, value })));
    }).catch((e) => setError(String(e)));
  }, [project]);

  const touch = (patch: Partial<ProjectConfig>) => {
    setCfg((c) => ({ ...c!, ...patch }));
    setSaved(false);
  };

  const toggle = (kind: Kind, nick: string) => {
    const have = cfg![kind].includes(nick);
    touch({ [kind]: have ? cfg![kind].filter((n) => n !== nick) : [...cfg![kind], nick] });
  };

  const touchRows = (next: HeaderRow[]) => {
    setRows(next);
    setSaved(false);
  };

  const save = async () => {
    if (!cfg) return;
    // the file is a table, so two headers cannot share a name - refused here
    // rather than collapsed into one on the way out
    const names = rows.map((r) => r.name.trim());
    if (names.some((n) => !n)) {
      setError("a header needs a name");
      return;
    }
    const dup = names.find((n, i) => names.indexOf(n) !== i);
    if (dup) {
      setError(`duplicate header name: ${dup}`);
      return;
    }
    setError(null);
    setSaved(false);
    try {
      await api.configSave(project, {
        identities: cfg.identities,
        mailboxes: cfg.mailboxes,
        oast: cfg.oast,
        proxy: cfg.proxy,
        egress_headers: Object.fromEntries(rows.map((r) => [r.name.trim(), r.value])),
      });
      setSaved(true);
    } catch (e) {
      setError(String(e));
    }
  };

  return (
    <section>
      <div className="section-head">
        <h2>Access & egress</h2>
        <span className="hint">config/config.toml</span>
      </div>
      <div className="card">
        {cfg === null ? (
          <p className="dim">{error ?? "loading…"}</p>
        ) : (
          <>
            <div className="pick-grid">
              {(["identities", "mailboxes", "oast"] as Kind[]).map((kind) => (
                <PickList
                  key={kind}
                  kind={kind}
                  roster={cfg.roster[kind]}
                  selected={cfg[kind]}
                  onToggle={(n) => toggle(kind, n)}
                />
              ))}
            </div>

            <div className="pick-title" style={{ marginTop: 16 }}>egress proxy</div>
            {(() => {
              const opts = Array.from(
                new Set([...cfg.roster.proxies, ...(cfg.proxy ? [cfg.proxy] : [])]),
              ).sort();
              return (
                <div className="kv-row">
                  <select
                    value={cfg.proxy}
                    onChange={(e) => touch({ proxy: e.target.value })}
                  >
                    <option value="">direct (no proxy)</option>
                    {opts.map((n) => (
                      <option key={n} value={n}>
                        {n}
                        {!cfg.roster.proxies.includes(n) ? " (not in the global config)" : ""}
                      </option>
                    ))}
                  </select>
                  <span className="dim">
                    the target's traffic rides through this; scope still gates what is sent
                  </span>
                </div>
              );
            })()}

            <div className="pick-title" style={{ marginTop: 16 }}>egress headers</div>
            {rows.map((r, i) => (
              <div className="kv-row" key={i}>
                <input
                  value={r.name}
                  placeholder="header name"
                  spellCheck={false}
                  onChange={(e) =>
                    touchRows(rows.map((x, j) => (j === i ? { ...x, name: e.target.value } : x)))
                  }
                />
                <input
                  value={r.value}
                  placeholder="value"
                  spellCheck={false}
                  onChange={(e) =>
                    touchRows(rows.map((x, j) => (j === i ? { ...x, value: e.target.value } : x)))
                  }
                />
                <button
                  className="button small"
                  title="remove header"
                  onClick={() => touchRows(rows.filter((_, j) => j !== i))}
                >
                  ✕
                </button>
              </div>
            ))}
            {rows.length === 0 && <p className="dim">none</p>}

            <div className="card-row" style={{ marginTop: 10 }}>
              <span className="dim">
                {saved && <span style={{ color: "var(--green)" }}>saved</span>}
                {error && <span style={{ color: "var(--red)" }}>{error}</span>}
              </span>
              <span style={{ display: "flex", gap: 7 }}>
                <button
                  className="button"
                  onClick={() => touchRows([...rows, { name: "", value: "" }])}
                >
                  + add header
                </button>
                <button className="button primary" onClick={save}>
                  save access
                </button>
              </span>
            </div>
          </>
        )}
      </div>
    </section>
  );
}
