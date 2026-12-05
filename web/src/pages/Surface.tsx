import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api, type Asset, type CoverageRow } from "../api";

/** The consent, editable here and nowhere else in the UI. The server refuses
 *  broken syntax before it lands. */
function ScopeEditor({ project }: { project: string }) {
  const [content, setContent] = useState("");
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.scopeGet(project).then((r) => setContent(r.content)).catch(console.error);
  }, [project]);

  const save = async () => {
    setError(null);
    setSaved(false);
    try {
      await api.scopePut(project, content);
      setSaved(true);
    } catch (e) {
      setError(String(e));
    }
  };

  return (
    <section style={{ marginTop: 0 }}>
      <div className="section-head">
        <h2>scope.toml — the consent</h2>
        <span className="hint">exclusions win; no match is denied by default</span>
      </div>
      <div className="card">
        <textarea
          className="scope-editor"
          value={content}
          spellCheck={false}
          onChange={(e) => {
            setContent(e.target.value);
            setSaved(false);
          }}
        />
        <div className="card-row" style={{ marginTop: 8 }}>
          <span className="dim">
            {saved && !error && <span style={{ color: "var(--green)" }}>saved — effective immediately</span>}
            {error && <span style={{ color: "var(--red)" }}>{error}</span>}
          </span>
          <button className="button primary" onClick={save}>
            save scope
          </button>
        </div>
      </div>
    </section>
  );
}

/** What exists, and what has been examined — including the negatives. */
export default function Surface() {
  const { project } = useParams();
  const [assets, setAssets] = useState<Asset[]>([]);
  const [coverage, setCoverage] = useState<CoverageRow[]>([]);
  const [filter, setFilter] = useState("");

  useEffect(() => {
    if (!project) return;
    api.assets(project).then(setAssets).catch(console.error);
    api.coverage(project).then(setCoverage).catch(console.error);
  }, [project]);

  const q = filter.toLowerCase();
  const shown = q
    ? assets.filter((a) => a.key.toLowerCase().includes(q) || a.type.includes(q))
    : assets;

  return (
    <>
      <header className="page-head">
        <h1>Surface</h1>
        <input
          placeholder="filter assets…"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
      </header>

      {project && <ScopeEditor project={project} />}

      <section>
        <div className="section-head">
          <h2>Assets</h2>
          <span className="hint">{shown.length} of {assets.length}</span>
        </div>
        {shown.length === 0 ? (
          <p className="dim">nothing observed yet</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>type</th>
                  <th>key</th>
                  <th>data</th>
                  <th>first seen</th>
                  <th>last seen</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((a) => (
                  <tr key={a.id}>
                    <td><span className="badge">{a.type}</span></td>
                    <td><code>{a.key}</code></td>
                    <td className="dim">{Object.keys(a.data).join(", ")}</td>
                    <td className="dim">{a.first_seen}</td>
                    <td className="dim">{a.last_seen}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section>
        <div className="section-head">
          <h2>Coverage ledger</h2>
          <span className="hint">an absent finding is never a clean target</span>
        </div>
        {coverage.length === 0 ? (
          <p className="dim">nothing examined yet</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>outcome</th>
                  <th>risk area</th>
                  <th>surface</th>
                  <th>evidence</th>
                  <th>reason</th>
                  <th>recorded</th>
                </tr>
              </thead>
              <tbody>
                {coverage.map((c) => (
                  <tr key={c.id}>
                    <td>
                      <span className={`badge badge-${c.outcome === "reported" ? "red" : c.outcome === "needs_follow_up" ? "amber" : c.outcome === "no_issue_found" ? "green" : "none"}`}>
                        {c.outcome}
                      </span>
                      {c.exhausted && (
                        <span
                          className="badge badge-blue"
                          style={{ marginLeft: 6 }}
                          title={(c.discovery?.artifact ?? []).join(" · ")}
                        >
                          ⌀ enumerated
                        </span>
                      )}
                    </td>
                    <td>{c.risk_area}</td>
                    <td><code>{c.surface}</code></td>
                    <td className="dim">{c.evidence}</td>
                    <td className="dim">{c.reason}</td>
                    <td className="dim">{c.created_at}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
