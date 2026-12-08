import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api, type Asset, type CoverageRow } from "../api";

/** What exists, and what has been examined - including the negatives. */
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
  const cov = (o: string) => coverage.filter((c) => c.outcome === o).length;

  return (
    <>
      <header className="page-head">
        <h1>Surface</h1>
        <span className="dim">{assets.length} assets</span>
      </header>

      <div className="stats">
        <Stat value={assets.length} label="assets" />
        <Stat value={coverage.length} label="examined" />
        <Stat value={cov("reported")} label="reported" tone="red" />
        <Stat value={cov("needs_follow_up")} label="follow-up" />
        <Stat value={cov("no_issue_found")} label="no issue" />
        <Stat value={coverage.filter((c) => c.exhausted).length} label="enumerated" />
      </div>

      <div className="filters">
        <input
          className="grow"
          placeholder="filter assets…"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
      </div>

      <section>
        <div className="section-head">
          <h2>Assets</h2>
          <span className="hint">{shown.length} of {assets.length}</span>
        </div>
        {shown.length === 0 ? (
          <div className="hollow">nothing observed yet</div>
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
        </div>
        {coverage.length === 0 ? (
          <div className="hollow">nothing examined yet</div>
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

function Stat({ value, label, tone }: { value: number; label: string; tone?: "red" | "accent" }) {
  return (
    <div className="stat">
      <div className={`stat-value${tone ? ` ${tone}` : ""}`}>{value}</div>
      <div className="stat-label">{label}</div>
    </div>
  );
}
