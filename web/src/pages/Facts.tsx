import { useEffect, useState } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import { api, type FactRow } from "../api";
import Drawer from "../components/Drawer";
import NodeDetailPanel from "../components/NodeDetailPanel";

/** What the run has learned: consolidated observations, newest first.
 *  A fact is a claim with a source - click for lineage and evidence. */
export default function Facts() {
  const { project } = useParams();
  const [params, setParams] = useSearchParams();
  const [rows, setRows] = useState<FactRow[]>([]);
  const [q, setQ] = useState("");
  const [limit, setLimit] = useState(50);

  const selected = params.get("node");

  useEffect(() => {
    if (!project) return;
    api.facts(project, q, limit).then(setRows).catch(console.error);
  }, [project, q, limit]);

  const select = (id: number | null) => {
    const next = new URLSearchParams(params);
    if (id === null) next.delete("node");
    else next.set("node", String(id));
    setParams(next);
  };

  return (
    <>
      <header className="page-head">
        <h1>Facts</h1>
        <span className="dim">{rows.length} observations</span>
      </header>

      <div className="filters">
        <input
          className="grow"
          placeholder="summary or detail contains…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <select value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
          {[50, 100, 200, 500].map((n) => (
            <option key={n} value={n}>
              last {n}
            </option>
          ))}
        </select>
      </div>

      {rows.length === 0 ? (
        <div className="hollow">nothing observed yet</div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>id</th>
                <th>source</th>
                <th>summary</th>
                <th>intent</th>
                <th>recorded</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id} className="clickable" onClick={() => select(r.id)}>
                  <td className="dim">#{r.id}</td>
                  <td>
                    <span className={`badge badge-${r.confidence === "observed" ? "green" : r.confidence === "assumed" ? "amber" : "blue"}`}>
                      {r.confidence}
                    </span>{" "}
                    <span className="dim">{r.source}</span>
                  </td>
                  <td>{r.summary}</td>
                  <td className="dim">{r.intent_id ? `#${r.intent_id}` : "-"}</td>
                  <td className="dim">{r.created_at}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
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
