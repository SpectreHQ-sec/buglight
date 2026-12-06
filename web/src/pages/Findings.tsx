import { useEffect, useState } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import { api, type FindingSummary } from "../api";
import Drawer from "../components/Drawer";
import NodeDetailPanel from "../components/NodeDetailPanel";

/** Quote-vs-proof, as the store computed it: green binds to the wire,
 *  amber is a quote no captured body confirmed. */
export function verificationBadge(v: string): string {
  return v === "verified" ? "green" : v === "unverified" ? "amber" : "none";
}

/** What is broken, worst first. One row = one confirmed defect; the drawer
 *  shows the chain that found it and the evidence that proves it. */
export default function Findings() {
  const { project } = useParams();
  const [params, setParams] = useSearchParams();
  const [findings, setFindings] = useState<FindingSummary[]>([]);

  const selected = params.get("node");

  useEffect(() => {
    if (!project) return;
    api.findings(project).then(setFindings).catch(console.error);
  }, [project]);

  const select = (id: number | null) => {
    const next = new URLSearchParams(params);
    if (id === null) next.delete("node");
    else next.set("node", String(id));
    setParams(next, { replace: true });
  };

  return (
    <>
      <header className="page-head">
        <h1>Findings</h1>
        <span className="dim">{findings.length} confirmed</span>
      </header>

      {findings.length === 0 ? (
        <p className="dim">zero confirmed findings is a valid outcome</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>severity</th>
                <th>title</th>
                <th>class</th>
                <th>score</th>
                <th>proof</th>
                <th>state</th>
                <th>recorded</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id} className="clickable" onClick={() => select(f.id)}>
                  <td>
                    <span className={`badge badge-${f.severity ?? "none"}`}>{f.severity ?? "-"}</span>
                  </td>
                  <td>{f.title}</td>
                  <td>{f.class}</td>
                  <td>{f.cvss_score ?? "-"}</td>
                  <td>
                    <span className={`badge badge-${verificationBadge(f.verification)}`}>
                      {f.verification === "not_assessed" ? "not assessed" : f.verification}
                    </span>
                  </td>
                  <td className="dim">{f.state}</td>
                  <td className="dim">{f.created_at}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {selected && project && (
        <Drawer title={`Finding #${selected}`} onClose={() => select(null)}>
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
