import { useEffect, useMemo, useState } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import { api, type FindingSummary } from "../api";
import Drawer from "../components/Drawer";
import NodeDetailPanel from "../components/NodeDetailPanel";

/** Quote-vs-proof, as the store computed it: green binds to the wire,
 *  amber is a quote no captured body confirmed. */
export function verificationBadge(v: string): string {
  return v === "verified" ? "green" : v === "unverified" ? "amber" : "none";
}

type Proof = "all" | "verified" | "unverified";

/** What is broken, worst first. One row = one confirmed defect; the drawer
 *  shows the chain that found it and the evidence that proves it. The strip
 *  and filters are views over the same list - nothing is fetched twice. */
export default function Findings() {
  const { project } = useParams();
  const [params, setParams] = useSearchParams();
  const [findings, setFindings] = useState<FindingSummary[]>([]);
  const [query, setQuery] = useState("");
  const [proof, setProof] = useState<Proof>("all");
  const [sev, setSev] = useState("any");

  const selected = params.get("node");

  const reload = () => {
    if (!project) return;
    api.findings(project).then(setFindings).catch(console.error);
  };

  useEffect(() => {
    reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project]);

  const select = (id: number | null) => {
    const next = new URLSearchParams(params);
    if (id === null) next.delete("node");
    else next.set("node", String(id));
    setParams(next, { replace: true });
  };

  const count = (s: string) => findings.filter((f) => f.severity === s).length;
  const verified = findings.filter((f) => f.verification === "verified").length;

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((f) => {
      if (proof !== "all" && f.verification !== proof) return false;
      if (sev !== "any" && f.severity !== sev) return false;
      if (q && !`${f.title ?? ""} ${f.class ?? ""}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [findings, query, proof, sev]);

  return (
    <>
      <header className="page-head">
        <h1>Findings</h1>
        <span className="dim">{findings.length} confirmed</span>
      </header>

      {findings.length === 0 ? (
        <div className="hollow">zero confirmed findings is a valid outcome</div>
      ) : (
        <>
          <div className="stats">
            <Stat value={count("critical")} label="critical" tone="red" />
            <Stat value={count("high")} label="high" />
            <Stat value={count("medium")} label="medium" />
            <Stat value={count("low")} label="low" />
            <Stat value={verified} label="verified" tone="accent" />
            <Stat value={findings.length} label="total" />
          </div>

          <div className="filters" style={{ marginTop: 16 }}>
            <input
              className="grow"
              placeholder="Filter findings - title, class..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <div className="seg">
              {(["all", "verified", "unverified"] as Proof[]).map((p) => (
                <button
                  key={p}
                  className={proof === p ? "on" : ""}
                  onClick={() => setProof(p)}
                >
                  {p[0].toUpperCase() + p.slice(1)}
                </button>
              ))}
            </div>
            <select value={sev} onChange={(e) => setSev(e.target.value)}>
              <option value="any">Any severity</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>severity</th>
                  <th>title</th>
                  <th>class</th>
                  <th className="num">score</th>
                  <th>proof</th>
                  <th>triage</th>
                  <th>recorded</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((f) => (
                  <tr
                    key={f.id}
                    className={`clickable${f.triage === "dismissed" ? " dimmed" : ""}`}
                    onClick={() => select(f.id)}
                  >
                    <td>
                      <span className={`badge badge-${f.severity ?? "none"}`}>{f.severity ?? "-"}</span>
                    </td>
                    <td>
                      {f.title}
                      {f.composite && (
                        <span
                          className="badge badge-blue small"
                          title={`chain of ${f.chain.map((i) => `#${i}`).join(" + ")}`}
                          style={{ marginLeft: 6 }}
                        >
                          chain
                        </span>
                      )}
                    </td>
                    <td>{f.class}</td>
                    <td className="num">{f.cvss_score ?? "-"}</td>
                    <td>
                      <span className={`badge badge-${verificationBadge(f.verification)}`}>
                        {f.verification === "not_assessed" ? "not assessed" : f.verification}
                      </span>
                    </td>
                    <td>
                      <span className={`badge badge-${f.triage === "dismissed" ? "none" : "blue"}`}>
                        {f.triage ?? "confirmed"}
                      </span>
                    </td>
                    <td className="dim">{f.created_at}</td>
                  </tr>
                ))}
                {shown.length === 0 && (
                  <tr>
                    <td colSpan={7} className="dim">no findings match the filter</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      {selected && project && (
        <Drawer title={`Finding #${selected}`} onClose={() => select(null)}>
          <NodeDetailPanel
            project={project}
            nodeId={Number(selected)}
            onNavigate={(id) => select(id)}
            onChanged={reload}
          />
        </Drawer>
      )}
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
