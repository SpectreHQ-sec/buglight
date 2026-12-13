import { Fragment, useEffect, useRef, useState } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import { api, subscribeActivity, type ActivityRow, type LlmCall } from "../api";
import Drawer from "../components/Drawer";
import NodeDetailPanel from "../components/NodeDetailPanel";
import TraceView from "../components/TraceView";

/** Badge colors carry the kind: an ask needs the human, a writeback landed,
 *  a decision explains, an error broke. */
export function kindBadge(kind: string): string {
  if (kind === "ask") return "badge badge-amber";
  if (kind === "error") return "badge badge-red";
  if (kind === "writeback") return "badge badge-green";
  if (kind === "decision" || kind === "tool_call") return "badge badge-blue";
  return "badge";
}

/** The audit log: every tool call and write-back, and who did it. Live. */
export default function Activity() {
  const { project } = useParams();
  const [params, setParams] = useSearchParams();
  const [rows, setRows] = useState<ActivityRow[]>([]);
  const [calls, setCalls] = useState<LlmCall[]>([]);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [live, setLive] = useState(true);
  const seen = useRef<Set<number>>(new Set());

  const selected = params.get("node");

  useEffect(() => {
    if (!project) return;
    const load = () => api.llmCalls(project, 50).then(setCalls).catch(console.error);
    load();
    const t = setInterval(load, 8000);
    return () => clearInterval(t);
  }, [project]);

  useEffect(() => {
    if (!project) return;
    seen.current = new Set();
    setRows([]);
    let close: (() => void) | null = null;
    let cancelled = false;
    // Load the latest page first, then tail only what is newer than it. The
    // SSE must start at the highest id we already have - otherwise it replays
    // the whole history (id > 0) and the page thrashes for minutes.
    api.activity(project, 100)
      .then((initial) => {
        if (cancelled) return;
        for (const r of initial) seen.current.add(r.id);
        const maxId = initial.reduce((m, r) => Math.max(m, r.id), 0);
        setRows(initial.reverse());
        close = subscribeActivity(
          project,
          (row) => {
            if (seen.current.has(row.id)) return;
            seen.current.add(row.id);
            setRows((prev) => [...prev.slice(-400), row]);
          },
          () => setLive(false),
          maxId,
        );
      })
      .catch(console.error);
    return () => {
      cancelled = true;
      close?.();
    };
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
        <h1>Activity</h1>
        <span className="dim">
          {live && (
            <>
              <span style={{ color: "var(--green)" }}>● live</span>{" "}
            </>
          )}
          {rows.length} events
        </span>
      </header>

      <section style={{ marginTop: 0 }}>
        <div className="section-head">
          <h2>Model calls</h2>
        </div>
        {calls.length === 0 ? (
          <div className="hollow">no model calls recorded yet</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>when</th>
                  <th>actor</th>
                  <th>model</th>
                  <th className="num">tokens in/out</th>
                  <th className="num">latency</th>
                  <th>status</th>
                </tr>
              </thead>
              <tbody>
                {calls.map((c) => (
                  <Fragment key={c.id}>
                    <tr
                      className="clickable"
                      onClick={() => setExpanded(expanded === c.id ? null : c.id)}
                    >
                      <td className="dim">{c.created_at}</td>
                      <td>{c.actor}</td>
                      <td>
                        <code>{c.model || "-"}</code>
                      </td>
                      <td className="num">
                        {c.prompt_tokens}/{c.completion_tokens}
                      </td>
                      <td className="dim num">
                        {c.latency_ms != null ? `${c.latency_ms} ms` : "-"}
                      </td>
                      <td>
                        <span
                          className={`badge badge-${c.status === "ok" ? "green" : "red"}`}
                          title={c.error ?? ""}
                        >
                          {c.status}
                        </span>
                      </td>
                    </tr>
                    {expanded === c.id && (
                      <tr>
                        <td colSpan={6}>
                          {c.trace ? (
                            <TraceView trace={c.trace} />
                          ) : (
                            <p className="dim">no trace for this call</p>
                          )}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section>
        <div className="section-head">
          <h2>Audit log</h2>
        </div>
        {rows.length === 0 ? (
          <div className="hollow">quiet</div>
        ) : (
          <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>kind</th>
                <th>summary</th>
                <th>actor</th>
                <th>node</th>
                <th>when</th>
              </tr>
            </thead>
            <tbody>
              {rows.slice().reverse().map((a) => (
                <tr key={a.id}>
                  <td><span className={kindBadge(a.kind)}>{a.kind}</span></td>
                  <td>{a.summary}</td>
                  <td className="dim">{a.actor}</td>
                  <td>
                    {a.node_id ? (
                      <button className="link" onClick={() => select(a.node_id)}>
                        #{a.node_id}
                      </button>
                    ) : (
                      <span className="dim">-</span>
                    )}
                  </td>
                  <td className="dim">{a.created_at}</td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        )}
      </section>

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
