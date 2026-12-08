import { useEffect, useState } from "react";
import { api, type NodeDetail } from "../api";

/** One node, deep: the chain that produced it, its payload, the evidence,
 *  the assets it touched and the negative results around it. */
export default function NodeDetailPanel({
  project,
  nodeId,
  onNavigate,
  onChanged,
}: {
  project: string;
  nodeId: number;
  onNavigate?: (nodeId: number) => void;
  onChanged?: () => void;
}) {
  const [detail, setDetail] = useState<NodeDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [exported, setExported] = useState<{ path: string; flags: { kind: string; line: number }[] } | null>(null);
  const [exporting, setExporting] = useState(false);
  const [retesting, setRetesting] = useState(false);
  const [verdictFor, setVerdictFor] = useState<number | null>(null);
  const [triaging, setTriaging] = useState(false);

  const refresh = () =>
    api.node(project, nodeId).then(setDetail).catch((e) => setError(String(e)));

  useEffect(() => {
    setDetail(null);
    setExported(null);
    setVerdictFor(null);
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project, nodeId]);

  if (error) return <p className="dim">failed to load: {error}</p>;
  if (!detail) return <p className="dim">loading…</p>;

  const payload = detail.payload as Record<string, string | string[]>;
  const chain = (nodes: NodeDetail["parents"]) =>
    nodes.map((n) => (
      <span key={`${n.rel}-${n.id}`} style={{ display: "inline-flex", gap: 8, alignItems: "center" }}>
        <span className="chain-rel">{n.rel}</span>
        <span className="chain-node" onClick={() => onNavigate?.(n.id)} title={n.text}>
          <span className={`badge badge-${n.kind}`}>{n.kind}</span> {n.text || `#${n.id}`}
        </span>
      </span>
    ));

  return (
    <div>
      <div className="chain">
        {chain(detail.parents)}
        {detail.parents.length > 0 && <span className="chain-rel">→</span>}
        <span className="chain-node self">
          <span className={`badge badge-${detail.kind}`}>{detail.kind}</span> #{detail.id}
        </span>
        {detail.yields.length > 0 && <span className="chain-rel">→</span>}
        {chain(detail.yields)}
      </div>

      <dl className="kv">
        <dt>state</dt>
        <dd>
          <span className={`badge badge-${detail.state === "confirmed" ? "green" : "none"}`}>
            {detail.state}
          </span>
          {detail.owner && <span className="dim"> · {detail.owner}</span>}
          {detail.blocked_reason && <span className="dim"> · {detail.blocked_reason}</span>}
          {detail.kind === "finding" && (
            <button
              className="button small"
              style={{ marginLeft: 10 }}
              disabled={exporting}
              onClick={() => {
                setExporting(true);
                api.reportExport(project, detail.id)
                  .then((r) => setExported({ path: r.path, flags: r.flags }))
                  .catch((e) => setExported({ path: String(e), flags: [] }))
                  .finally(() => setExporting(false));
              }}
            >
              {exporting ? "exporting…" : "export report"}
            </button>
          )}
          {exported && (
            <div className="dim" style={{ marginTop: 6 }}>
              → <code>{exported.path}</code>
              {exported.flags.length > 0 && (
                <> · ! redaction flags:{" "}
                  {exported.flags.map((f) => `${f.kind}@${f.line}`).join(", ")}
                  {" - check before sending"}
                </>
              )}
            </div>
          )}
        </dd>
        {payload.title && (<><dt>title</dt><dd>{payload.title}</dd></>)}
        {payload.summary && (<><dt>summary</dt><dd>{payload.summary}</dd></>)}
        {payload.class && (<><dt>class</dt><dd>{payload.class}</dd></>)}
        {payload.severity && (
          <>
            <dt>severity</dt>
            <dd>
              <span className={`badge badge-${payload.severity}`}>{payload.severity}</span>
              {payload.cvss_score && <span className="dim"> · CVSS {payload.cvss_score}</span>}
            </dd>
          </>
        )}
        {payload.cvss_vector && (<><dt>cvss</dt><dd><code>{payload.cvss_vector}</code></dd></>)}
        {payload.source && (
          <>
            <dt>source</dt>
            <dd>
              {payload.source} <span className="dim">({payload.confidence})</span>
            </dd>
          </>
        )}
        {(detail.kind === "finding" || payload.verification || payload.triage) && (
          <>
            <dt>verification</dt>
            <dd>
              <span className={`badge badge-${payload.verification === "verified" ? "green" : payload.verification === "unverified" ? "amber" : "none"}`}>
                {payload.verification === "not_assessed" ? "not assessed" : (payload.verification ?? "unverified")}
              </span>
              {payload.verification_level != null && (
                <span className="dim"> · level {String(payload.verification_level)}/4</span>
              )}
              <span className="dim"> · machine axis - set only by checked proof</span>
              {payload.verification_note && (
                <div className="dim" style={{ marginTop: 4 }}>
                  {payload.verification_note}
                </div>
              )}
            </dd>
            <dt>triage</dt>
            <dd>
              {detail.kind === "finding" ? (
                <span style={{ display: "inline-flex", gap: 6 }}>
                  {(["confirmed", "dismissed"] as const).map((t) => (
                    <button
                      key={t}
                      className={`button small${(payload.triage ?? "confirmed") === t ? " primary" : ""}`}
                      disabled={triaging}
                      onClick={() => {
                        setTriaging(true);
                        api.triage(project, detail.id, t)
                          .then(() => {
                            onChanged?.();
                            return refresh();
                          })
                          .catch((e) => setError(String(e)))
                          .finally(() => setTriaging(false));
                      }}
                    >
                      {t}
                    </button>
                  ))}
                </span>
              ) : (
                <span className={`badge badge-${payload.triage === "dismissed" ? "none" : "blue"}`}>
                  {payload.triage ?? "confirmed"}
                </span>
              )}
              <span className="dim"> · human axis</span>
            </dd>
          </>
        )}
        <dt>recorded</dt>
        <dd className="dim">{detail.created_at}</dd>
      </dl>

      {payload.detail && (
        <section>
          <div className="section-head"><h2>Detail</h2></div>
          <blockquote className="quote">{payload.detail}</blockquote>
        </section>
      )}

      {detail.evidence.length > 0 && (
        <section>
          <div className="section-head">
            <h2>Evidence</h2>
            <span className="hint">traffic {detail.evidence.map((e) => e.ref).filter(Boolean).join(", ")}</span>
          </div>
          {detail.evidence.map((e) => (
            <div key={e.id} className="card">
              <div className="card-row">
                <span className={`badge badge-${e.kind === "traffic" ? "blue" : "none"}`}>{e.kind}</span>
                {e.ref && <span className="dim">ref {e.ref}</span>}
              </div>
              {e.quote && <blockquote className="quote">{e.quote}</blockquote>}
            </div>
          ))}
        </section>
      )}

      {detail.assets.length > 0 && (
        <section>
          <div className="section-head"><h2>Anchored assets</h2></div>
          {detail.assets.map((a) => (
            <div key={a.id} className="card">
              <div className="card-row">
                <span><span className="badge">{a.type}</span> <code>{a.key}</code></span>
                <span className="dim">#{a.id}</span>
              </div>
            </div>
          ))}
        </section>
      )}

      {detail.coverage.length > 0 && (
        <section>
          <div className="section-head">
            <h2>Coverage around this</h2>
            <span className="hint">negatives are recorded work</span>
          </div>
          {detail.coverage.map((c) => (
            <div key={c.id} className="card">
              <div className="card-row">
                <span>
                  <span className={`badge badge-${c.outcome === "reported" ? "red" : c.outcome === "needs_follow_up" ? "amber" : "none"}`}>
                    {c.outcome}
                  </span>{" "}
                  {c.risk_area} on <code>{c.surface}</code>
                </span>
              </div>
              {c.evidence && <div className="dim">evidence: {c.evidence}</div>}
              {c.reason && <div className="dim">reason: {c.reason}</div>}
            </div>
          ))}
        </section>
      )}

      {detail.kind === "finding" && (
        <section>
          <div className="section-head">
            <h2>Retests</h2>
            <span className="hint">what was proven again, and when</span>
            <button
              className="button small"
              disabled={retesting}
              onClick={() => {
                setRetesting(true);
                api.retestStart(project, detail.id)
                  .then(() => refresh())
                  .catch((e) => setError(String(e)))
                  .finally(() => setRetesting(false));
              }}
            >
              {retesting ? "opening…" : "start retest"}
            </button>
          </div>
          {detail.retests.length === 0 && (
            <p className="dim">none yet - a retest freezes a snapshot before it runs</p>
          )}
          {detail.retests.map((r) => (
            <div key={r.id} className="card">
              <div className="card-row">
                <span>
                  <span className={`badge badge-${r.state === "reproduced" ? "red" : r.state === "fixed" ? "green" : r.state === "inconclusive" ? "amber" : "none"}`}>
                    {r.state}
                  </span>{" "}
                  <span className="dim">by {r.created_by} · {r.created_at}</span>
                  {r.verification_level != null && (
                    <span className="dim"> · level {r.verification_level}/4</span>
                  )}
                </span>
                <span className="dim">#{r.id}</span>
              </div>
              {r.summary && <div>{r.summary}</div>}
              {r.evidence && <blockquote className="quote">{r.evidence}</blockquote>}
              {(r.state === "pending" || r.state === "running") && (
                verdictFor === r.id ? (
                  <VerdictForm
                    onSubmit={(body) =>
                      api.retestVerdict(project, r.id, body)
                        .then(() => {
                          setVerdictFor(null);
                          return refresh();
                        })
                        .catch((e) => setError(String(e)))}
                    onCancel={() => setVerdictFor(null)}
                  />
                ) : (
                  <button className="button small" onClick={() => setVerdictFor(r.id)}>
                    record verdict
                  </button>
                )
              )}
            </div>
          ))}
        </section>
      )}
    </div>
  );
}

/** A verdict is checked proof, not an opinion: summary and evidence are
 *  mandatory, and the level is the machine's claim to defend. */
function VerdictForm({
  onSubmit,
  onCancel,
}: {
  onSubmit: (body: {
    verdict: string;
    summary: string;
    evidence: string;
    verification_level?: number;
  }) => Promise<unknown>;
  onCancel: () => void;
}) {
  const [verdict, setVerdict] = useState("reproduced");
  const [summary, setSummary] = useState("");
  const [evidence, setEvidence] = useState("");
  const [level, setLevel] = useState("2");
  const [busy, setBusy] = useState(false);

  return (
    <div style={{ display: "grid", gap: 8, marginTop: 10 }}>
      <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
        <select value={verdict} onChange={(e) => setVerdict(e.target.value)}>
          <option value="reproduced">reproduced</option>
          <option value="fixed">fixed</option>
          <option value="inconclusive">inconclusive</option>
        </select>
        {verdict !== "inconclusive" && (
          <select value={level} onChange={(e) => setLevel(e.target.value)}>
            <option value="1">level 1/4</option>
            <option value="2">level 2/4</option>
            <option value="3">level 3/4</option>
            <option value="4">level 4/4</option>
          </select>
        )}
      </div>
      <textarea
        className="scope-editor"
        rows={2}
        placeholder="summary - what the retest did and saw"
        value={summary}
        onChange={(e) => setSummary(e.target.value)}
      />
      <textarea
        className="scope-editor"
        rows={3}
        placeholder="evidence - the checked proof (traffic refs, quotes)"
        value={evidence}
        onChange={(e) => setEvidence(e.target.value)}
      />
      <div style={{ display: "flex", gap: 8 }}>
        <button
          className="button small primary"
          disabled={busy || !summary.trim() || !evidence.trim()}
          onClick={() => {
            setBusy(true);
            onSubmit({
              verdict,
              summary: summary.trim(),
              evidence: evidence.trim(),
              ...(verdict !== "inconclusive" ? { verification_level: Number(level) } : {}),
            }).finally(() => setBusy(false));
          }}
        >
          {busy ? "recording…" : "record verdict"}
        </button>
        <button className="button small" onClick={onCancel}>esc</button>
      </div>
    </div>
  );
}
