import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { api, type Overview } from "../api";
import EngineCard from "../components/EngineCard";
import SteerBox from "../components/SteerBox";
import { kindBadge } from "./Activity";
import { verificationBadge } from "./Findings";

export default function OverviewPage() {
  const { project } = useParams();
  const navigate = useNavigate();
  const [ov, setOv] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);

  const reload = () => {
    if (project) api.overview(project).then(setOv).catch((e) => setError(String(e)));
  };

  useEffect(() => {
    setOv(null);
    reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [project]);

  if (error) return <div className="empty">failed to load: {error}</div>;
  if (!ov) return <div className="empty">loading…</div>;

  const findingCount = Object.values(ov.counts.findings).reduce((a, b) => a + b, 0);

  const closeGoal = async (id: number, state: string) => {
    if (!project) return;
    await api.goalClose(project, id, state).catch(console.error);
    reload();
  };

  const closeHint = async (id: number, state: string) => {
    if (!project) return;
    await api.hintClose(project, id, state).catch(console.error);
    reload();
  };

  return (
    <>
      <header className="page-head">
        <h1>{ov.project}</h1>
        <span className="dim">engagement overview</span>
      </header>

      {project && <EngineCard project={project} />}
      {project && <SteerBox project={project} onChanged={reload} />}

      <div className="stats">
        <Stat value={findingCount} label="findings" />
        <Stat value={ov.counts.intents.open ?? 0} label="open intents" />
        <Stat value={ov.counts.intents.running ?? 0} label="running" />
        <Stat value={ov.counts.facts} label="facts" />
        <Stat value={sum(ov.counts.assets)} label="assets" />
        <Stat value={ov.counts.traffic} label="traffic" />
      </div>

      <section>
        <div className="section-head">
          <h2>Hints</h2>
          <span className="hint">steering for the workers - closed, never deleted</span>
        </div>
        {ov.hints.length === 0 && <p className="dim">none yet</p>}
        {ov.hints.map((h) => (
          <div key={h.id} className="card">
            <div className="card-row">
              <span className={`badge badge-${h.state === "consumed" ? "green" : h.state === "active" ? "blue" : "none"}`}>{h.state}</span>
              <span>{h.text}</span>
              {h.state === "active" ? (
                <span style={{ display: "flex", gap: 6 }}>
                  <button className="button small" title="mark consumed"
                          onClick={() => closeHint(h.id, "consumed")}>
                    ✓ consumed
                  </button>
                  <button className="button small" title="abandon"
                          onClick={() => closeHint(h.id, "abandoned")}>
                    ✕
                  </button>
                </span>
              ) : (
                <span className="dim">#{h.id}</span>
              )}
            </div>
          </div>
        ))}
      </section>

      <section>
        <div className="section-head">
          <h2>Goals</h2>
          <span className="hint">what would count as success</span>
        </div>
        {ov.goals.length === 0 && <p className="dim">none yet</p>}
        {ov.goals.map((g) => (
          <div key={g.id} className="card">
            <div className="card-row">
              <span className={`badge badge-${g.state === "met" ? "green" : g.state === "open" ? "blue" : "none"}`}>{g.state}</span>
              <span>{g.text}</span>
              {g.state === "open" ? (
                <span style={{ display: "flex", gap: 6 }}>
                  <button className="button small" title="mark met"
                          onClick={() => closeGoal(g.id, "met")}>
                    ✓ met
                  </button>
                  <button className="button small" title="abandon"
                          onClick={() => closeGoal(g.id, "abandoned")}>
                    ✕
                  </button>
                </span>
              ) : (
                <span className="dim">#{g.id}</span>
              )}
            </div>
            {g.todos.length > 0 && (
              <ul className="todos">
                {g.todos.map((t, i) => (
                  <li key={i}>{t}</li>
                ))}
              </ul>
            )}
          </div>
        ))}
      </section>

      <div className="cols">
        <section>
          <div className="section-head">
            <h2>Frontier</h2>
            <span className="hint">open intents</span>
          </div>
          {ov.frontier.length === 0 && <p className="dim">no open intents</p>}
          {ov.frontier.map((n) => (
            <div key={n.id} className="card">
              <div className="card-row">
                <span>{n.text}</span>
                <span className="dim">prio {n.priority} · #{n.id}</span>
              </div>
            </div>
          ))}
        </section>

        <section>
          <div className="section-head">
            <h2>Running</h2>
            <span className="hint">who holds the lease</span>
          </div>
          {ov.running.length === 0 && <p className="dim">nothing running</p>}
          {ov.running.map((n) => (
            <div key={n.id} className="card">
              <div className="card-row">
                <span>{n.text}</span>
                <span className="dim">{n.owner} · #{n.id}</span>
              </div>
            </div>
          ))}
        </section>
      </div>

      <section>
        <div className="section-head">
          <h2>Findings</h2>
          <span className="hint">click for evidence</span>
        </div>
        {ov.findings.length === 0 && (
          <p className="dim">zero confirmed findings is a valid outcome</p>
        )}
        {ov.findings.length > 0 && (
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
                {ov.findings.map((f) => (
                  <tr key={f.id} className="clickable"
                      onClick={() => navigate(`findings?node=${f.id}`)}>
                    <td><span className={`badge badge-${f.severity ?? "none"}`}>{f.severity ?? "-"}</span></td>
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
      </section>

      <section>
        <div className="section-head">
          <h2>Recent activity</h2>
        </div>
        {ov.recent_activity.length === 0 && <p className="dim">quiet</p>}
        {ov.recent_activity.map((a) => (
          <div key={a.id} className="card">
            <div className="card-row">
              <span className={kindBadge(a.kind)}>{a.kind}</span>
              <span>{a.summary}</span>
              <span className="dim">{a.actor} · {a.created_at}</span>
            </div>
          </div>
        ))}
      </section>
    </>
  );
}

function Stat({ value, label }: { value: number; label: string }) {
  return (
    <div className="stat">
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
    </div>
  );
}

function sum(counts: Record<string, number>): number {
  return Object.values(counts).reduce((a, b) => a + b, 0);
}
