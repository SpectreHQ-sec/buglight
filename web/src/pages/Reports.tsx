import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api, type ReportRow } from "../api";

/** The reports shelf: every submission exported from the store, newest
 *  first. Bodies are generated views — exporting versions a snapshot and
 *  writes reports/<slug>-v<N>.md. Redaction flags are shown, never their
 *  values. */
export default function Reports() {
  const { project } = useParams();
  const [rows, setRows] = useState<ReportRow[]>([]);
  const [busy, setBusy] = useState(false);
  const [last, setLast] = useState<{ path: string; flags: { kind: string; line: number }[] } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = () => {
    if (!project) return;
    api.reports(project).then(setRows).catch(console.error);
  };

  useEffect(refresh, [project]);

  const exportEngagement = () => {
    if (!project) return;
    setBusy(true);
    setError(null);
    api.engagementExport(project)
      .then((r) => {
        setLast({ path: r.path, flags: r.flags });
        refresh();
      })
      .catch((e) => setError(String(e)))
      .finally(() => setBusy(false));
  };

  return (
    <>
      <header className="page-head">
        <h1>Reports</h1>
        <span className="dim">generated views of the store</span>
        <button className="button primary" disabled={busy} onClick={exportEngagement}>
          {busy ? "exporting…" : "export engagement summary"}
        </button>
      </header>

      {error && <p className="dim">{error}</p>}
      {last && (
        <p className="dim">
          → <code>{last.path}</code>
          {last.flags.length > 0 && (
            <>
              {" "}· ! redaction flags:{" "}
              {last.flags.map((f) => `${f.kind}@${f.line}`).join(", ")} — check before sending
            </>
          )}
        </p>
      )}

      {rows.length === 0 ? (
        <p className="dim">nothing exported yet — findings export from their drawer</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>subject</th>
                <th>version</th>
                <th>state</th>
                <th>flags</th>
                <th>exported</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td>
                    <span className={`badge badge-${r.kind === "engagement" ? "blue" : "amber"}`}>
                      {r.kind}
                    </span>{" "}
                    {r.title}
                  </td>
                  <td>v{r.version}</td>
                  <td className="dim">{r.state}</td>
                  <td>
                    {r.flags.length === 0 ? (
                      <span className="dim">clean</span>
                    ) : (
                      r.flags.map((f) => `${f.kind}@${f.line}`).join(", ")
                    )}
                  </td>
                  <td className="dim">{r.created_at}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
