import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { ChevronDown, ChevronRight } from "lucide-react";
import { api, type TrafficDetail, type TrafficRow } from "../api";

/** The recorded exchanges - the raw material every claim rests on. */
export default function Traffic() {
  const { project } = useParams();
  const [rows, setRows] = useState<TrafficRow[]>([]);
  const [url, setUrl] = useState("");
  const [host, setHost] = useState("");
  const [limit, setLimit] = useState(50);
  const [openId, setOpenId] = useState<number | null>(null);
  const [detail, setDetail] = useState<Record<number, TrafficDetail | null>>({});

  useEffect(() => {
    if (!project) return;
    api.traffic(project, url, host, limit).then(setRows).catch(console.error);
  }, [project, url, host, limit]);

  const toggle = (r: TrafficRow) => {
    if (openId === r.id) {
      setOpenId(null);
      return;
    }
    setOpenId(r.id);
    if (!(r.id in detail) && project) {
      api
        .trafficOne(project, r.id)
        .then((d) => setDetail((s) => ({ ...s, [r.id]: d })))
        .catch(() => setDetail((s) => ({ ...s, [r.id]: null })));
    }
  };

  return (
    <>
      <header className="page-head">
        <h1>Traffic</h1>
        <span className="dim">{rows.length} exchanges</span>
      </header>

      <div className="filters">
        <input
          className="grow"
          placeholder="url contains…"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
        />
        <input
          placeholder="host"
          value={host}
          onChange={(e) => setHost(e.target.value)}
        />
        <select value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
          {[20, 50, 100, 200].map((n) => (
            <option key={n} value={n}>
              last {n}
            </option>
          ))}
        </select>
      </div>

      {rows.length === 0 ? (
        <div className="hollow">nothing captured yet</div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th></th>
                <th>method</th>
                <th>url</th>
                <th>status</th>
                <th>actor</th>
                <th className="num">size</th>
                <th className="num">time</th>
                <th>captured</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <Row
                  key={r.id}
                  r={r}
                  open={openId === r.id}
                  detail={detail[r.id]}
                  onToggle={() => toggle(r)}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function Row({
  r,
  open,
  detail,
  onToggle,
}: {
  r: TrafficRow;
  open: boolean;
  detail: TrafficDetail | null | undefined;
  onToggle: () => void;
}) {
  return (
    <>
      <tr className="clickable" onClick={onToggle}>
        <td className="dim">
          {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
        </td>
        <td><span className="badge badge-blue">{r.method}</span></td>
        <td>
          <code>{r.url}</code>
          {r.intent_id && <span className="dim"> · intent #{r.intent_id}</span>}
        </td>
        <td>
          <span className={`badge badge-${r.status && r.status < 300 ? "green" : r.status && r.status < 500 ? "amber" : "red"}`}>
            {r.status ?? "-"}
          </span>
        </td>
        <td className="dim">{r.actor}</td>
        <td className="dim num">{r.resp_len ?? "-"}</td>
        <td className="dim num">{r.duration_ms != null ? `${r.duration_ms} ms` : "-"}</td>
        <td className="dim">{r.created_at}</td>
      </tr>
      {open && (
        <tr className="exchange-row">
          <td colSpan={8}>
            {detail === undefined && <p className="dim">loading…</p>}
            {detail === null && (
              <p className="dim">full exchange unavailable on this server</p>
            )}
            {detail && <Exchange d={detail} />}
          </td>
        </tr>
      )}
    </>
  );
}

function Exchange({ d }: { d: TrafficDetail }) {
  return (
    <div className="exchange">
      <div>
        <p className="dim">request</p>
        <blockquote className="quote">{`${d.method} ${d.url}`}</blockquote>
        <p className="dim">headers</p>
        <blockquote className="quote">
          {JSON.stringify(d.req_headers, null, 2)}
        </blockquote>
        {d.req_body && (
          <>
            <p className="dim">body {d.req_truncated && "(truncated)"}</p>
            <blockquote className="quote">{d.req_body}</blockquote>
          </>
        )}
      </div>
      <div>
        <p className="dim">response {d.status ?? ""}</p>
        <p className="dim">headers</p>
        <blockquote className="quote">
          {JSON.stringify(d.resp_headers, null, 2)}
        </blockquote>
        {d.resp_body && (
          <>
            <p className="dim">body {d.resp_truncated && "(truncated)"}</p>
            <blockquote className="quote">{d.resp_body}</blockquote>
          </>
        )}
      </div>
    </div>
  );
}
