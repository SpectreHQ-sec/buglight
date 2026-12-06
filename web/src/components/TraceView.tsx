import { useState } from "react";

/** One exchange, as the model saw it: the messages that went out, in order.
 *  The trace is the raw JSON the engine kept - this renders it readably and
 *  falls back to the raw text when it does not parse. */

interface TraceMessage {
  role?: string;
  content?: unknown;
  tool_calls?: Array<{
    function?: { name?: string; arguments?: string };
    name?: string;
    arguments?: unknown;
  }>;
}

function roleBadge(role: string): string {
  if (role === "assistant") return "badge badge-blue";
  if (role === "tool") return "badge badge-amber";
  return "badge";
}

function MessageView({ m }: { m: TraceMessage }) {
  const role = m.role ?? "?";
  const content =
    typeof m.content === "string" ? m.content : JSON.stringify(m.content, null, 2);
  return (
    <div style={{ marginBottom: 12 }}>
      <span className={roleBadge(role)}>{role}</span>
      {content && content !== "null" && (
        <blockquote className="quote">{content}</blockquote>
      )}
      {(m.tool_calls ?? []).map((t, i) => (
        <blockquote key={i} className="quote">
          {`${t.function?.name ?? t.name ?? "call"}(${
            t.function?.arguments ??
            (typeof t.arguments === "string" ? t.arguments : JSON.stringify(t.arguments ?? {}))
          })`}
        </blockquote>
      ))}
    </div>
  );
}

export default function TraceView({ trace }: { trace: string }) {
  const [raw, setRaw] = useState(false);

  let messages: TraceMessage[] | null = null;
  try {
    const parsed = JSON.parse(trace) as { messages?: TraceMessage[] };
    if (Array.isArray(parsed.messages)) messages = parsed.messages;
  } catch {
    messages = null;
  }

  return (
    <div style={{ padding: "4px 2px" }}>
      {messages && !raw ? (
        <>
          {messages.map((m, i) => (
            <MessageView key={i} m={m} />
          ))}
          <button className="link" onClick={() => setRaw(true)}>
            raw
          </button>
        </>
      ) : (
        <>
          <blockquote className="quote">{trace}</blockquote>
          {messages && (
            <button className="link" onClick={() => setRaw(false)}>
              parsed
            </button>
          )}
        </>
      )}
    </div>
  );
}
