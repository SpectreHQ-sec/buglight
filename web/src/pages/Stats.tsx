import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { api, type LlmStats } from "../api";

/** Human-friendly token count: 894703 -> "895k". */
function fmt(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 10_000) return `${Math.round(n / 1000)}k`;
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}

/** One horizontal bar row: label, bar against the row max, value at the end. */
function Bar({
  label,
  value,
  max,
  display,
  tone = "blue",
}: {
  label: string;
  value: number;
  max: number;
  display: string;
  tone?: string;
}) {
  const pct = max > 0 ? Math.min(100, (value / max) * 100) : 0;
  return (
    <div className="bar-row">
      <span className="bar-label">{label}</span>
      <span className="bar-track">
        <span className={`bar-fill bar-fill-${tone}`} style={{ width: `${pct}%` }} />
      </span>
      <span className="bar-value">{display}</span>
    </div>
  );
}

const ANATOMY_TONES: Record<string, string> = {
  system: "amber",
  user: "blue",
  assistant: "violet",
  tool: "red",
  schemas: "gray",
};

const ANATOMY_LABELS: Record<string, string> = {
  system: "system prompt",
  user: "task + situation",
  assistant: "model's own turns",
  tool: "tool results",
  schemas: "tool schemas",
};

/**
 * The spend board: what the tokens cost, where the prompt weight lives, and
 * what came back per token. This is the instrument panel for the token
 * reduction work - every chart answers one optimization question.
 */
export default function Stats() {
  const { project } = useParams();
  const [stats, setStats] = useState<LlmStats | null>(null);

  useEffect(() => {
    if (!project) return;
    const load = () => api.llmStats(project).then(setStats).catch(console.error);
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, [project]);

  if (!stats) return <div className="empty">no model calls recorded yet</div>;

  const { totals, actors, anatomy, tools, growth, yield: y } = stats;
  const maxActor = Math.max(1, ...actors.map((a) => a.prompt_tokens));
  const anatomyEntries = Object.entries(anatomy).filter(([, v]) => v > 0);
  const maxAnatomy = Math.max(1, ...anatomyEntries.map(([, v]) => v));
  const maxTool = Math.max(1, ...tools.map((t) => t.result_chars));
  const cacheShare =
    totals.prompt_tokens > 0
      ? Math.round((totals.cached_tokens / totals.prompt_tokens) * 100)
      : 0;

  return (
    <div className="stats-page">
      <section>
        <h2>totals</h2>
        <div className="kpi-row">
          <div className="kpi">
            <span className="kpi-num">{totals.calls}</span>
            <span className="kpi-cap">model calls</span>
          </div>
          <div className="kpi">
            <span className="kpi-num">{fmt(totals.prompt_tokens)}</span>
            <span className="kpi-cap">prompt tokens</span>
          </div>
          <div className="kpi">
            <span className="kpi-num">{fmt(totals.completion_tokens)}</span>
            <span className="kpi-cap">completion tokens</span>
          </div>
          <div className="kpi">
            <span className="kpi-num">{cacheShare}%</span>
            <span className="kpi-cap">
              cache hits ({fmt(totals.cached_tokens)})
            </span>
          </div>
          <div className="kpi">
            <span className="kpi-num">{(totals.latency_ms_avg / 1000).toFixed(1)}s</span>
            <span className="kpi-cap">avg latency</span>
          </div>
          <div className="kpi">
            <span className="kpi-num">
              {totals.errors}
              {totals.traced < totals.calls && totals.traced > 0
                ? ` / ${totals.traced} traced`
                : totals.traced === 0 && totals.calls > 0
                  ? " (metering only)"
                  : ""}
            </span>
            <span className="kpi-cap">errors</span>
          </div>
        </div>
      </section>

      <section>
        <h2>spend per actor</h2>
        {actors.map((a) => (
          <Bar
            key={a.actor}
            label={a.actor}
            value={a.prompt_tokens}
            max={maxActor}
            display={`${fmt(a.prompt_tokens)} tok · ${a.calls} calls · ${(
              a.latency_ms_avg / 1000
            ).toFixed(1)}s`}
          />
        ))}
      </section>

      <section>
        <h2>where the prompt weight lives</h2>
        {anatomyEntries.length === 0 ? (
          <div className="empty">
            no traces kept - start a tour with llm trace to see the anatomy
          </div>
        ) : (
          <>
            {anatomyEntries.map(([key, chars]) => (
              <Bar
                key={key}
                label={ANATOMY_LABELS[key] ?? key}
                value={chars}
                max={maxAnatomy}
                display={`${fmt(chars)} chars ≈ ${fmt(
                  Math.round(chars / stats.chars_per_token),
                )} tok`}
                tone={ANATOMY_TONES[key] ?? "blue"}
              />
            ))}
            <p className="hint">
              chars measured from the traces; tool schemas are counted from
              the tool list each role is sent - they ride in every call.
              token estimate calibrated at {stats.chars_per_token} chars/tok
              on this project's own calls.
            </p>
          </>
        )}
      </section>

      <section>
        <h2>tool results by size</h2>
        {tools.length === 0 ? (
          <div className="empty">no traced tool calls yet</div>
        ) : (
          tools.map((t) => (
            <Bar
              key={t.name}
              label={t.name}
              value={t.result_chars}
              max={maxTool}
              display={`${fmt(t.result_chars)} chars · ×${t.calls}`}
              tone="red"
            />
          ))
        )}
      </section>

      <section>
        <h2>prompt growth per intent</h2>
        {growth.length === 0 ? (
          <div className="empty">no calls yet</div>
        ) : (
          <>
            {growth.map((g) => (
              <Bar
                key={`${g.actor}-${g.intent_id}`}
                label={`#${g.intent_id ?? "?"} ${g.actor}`}
                value={g.last_prompt_tokens}
                max={Math.max(1, ...growth.map((x) => x.last_prompt_tokens))}
                display={`turns ${g.turns} · first ${fmt(
                  g.first_prompt_tokens ?? 0,
                )} → last ${fmt(g.last_prompt_tokens)} tok`}
                tone={
                  g.last_prompt_tokens > 2 * (g.first_prompt_tokens ?? 1)
                    ? "red"
                    : "green"
                }
              />
            ))}
            <p className="hint">
              red = the prompt more than doubled inside the intent - history
              growing faster than work.
            </p>
          </>
        )}
      </section>

      <section>
        <h2>what the spend bought</h2>
        <div className="kpi-row">
          <div className="kpi">
            <span className="kpi-num">{y.findings_facts}</span>
            <span className="kpi-cap">findings + facts</span>
          </div>
          <div className="kpi">
            <span className="kpi-num">{y.coverage}</span>
            <span className="kpi-cap">coverage rows</span>
          </div>
          <div className="kpi">
            <span className="kpi-num">
              {y.tokens_per_record === null ? "-" : fmt(y.tokens_per_record)}
            </span>
            <span className="kpi-cap">tokens per record</span>
          </div>
        </div>
      </section>
    </div>
  );
}
