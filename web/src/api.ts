// Types mirror buglight/queries.py exactly - one contract, three faces.
// Anything returned here is what the MCP tools return.

export interface Project {
  name: string;
  path: string;
}

export interface NodeSummary {
  id: number;
  state: string;
  text: string;
  created_at?: string;
  priority?: number;
  owner?: string | null;
  heartbeat_at?: string | null;
}

export interface Goal {
  id: number;
  state: string;
  text: string;
  todos: string[];
  updated_at: string;
}

export interface Hint {
  id: number;
  state: string;
  text: string;
  context: string;
  created_at: string;
}

export interface FindingSummary {
  id: number;
  title: string | null;
  class: string | null;
  severity: string | null;
  cvss_score: number | null;
  proof_basis: string | null;
  verification: string;
  verification_level: number | null;
  composite: boolean;
  chain: number[];
  state: string;
  triage: string;
  created_at: string;
}

export interface Overview {
  project: string;
  counts: {
    assets: Record<string, number>;
    intents: Record<string, number>;
    findings: Record<string, number>;
    facts: number;
    coverage: Record<string, number>;
    traffic: number;
  };
  goals: Goal[];
  hints: Hint[];
  frontier: NodeSummary[];
  running: NodeSummary[];
  open_hypotheses: (NodeSummary & { hypothesis?: string })[];
  findings: FindingSummary[];
  recent_activity: ActivityRow[];
}

export interface ActivityRow {
  id: number;
  run_id: number | null;
  node_id: number | null;
  actor: string;
  kind: string;
  summary: string;
  created_at: string;
}

export interface LlmCall {
  id: number;
  run_id: number | null;
  actor: string;
  intent_id: number | null;
  model: string;
  latency_ms: number | null;
  prompt_tokens: number;
  completion_tokens: number;
  cached_tokens: number;
  status: string;
  error: string | null;
  trace: string | null;
  created_at: string;
}

export interface LlmStats {
  totals: {
    calls: number;
    prompt_tokens: number;
    completion_tokens: number;
    cached_tokens: number;
    errors: number;
    traced: number;
    latency_ms_avg: number;
  };
  chars_per_token: number;
  actors: {
    actor: string;
    calls: number;
    prompt_tokens: number;
    completion_tokens: number;
    cached_tokens: number;
    latency_ms_avg: number;
  }[];
  anatomy: Record<string, number>;
  tools: { name: string; calls: number; result_chars: number }[];
  growth: {
    actor: string;
    intent_id: number | null;
    turns: number;
    first_prompt_tokens: number | null;
    last_prompt_tokens: number;
  }[];
  yield: {
    findings_facts: number;
    coverage: number;
    tokens_per_record: number | null;
  };
}

export interface Asset {
  id: number;
  type: string;
  key: string;
  parent_id: number | null;
  data: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export interface CoverageRow {
  id: number;
  surface: string;
  risk_area: string;
  outcome: string;
  evidence: string | null;
  reason: string | null;
  intent_id: number | null;
  created_at: string;
  exhausted: boolean;
  discovery: { artifact?: string[]; [k: string]: unknown } | null;
}

export interface TrafficRow {
  id: number;
  asset_id: number | null;
  intent_id: number | null;
  actor: string;
  method: string;
  url: string;
  host: string;
  status: number | null;
  resp_len: number | null;
  mime: string | null;
  duration_ms: number | null;
  created_at: string;
}

export interface TrafficDetail extends TrafficRow {
  req_headers: Record<string, string>;
  resp_headers: Record<string, string>;
  req_body: string;
  resp_body: string;
  req_truncated: boolean;
  resp_truncated: boolean;
}

export interface FactRow {
  id: number;
  summary: string;
  detail: string;
  source: string;
  confidence: string;
  intent_id: number | null;
  created_at: string;
}

export interface GraphNode {
  key: string;
  id: number;
  kind: string;
  state: string;
  label: string;
}

export interface GraphEdge {
  src: string;
  dst: string;
  rel: string;
}

export interface GraphMap {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface NodeDetail {
  id: number;
  kind: string;
  state: string;
  payload: Record<string, unknown>;
  priority: number;
  owner: string | null;
  blocked_reason: string | null;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
  parents: { rel: string; id: number; kind: string; state: string; text: string }[];
  yields: { rel: string; id: number; kind: string; state: string; text: string }[];
  assets: { id: number; type: string; key: string }[];
  evidence: { id: number; kind: string; ref: string | null; quote: string | null; created_at: string }[];
  coverage: { id: number; surface: string; risk_area: string; outcome: string; evidence: string | null; reason: string | null }[];
  retests: { id: number; state: string; summary: string | null; evidence: string | null; verification_level: number | null; created_by: string; created_at: string; verdict_set_at: string | null }[];
}

export interface ReportRow {
  id: number;
  node_id: number | null;
  version: number;
  state: string;
  flags: { kind: string; line: number }[];
  created_at: string;
  kind: string;
  title: string;
}

/** The engine dial, saved per project in config/run.toml. */
export interface RunSettings {
  planner: string;
  worker: string;
  tool_filter: string;
  tool_filter_min_chars: number;
  workers: number;
  noise: string;
  budget_tokens: number;
  turns: number;
  intent_seconds: number;
  patrol_seconds: number;
  llm_trace: boolean;
}

export interface RunConfig {
  settings: RunSettings;
  llm_profiles: string[];
  noise_profiles: string[];
  config_error: string | null;
}

/** One rule of the consent (config/scope.toml): what may or may not be
 *  touched. Exclusions win; no match is denied by default. */
export interface ScopeRule {
  kind: string;
  value: string;
  in_scope: boolean;
  note: string;
}

/** The project's own config.toml: what this engagement may use. The roster
 *  carries nicks only - a credential never leaves the global file. */
export interface ProjectConfig {
  identities: string[];
  mailboxes: string[];
  oast: string[];
  egress_headers: Record<string, string>;
  proxy: string;
  roster: { identities: string[]; mailboxes: string[]; oast: string[]; proxies: string[] };
}

export interface EngineStatus {
  running: boolean;
  run: {
    id: number;
    agent: string;
    objective: string;
    state: string;
    budget_tokens: number | null;
    spent_tokens: number;
    spent_turns: number;
    started_at: string;
    ended_at: string | null;
  } | null;
  spent_tokens: number | null;
}

async function get<T>(url: string): Promise<T> {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${r.status} ${r.statusText}: ${url}`);
  return r.json() as Promise<T>;
}

async function send<T>(method: string, url: string, body?: unknown): Promise<T> {
  const r = await fetch(url, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!r.ok) {
    let detail = `${r.status} ${r.statusText}`;
    try {
      detail = (await r.json()).detail ?? detail;
    } catch {
      /* keep the status line */
    }
    throw new Error(detail);
  }
  return r.json() as Promise<T>;
}

export const api = {
  projects: () => get<Project[]>("/api/projects"),
  overview: (p: string) => get<Overview>(`/api/projects/${p}/overview`),
  node: (p: string, id: number) => get<NodeDetail>(`/api/projects/${p}/nodes/${id}`),
  findings: (p: string, state = "") =>
    get<FindingSummary[]>(`/api/projects/${p}/findings?state=${state}`),
  assets: (p: string, type = "") =>
    get<Asset[]>(`/api/projects/${p}/assets?type=${type}`),
  coverage: (p: string, surface = "") =>
    get<CoverageRow[]>(`/api/projects/${p}/coverage?surface=${surface}`),
  traffic: (p: string, url = "", host = "", limit = 50) =>
    get<TrafficRow[]>(`/api/projects/${p}/traffic?url=${url}&host=${host}&limit=${limit}`),
  trafficOne: (p: string, id: number) =>
    get<TrafficDetail>(`/api/projects/${p}/traffic/${id}`),
  facts: (p: string, q = "", limit = 50) =>
    get<FactRow[]>(`/api/projects/${p}/facts?q=${q}&limit=${limit}`),
  graph: (p: string) => get<GraphMap>(`/api/projects/${p}/graph`),
  activity: (p: string, limit = 50) =>
    get<ActivityRow[]>(`/api/projects/${p}/activity?limit=${limit}`),
  llmCalls: (p: string, limit = 50) =>
    get<LlmCall[]>(`/api/projects/${p}/llm-calls?limit=${limit}`),
  llmStats: (p: string) => get<LlmStats>(`/api/projects/${p}/llm-stats`),
  scopeCheck: (p: string, target: string) =>
    get<{ target: string; in_scope: boolean; reason: string }>(
      `/api/projects/${p}/scope/check?target=${encodeURIComponent(target)}`,
    ),

  // ---- human writes: same dispatch as the agents, role operator ----
  hintAdd: (p: string, text: string, context = "") =>
    send<{ id: number }>("POST", `/api/projects/${p}/hints`, { text, context }),
  hintClose: (p: string, hintId: number, state: string) =>
    send<{ id: number }>("POST", `/api/projects/${p}/hints/${hintId}/close`, {
      state,
    }),
  goalAdd: (p: string, text: string, todos: string[] = []) =>
    send<{ id: number }>("POST", `/api/projects/${p}/goals`, { text, todos }),
  goalClose: (p: string, goalId: number, state: string, proof = "") =>
    send<{ id: number }>("POST", `/api/projects/${p}/goals/${goalId}/close`, {
      state,
      proof,
    }),
  scopeGet: (p: string) => get<{ rules: ScopeRule[] }>(`/api/projects/${p}/scope`),
  scopePut: (p: string, rules: ScopeRule[]) =>
    send<{ ok: boolean }>("PUT", `/api/projects/${p}/scope`, { rules }),
  configGet: (p: string) => get<ProjectConfig>(`/api/projects/${p}/config`),
  configSave: (p: string, body: Omit<ProjectConfig, "roster">) =>
    send<{ ok: boolean }>("PUT", `/api/projects/${p}/config`, body),

  // ---- reports: generated views, exported submissions ----
  reportPreview: (p: string, findingId: number) =>
    get<{ body: string; flags: { kind: string; line: number }[] }>(
      `/api/projects/${p}/findings/${findingId}/report`),
  reportExport: (p: string, findingId: number) =>
    send<{ id: number; version: number; path: string; flags: { kind: string; line: number }[] }>(
      "POST", `/api/projects/${p}/findings/${findingId}/report/export`, {}),
  triage: (p: string, findingId: number, triage: string, reason = "") =>
    send<{ id: number; triage: string }>(
      "POST", `/api/projects/${p}/findings/${findingId}/triage`, { triage, reason }),
  reports: (p: string) =>
    get<ReportRow[]>(`/api/projects/${p}/reports`),
  engagementPreview: (p: string) =>
    get<{ body: string; flags: { kind: string; line: number }[] }>(
      `/api/projects/${p}/report/engagement`),
  engagementExport: (p: string) =>
    send<{ id: number; version: number; path: string; flags: { kind: string; line: number }[] }>(
      "POST", `/api/projects/${p}/report/engagement/export`, {}),

  // ---- retests: the machine axis moves on checked proof ----
  retestStart: (p: string, findingId: number) =>
    send<{ id: number }>("POST", `/api/projects/${p}/findings/${findingId}/retest`, {}),
  retestVerdict: (
    p: string,
    retestId: number,
    body: { verdict: string; summary: string; evidence: string; verification_level?: number },
  ) =>
    send<{ id: number }>("POST", `/api/projects/${p}/retests/${retestId}/verdict`, body),

  // ---- engine control ----
  engineStatus: (p: string) => get<EngineStatus>(`/api/projects/${p}/engine`),
  engineStart: (p: string, opts: Partial<RunSettings> = {}) =>
    send<{ run_id: number }>("POST", `/api/projects/${p}/engine/start`, opts),
  runConfig: (p: string) => get<RunConfig>(`/api/projects/${p}/run-config`),
  runConfigSave: (p: string, s: Partial<RunSettings>) =>
    send<{ settings: RunSettings }>("PUT", `/api/projects/${p}/run-config`, s),
  engineStop: (p: string, state = "stopped") =>
    send<{ ok: boolean }>("POST", `/api/projects/${p}/engine/stop?state=${state}`),
};

/** SSE tail of the activity log. Returns a close function. */
export function subscribeActivity(
  project: string,
  onRow: (row: ActivityRow) => void,
  onError?: () => void,
  after = 0,
): () => void {
  const q = after > 0 ? `?after=${after}` : "";
  const es = new EventSource(`/api/projects/${project}/events${q}`);
  es.onmessage = (e) => {
    try {
      onRow(JSON.parse(e.data) as ActivityRow);
    } catch {
      /* skip malformed frames */
    }
  };
  es.onerror = () => onError?.();
  return () => es.close();
}
