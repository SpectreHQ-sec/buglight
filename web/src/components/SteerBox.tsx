import { useState } from "react";
import { api } from "../api";

/** The operator's voice: hints steer running work, goals define success.
 *  Both land in the store through the same dispatch the agents use. */
export default function SteerBox({
  project,
  onChanged,
}: {
  project: string;
  onChanged?: () => void;
}) {
  const [hint, setHint] = useState("");
  const [goal, setGoal] = useState("");
  const [error, setError] = useState<string | null>(null);

  const submit = async (kind: "hint" | "goal") => {
    const text = kind === "hint" ? hint : goal;
    if (!text.trim()) return;
    setError(null);
    try {
      if (kind === "hint") {
        await api.hintAdd(project, text.trim(), "operator: from the UI");
        setHint("");
      } else {
        await api.goalAdd(project, text.trim());
        setGoal("");
      }
      onChanged?.();
    } catch (e) {
      setError(String(e));
    }
  };

  return (
    <div className="card">
      <div className="card-row" style={{ marginBottom: 8 }}>
        <span className="dim">steer the hunt - hints go to workers, goals to the planner</span>
      </div>
      <div className="filters" style={{ marginBottom: 8 }}>
        <input
          className="grow"
          placeholder="hint: look at the basket endpoint for cross-user access…"
          value={hint}
          onChange={(e) => setHint(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && submit("hint")}
        />
        <button className="button" onClick={() => submit("hint")}>
          send hint
        </button>
      </div>
      <div className="filters" style={{ marginBottom: 0 }}>
        <input
          className="grow"
          placeholder="goal: demonstrate IDOR on order history…"
          value={goal}
          onChange={(e) => setGoal(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && submit("goal")}
        />
        <button className="button" onClick={() => submit("goal")}>
          add goal
        </button>
      </div>
      {error && <div className="dim" style={{ color: "var(--red)", marginTop: 6 }}>{error}</div>}
    </div>
  );
}
