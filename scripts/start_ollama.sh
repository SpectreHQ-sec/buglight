#!/bin/sh
# start_ollama.sh — bring up the local model server behind [tool_filter].
#
# The workbench deliberately does not manage Ollama: this script is the one
# place that knows how to make a machine ready. Idempotent — run it
# whenever; every step reports "already" instead of failing. Nothing here
# needs root: the server lives in the calling user's space, and the model
# is plain weights on disk.
#
#   OLLAMA_BIN   path to the ollama binary (default: PATH, then ~/.local/bin)
#   OLLAMA_HOST  host:port the API serves (default 127.0.0.1:11434)
#   BASE_MODEL   weights the filter model is cut from (default
#                qwen2.5-coder:14b-instruct-q6_K — code-trained discipline,
#                Q6 so kept fragments copy verbatim, ~12GB fits 16GB VRAM)
#
# usage: scripts/start_ollama.sh [model-name]      (default: toolfilter)

set -eu

HOST="${OLLAMA_HOST:-127.0.0.1:11434}"
HOST_URL="http://${HOST#http://}"
BASE_MODEL="${BASE_MODEL:-qwen2.5-coder:14b-instruct-q6_K}"
MODEL="${1:-toolfilter}"

BIN="${OLLAMA_BIN:-$(command -v ollama || true)}"
[ -n "$BIN" ] || BIN="$HOME/.local/bin/ollama"
[ -x "$BIN" ] || { echo "ollama binary not found; set OLLAMA_BIN" >&2; exit 1; }

# ---- the server ----------------------------------------------------------

if curl -sf "$HOST_URL/" >/dev/null 2>&1; then
  echo "ollama serve: already listening on $HOST"
else
  mkdir -p "$HOME/.ollama"
  # outlive this script's shell — the engine will outlive it too
  if command -v setsid >/dev/null 2>&1; then
    setsid nohup "$BIN" serve >"$HOME/.ollama/serve.log" 2>&1 &
  else
    nohup "$BIN" serve >"$HOME/.ollama/serve.log" 2>&1 &
  fi
  ready=""
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    sleep 1
    if curl -sf "$HOST_URL/" >/dev/null 2>&1; then ready=1; break; fi
  done
  [ -n "$ready" ] || {
    echo "ollama serve: not answering on $HOST — see $HOME/.ollama/serve.log" >&2
    exit 1
  }
  echo "ollama serve: started (log: $HOME/.ollama/serve.log)"
fi

# ---- the filter model ----------------------------------------------------

if "$BIN" show "$MODEL" >/dev/null 2>&1; then
  echo "model $MODEL: present"
  exit 0
fi

if ! "$BIN" show "$BASE_MODEL" >/dev/null 2>&1; then
  echo "base model $BASE_MODEL: pulling (~12GB, one time)"
  "$BIN" pull "$BASE_MODEL"
fi

echo "model $MODEL: creating from $BASE_MODEL"
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
cat >"$tmp" <<EOF
FROM $BASE_MODEL

# The filter's window: a BODY_LIMIT body (~2.5k tokens) as input and up to
# as many kept fragments as output. Ollama's 4096 default truncates the
# answer mid-JSON on the biggest bodies — exactly where the cut is worth
# the most. 8192: 12GB weights + ~1.6GB KV cache fits a 16GB card whole.
PARAMETER num_ctx 8192
EOF
"$BIN" create "$MODEL" -f "$tmp"
echo "model $MODEL: ready"
