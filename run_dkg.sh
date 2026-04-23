#!/bin/bash
#set -euo pipefail

# Usage:
#   ./run_dkg.sh 10
#   ./run_dkg.sh 10 async
#   ./run_dkg.sh 10 async raw
#   ./run_dkg.sh 10 async raw5
#   ./run_dkg.sh 10 async all0
#   ./run_dkg.sh 10 async all20
N=${1:-4}
CONSENSUS=${2:-async}
LATENCY_PROFILE=${3:-raw}

# External names map to the existing CLI consensus values.
case "${CONSENSUS,,}" in
  async|acs) CONSENSUS="acs" ;;
  psync|hotstuff|hs) CONSENSUS="hotstuff" ;;
  *)
    echo "Unknown consensus mode: '$CONSENSUS' (use: async | psync)" >&2
    exit 1
    ;;
esac

# Kill all existing cli_node* tmux sessions first
tmux ls 2>/dev/null | grep '^cli_node' | cut -d: -f1 | xargs -r -I {} tmux kill-session -t {}

# Kill processes using ports 7001..(7000+N)
START_PORT=7001
END_PORT=$((START_PORT + N - 1))
PORT_LIST=$(seq -s, $START_PORT $END_PORT)
lsof -ti tcp:$PORT_LIST | xargs -r kill -9 || true

# Regenerate cfg files for the local node count and latency profile first
./gen.sh "$N" "$LATENCY_PROFILE"

# By default the local run uses latency embedded in cfg; export MANUAL_LAT_MS to add extra global latency
ENV_PREFIX=""
if [[ -n "${MANUAL_LAT_MS:-}" ]]; then
  ENV_PREFIX="${ENV_PREFIX}MANUAL_LAT_MS=${MANUAL_LAT_MS} "
fi
if [[ -n "${LATENCY_TRACE:-}" ]]; then
  ENV_PREFIX="${ENV_PREFIX}LATENCY_TRACE=${LATENCY_TRACE} "
fi
if [[ -n "${THRESHOLD_ONLY_VSS_SENDERS:-}" ]]; then
  ENV_PREFIX="${ENV_PREFIX}THRESHOLD_ONLY_VSS_SENDERS=${THRESHOLD_ONLY_VSS_SENDERS} "
fi
CMD="${ENV_PREFIX}cargo run --package cli --bin cli -- run -s partial -a low-bls -d 2 -p 1024 -w 10 --consensus ${CONSENSUS}"

# Start nodes
for ((i=0; i<N; i++)); do
  SESSION="cli_node$i"
  tmux new-session -d -s "$SESSION" \
    "bash -lc '$CMD -c ./tmpconfig/conf_$N/node_$i.cfg; exec bash'"
done

echo "Started $N nodes (consensus=${CONSENSUS}, latency_profile=${LATENCY_PROFILE})"
if [[ -n "${MANUAL_LAT_MS:-}" ]]; then
  echo "Extra MANUAL_LAT_MS=${MANUAL_LAT_MS}"
fi
if [[ -n "${LATENCY_TRACE:-}" ]]; then
  echo "LATENCY_TRACE=${LATENCY_TRACE}"
fi
if [[ -n "${THRESHOLD_ONLY_VSS_SENDERS:-}" ]]; then
  echo "THRESHOLD_ONLY_VSS_SENDERS=${THRESHOLD_ONLY_VSS_SENDERS}"
fi
echo "Attach node0: tmux attach -t cli_node0"
