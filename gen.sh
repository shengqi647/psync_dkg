#!/bin/bash
set -euo pipefail

# usage:
#   ./gen.sh 10
#   ./gen.sh 10 raw
#   ./gen.sh 10 raw5
#   ./gen.sh 10 all0
#   ./gen.sh 10 all20
#   ./gen.sh 10 /abs/path/to/raw.csv
#
# output:
#   tmpconfig/conf_N/node_0.cfg ... node_{N-1}.cfg

N="${1:-4}"
LATENCY_PROFILE="${2:-raw}"

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${PROJECT_DIR}/tmpconfig/conf_${N}"
ADDR_FILE="${OUT_DIR}/nodes.txt"
LATENCY_YAML="${OUT_DIR}/generated_latency.yaml"
LATENCY_GEN_SCRIPT="${PROJECT_DIR}/scripts/gen_latency_config.py"

resolve_raw_file() {
  case "$1" in
    raw) echo "${PROJECT_DIR}/config-files/region-latency-raw.csv" ;;
    raw5) echo "${PROJECT_DIR}/config-files/region-latency-raw5.csv" ;;
    all0) echo "${PROJECT_DIR}/config-files/region-latency-all0.csv" ;;
    all20) echo "${PROJECT_DIR}/config-files/region-latency-all20.csv" ;;
    *) echo "$1" ;;
  esac
}

RAW_FILE="$(resolve_raw_file "${LATENCY_PROFILE}")"

if [[ ! -f "${RAW_FILE}" ]]; then
  echo "Missing raw latency file: ${RAW_FILE}" >&2
  exit 1
fi

if [[ ! -f "${LATENCY_GEN_SCRIPT}" ]]; then
  echo "Missing latency generator script: ${LATENCY_GEN_SCRIPT}" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
rm -f "${OUT_DIR}"/node_*.cfg

# Generate address list (localhost ports 7001..7000+N)
START_PORT=7001
: > "${ADDR_FILE}"
for ((i=0; i<N; i++)); do
  echo "127.0.0.1:$((START_PORT + i))" >> "${ADDR_FILE}"
done

python3 "${LATENCY_GEN_SCRIPT}" \
  --raw-file "${RAW_FILE}" \
  --num-nodes "${N}" \
  --output "${LATENCY_YAML}"

CMD=(
  cargo run --package cli --bin cli -- generate
  --dir "${OUT_DIR}"
  --file "${ADDR_FILE}"
  --latency-config "${LATENCY_YAML}"
)

echo "Running: ${CMD[*]}"
"${CMD[@]}"

echo "Done."
echo "Raw latency file: ${RAW_FILE}"
echo "Generated latency yaml: ${LATENCY_YAML}"
echo "Addr file: ${ADDR_FILE}"
echo "Output dir: ${OUT_DIR}"
ls -1 "${OUT_DIR}"
