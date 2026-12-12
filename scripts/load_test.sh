#!/usr/bin/env bash

set -euo pipefail
umask 077

JARVINN="${1:-./zig-out/bin/jarvinn}"
REPO_DIR="${2:-$(pwd)}"
CONCURRENCY="${CONCURRENCY:-50}"
QUERY="${QUERY:-discoverPaths}"

if [[ ! -x "$JARVINN" ]]; then
    echo "ERROR: jarvinn binary not found at $JARVINN" >&2
    echo "Build first: zig build -Doptimize=ReleaseFast" >&2
    exit 1
fi

if [[ ! -d "$REPO_DIR" ]]; then
    echo "ERROR: repository directory not found: $REPO_DIR" >&2
    exit 1
fi

JARVINN="$(cd "$(dirname "$JARVINN")" && pwd -P)/$(basename "$JARVINN")"
REPO_DIR="$(cd "$REPO_DIR" && pwd -P)"

TMP_DIR="$(mktemp -d)"
RESULTS_DIR="$TMP_DIR/results"
WORK_ROOT="$TMP_DIR/workspace"
mkdir -p "$RESULTS_DIR" "$WORK_ROOT"

DAEMON_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
DAEMON_HOST="127.0.0.1:${DAEMON_PORT}"
DAEMON_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
DAEMON_PID=""

cleanup() {
    if [[ -n "$DAEMON_PID" ]]; then
        HOME="$TMP_DIR" "$JARVINN" daemon stop \
            --daemon-host "$DAEMON_HOST" --daemon-key "$DAEMON_KEY" >/dev/null 2>&1 || true
        kill "$DAEMON_PID" 2>/dev/null || true
        wait "$DAEMON_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "=== jarvinn loopback daemon load test ==="
echo "Binary:      $JARVINN"
echo "Repository:  $REPO_DIR"
echo "Endpoint:    $DAEMON_HOST"
echo "Concurrency: $CONCURRENCY"
echo "Query:       $QUERY"
echo ""

HOME="$TMP_DIR" "$JARVINN" init --name loadtest --root "$WORK_ROOT" >/dev/null
HOME="$TMP_DIR" "$JARVINN" repos add target "$REPO_DIR" --workspace-id loadtest >/dev/null
HOME="$TMP_DIR" "$JARVINN" code index --repo target --workspace-id loadtest --no-daemon >/dev/null

echo "Starting daemon..."
HOME="$TMP_DIR" "$JARVINN" daemon start \
    --workspace-id loadtest \
    --port "$DAEMON_PORT" \
    --daemon-key "$DAEMON_KEY" >/dev/null 2>&1 &
DAEMON_PID=$!

READY=0
for _ in $(seq 1 40); do
    if HOME="$TMP_DIR" "$JARVINN" daemon status \
        --daemon-host "$DAEMON_HOST" --daemon-key "$DAEMON_KEY" --format json >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 0.1
done

if [[ "$READY" -ne 1 ]]; then
    echo "FAIL: daemon did not become ready on $DAEMON_HOST" >&2
    exit 1
fi

echo "Firing $CONCURRENCY concurrent search requests..."
START_NS="$(python3 -c 'import time; print(time.monotonic_ns())')"

WORKER_PIDS=()
for i in $(seq 1 "$CONCURRENCY"); do
    (
        req_start="$(python3 -c 'import time; print(time.monotonic_ns())')"
        if HOME="$TMP_DIR" "$JARVINN" code search "$QUERY" \
            --repo target \
            --workspace-id loadtest \
            --daemon-host "$DAEMON_HOST" \
            --daemon-key "$DAEMON_KEY" \
            --format json >/dev/null 2>&1; then
            status=0
        else
            status=1
        fi
        req_end="$(python3 -c 'import time; print(time.monotonic_ns())')"
        latency_ms=$(( (req_end - req_start) / 1000000 ))
        printf '%d,%d\n' "$status" "$latency_ms" > "$RESULTS_DIR/$i.result"
    ) &
    WORKER_PIDS+=("$!")
done

wait "${WORKER_PIDS[@]}"

END_NS="$(python3 -c 'import time; print(time.monotonic_ns())')"
TOTAL_MS=$(( (END_NS - START_NS) / 1000000 ))

TOTAL_OK=0
TOTAL_FAIL=0
LATENCIES=()
for f in "$RESULTS_DIR"/*.result; do
    IFS=',' read -r status latency < "$f"
    if [[ "$status" == "0" ]]; then
        TOTAL_OK=$((TOTAL_OK + 1))
    else
        TOTAL_FAIL=$((TOTAL_FAIL + 1))
    fi
    LATENCIES+=("$latency")
done

SORTED=()
while IFS= read -r latency; do
    SORTED+=("$latency")
done < <(printf '%s\n' "${LATENCIES[@]}" | sort -n)

if [[ ${#SORTED[@]} -ne $CONCURRENCY ]]; then
    echo "FAIL: expected $CONCURRENCY samples, found ${#SORTED[@]}" >&2
    exit 1
fi

P50_IDX=$(( CONCURRENCY / 2 ))
P95_IDX=$(( (CONCURRENCY * 95) / 100 ))
P99_IDX=$(( (CONCURRENCY * 99) / 100 ))
(( P95_IDX >= CONCURRENCY )) && P95_IDX=$(( CONCURRENCY - 1 ))
(( P99_IDX >= CONCURRENCY )) && P99_IDX=$(( CONCURRENCY - 1 ))

echo ""
echo "=== Results ==="
echo "Total requests:  $CONCURRENCY"
echo "Successful:      $TOTAL_OK"
echo "Failed:          $TOTAL_FAIL"
echo "Success rate:    $(( TOTAL_OK * 100 / CONCURRENCY ))%"
echo "Total time:      ${TOTAL_MS}ms"
echo ""
echo "Latency (ms):"
echo "  min:  ${SORTED[0]}"
echo "  p50:  ${SORTED[$P50_IDX]}"
echo "  p95:  ${SORTED[$P95_IDX]}"
echo "  p99:  ${SORTED[$P99_IDX]}"
echo "  max:  ${SORTED[$(( CONCURRENCY - 1 ))]}"
echo ""

echo "Stopping daemon..."
HOME="$TMP_DIR" "$JARVINN" daemon stop \
    --daemon-host "$DAEMON_HOST" --daemon-key "$DAEMON_KEY" >/dev/null 2>&1 || true
wait "$DAEMON_PID" 2>/dev/null || true
DAEMON_PID=""

if [[ "$TOTAL_FAIL" -gt 0 ]]; then
    echo "FAIL: $TOTAL_FAIL/$CONCURRENCY requests failed" >&2
    exit 1
fi

echo "PASS: load test completed ($TOTAL_OK/$CONCURRENCY succeeded)"
