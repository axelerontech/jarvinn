#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

BINARY=""
MODELS="haiku,sonnet"
FORMATS="text,json"
SEEDS=1
OUTPUT_DIR=""
WORKING_DIR=""
ISSUE_ID=""
GROUND_TRUTH=""

usage() {
    local status="${1:-0}"
    cat <<'USAGE'
Usage: benchmark-investigation.sh [OPTIONS]

Options:
  --binary PATH       Path to jarvinn binary (required)
  --working-dir PATH  Repository to investigate (required)
  --issue-id ID       Positive work-item ID to investigate (required)
  --ground-truth PATH Optional user-supplied evaluation data (outside the repo)
  --models LIST       Comma-separated model names (default: haiku,sonnet)
  --formats LIST      Comma-separated format names (default: text,json)
  --seeds N           Number of runs per combination (default: 1)
  --output-dir PATH   Output directory (default: a new private temporary directory)
  -h, --help          Show this help message
USAGE
    exit "$status"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary|--working-dir|--issue-id|--ground-truth|--models|--formats|--seeds|--output-dir)
            if [[ $# -lt 2 || -z "$2" || "$2" == --* ]]; then
                echo "Error: $1 requires a value" >&2
                exit 1
            fi
            ;;
    esac
    case "$1" in
        --binary)
            BINARY="$2"
            shift 2
            ;;
        --working-dir)
            WORKING_DIR="$2"
            shift 2
            ;;
        --issue-id)
            ISSUE_ID="$2"
            shift 2
            ;;
        --ground-truth)
            GROUND_TRUTH="$2"
            shift 2
            ;;
        --models)
            MODELS="$2"
            shift 2
            ;;
        --formats)
            FORMATS="$2"
            shift 2
            ;;
        --seeds)
            SEEDS="$2"
            shift 2
            ;;
        --output-dir)
            OUTPUT_DIR="$2"
            shift 2
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "Error: unknown option '$1'" >&2
            usage 1
            ;;
    esac
done

if [[ -z "$BINARY" ]]; then
    echo "Error: --binary is required" >&2
    usage 1
fi

if [[ -z "$WORKING_DIR" || ! -d "$WORKING_DIR" ]]; then
    echo "Error: --working-dir must select an existing repository directory" >&2
    exit 1
fi
if ! [[ "$ISSUE_ID" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: --issue-id must be a positive integer" >&2
    exit 1
fi

if [[ ! -x "$BINARY" ]]; then
    if [[ -x "$PROJECT_ROOT/$BINARY" ]]; then
        BINARY="$PROJECT_ROOT/$BINARY"
    else
        echo "Error: binary not found or not executable: $BINARY" >&2
        exit 1
    fi
fi

WORKING_DIR="$(cd "$WORKING_DIR" && pwd -P)"
BINARY="$(cd "$(dirname "$BINARY")" && pwd -P)/$(basename "$BINARY")"

if ! [[ "$SEEDS" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: --seeds must be a positive integer, got '$SEEDS'" >&2
    exit 1
fi

if [[ -n "$GROUND_TRUTH" && ( ! -f "$GROUND_TRUTH" || ! -r "$GROUND_TRUTH" ) ]]; then
    echo "Error: --ground-truth must select a readable file" >&2
    exit 1
fi

umask 077
if [[ -z "$OUTPUT_DIR" ]]; then
    OUTPUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/jarvinn-investigation-benchmarks.XXXXXX")"
else
    mkdir -p "$OUTPUT_DIR"
fi

DATE="$(date +%Y-%m-%d)"

resolve_model() {
    local short="$1"
    case "$short" in
        haiku)   echo "claude-haiku-4-5-20251001" ;;
        sonnet)  echo "claude-sonnet-4-6" ;;
        opus)    echo "claude-opus-4-6" ;;
        *)       echo "$short" ;;  # pass through full model names
    esac
}

build_prompt() {
    local binary_path="$1"
    local format="$2"
    local invocation
    printf -v invocation 'cd %q && %q' "$WORKING_DIR" "$binary_path"

    cat <<PROMPT
Analyze issue $ISSUE_ID in the explicitly selected repository. Use the work-item context to investigate the reported regression.

Working directory: $WORKING_DIR
Jarvinn: $binary_path

Use ONLY jarvinn commands via Bash. No grep, find, cat, or git. Do NOT edit any files — only analyze and report your findings. Always use \`--format $format\` for all jarvinn commands.

Start with \`$invocation tickets info $ISSUE_ID --format $format\` to get full context, then inspect related files with \`code search\` and \`code read-file\`.

Always prefix: \`$invocation <command>\`

Find the root cause, identify ALL files that need changes, and propose exact fixes. Do NOT use Edit or Write tools — report your analysis as text only.
PROMPT
}

TOTAL_RUNS=0
COMPLETED_RUNS=0
FAILED_RUNS=0

IFS=',' read -ra MODEL_ARRAY <<< "$MODELS"
IFS=',' read -ra FORMAT_ARRAY <<< "$FORMATS"

echo "============================================"
echo "Benchmark Runner — Issue $ISSUE_ID"
echo "============================================"
echo "Binary:     $BINARY"
echo "Models:     ${MODEL_ARRAY[*]}"
echo "Formats:    ${FORMAT_ARRAY[*]}"
echo "Seeds:      $SEEDS"
echo "Output dir: $OUTPUT_DIR"
echo "Date:       $DATE"
echo "============================================"
echo ""

for model in "${MODEL_ARRAY[@]}"; do
    full_model="$(resolve_model "$model")"
    for format in "${FORMAT_ARRAY[@]}"; do
        for seed in $(seq 1 "$SEEDS"); do
            TOTAL_RUNS=$((TOTAL_RUNS + 1))
            output_file="$OUTPUT_DIR/${DATE}-${model}-${format}-seed${seed}.txt"

            echo "Running: model=$model format=$format seed=$seed..."
            echo "  Full model: $full_model"
            echo "  Output: $output_file"

            prompt="$(build_prompt "$BINARY" "$format")"

            if claude --model "$full_model" \
                      --print \
                      --output-format text \
                      --max-turns 50 \
                      -p "$prompt" \
                      > "$output_file" 2>&1; then
                COMPLETED_RUNS=$((COMPLETED_RUNS + 1))
                echo "  Done. Output saved."
            else
                status=$?
                FAILED_RUNS=$((FAILED_RUNS + 1))
                echo "  FAILED (exit code $status). Partial output saved."
            fi
            echo ""
        done
    done
done

echo "============================================"
echo "Benchmark Complete"
echo "  Total:     $TOTAL_RUNS"
echo "  Completed: $COMPLETED_RUNS"
echo "  Failed:    $FAILED_RUNS"
echo "============================================"
echo ""

SCORING_SCRIPT="$SCRIPT_DIR/benchmark-scoring.py"
# Ground truth is supplied explicitly; no customer-specific evaluation data is bundled.

if [[ -n "$GROUND_TRUTH" ]]; then
    if ! command -v python3 &>/dev/null; then
        echo "Error: scoring requires python3" >&2
        exit 1
    fi
    echo "Running scoring..."
    python3 "$SCORING_SCRIPT" \
        --ground-truth "$GROUND_TRUTH" \
        --output-dir "$OUTPUT_DIR" \
        --date "$DATE"
fi

if (( FAILED_RUNS > 0 )); then
    exit 1
fi
