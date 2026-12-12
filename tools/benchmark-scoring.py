#!/usr/bin/env python3
"""
benchmark-scoring.py — Scores benchmark outputs against ground truth.

Reads ground-truth JSON, scans output files, and produces a markdown
comparison table with per-file coverage and quality indicators.

Usage:
    python3 tools/benchmark-scoring.py --ground-truth /tmp/benchmark-expected.json --output-dir /tmp/benchmark-runs
    python3 tools/benchmark-scoring.py --ground-truth /tmp/benchmark-expected.json --output-dir /tmp/benchmark-runs --date 2026-04-05
"""

import argparse
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path


def load_ground_truth(path: str) -> dict:
    """Load and validate the ground truth JSON file."""
    with open(path, "r") as f:
        data = json.load(f)

    assert "issue" in data, "Ground truth must have 'issue' field"
    assert "files" in data, "Ground truth must have 'files' field"
    assert isinstance(data["files"], list), "'files' must be a list"
    assert len(data["files"]) > 0, "'files' must not be empty"
    assert "quality_indicators" in data, "Ground truth must have 'quality_indicators' field"

    return data


def parse_output_filename(filename: str) -> dict | None:
    """Parse a benchmark output filename into its components.

    Expected format: {date}-{model}-{format}-seed{N}.txt
    Example: 2026-04-05-haiku-text-seed1.txt
    """
    pattern = r"^(\d{4}-\d{2}-\d{2})-(.+?)-(.+?)-seed(\d+)\.txt$"
    match = re.match(pattern, filename)
    if not match:
        return None

    return {
        "date": match.group(1),
        "model": match.group(2),
        "format": match.group(3),
        "seed": int(match.group(4)),
        "filename": filename,
    }


def score_output(content: str, ground_truth: dict) -> dict:
    """Score a single benchmark output against ground truth."""
    content_lower = content.lower()

    
    files_found = []
    files_missing = []
    for gt_file in ground_truth["files"]:
        
        
        basename = gt_file.lower()
        basename_no_ext = os.path.splitext(basename)[0]

        if basename in content_lower or basename_no_ext in content_lower:
            files_found.append(gt_file)
        else:
            files_missing.append(gt_file)

    
    indicators = {}
    for indicator_name, terms in ground_truth["quality_indicators"].items():
        found_terms = []
        for term in terms:
            if term.lower() in content_lower:
                found_terms.append(term)
        indicators[indicator_name] = {
            "matched": len(found_terms) > 0,
            "terms_found": found_terms,
            "terms_total": len(terms),
        }

    
    token_count = None
    token_patterns = [
        r"[Tt]otal\s+tokens?\s*[:\s]+(\d[\d,]+)",
        r"(\d[\d,]+)\s+tokens?\s+used",
        r"tokens?\s*[:\s]+(\d[\d,]+)",
    ]
    for pat in token_patterns:
        match = re.search(pat, content)
        if match:
            token_count = int(match.group(1).replace(",", ""))
            break

    
    tool_calls = None
    tool_patterns = [
        r"[Tt]ool\s+calls?\s*[:\s]+(\d+)",
        r"(\d+)\s+tool\s+calls?",
    ]
    for pat in tool_patterns:
        match = re.search(pat, content)
        if match:
            tool_calls = int(match.group(1))
            break

    return {
        "files_found": files_found,
        "files_missing": files_missing,
        "file_count": len(files_found),
        "file_total": len(ground_truth["files"]),
        "indicators": indicators,
        "token_count": token_count,
        "tool_calls": tool_calls,
    }


def format_indicator(indicator: dict) -> str:
    """Format a quality indicator result for the table."""
    if indicator["matched"]:
        return "Yes"
    return "No"


def print_results_table(results: list[dict], ground_truth: dict) -> None:
    """Print a markdown comparison table of all results."""
    if not results:
        print("No results to display.")
        return

    indicator_names = list(ground_truth["quality_indicators"].keys())

    
    header_cols = ["Model", "Format", "Seed", "Files"]
    for name in indicator_names:
        
        display = name.replace("_", " ").title()
        header_cols.append(display)
    header_cols.append("Tokens")
    header_cols.append("Tool Calls")

    header = "| " + " | ".join(header_cols) + " |"
    separator = "|" + "|".join("-" * (len(col) + 2) for col in header_cols) + "|"

    print()
    print("## Benchmark Results")
    print()
    print(header)
    print(separator)

    for r in results:
        score = r["score"]
        cols = [
            r["meta"]["model"],
            r["meta"]["format"],
            str(r["meta"]["seed"]),
            f"{score['file_count']}/{score['file_total']}",
        ]
        for name in indicator_names:
            cols.append(format_indicator(score["indicators"][name]))
        cols.append(str(score["token_count"]) if score["token_count"] else "-")
        cols.append(str(score["tool_calls"]) if score["tool_calls"] else "-")

        print("| " + " | ".join(cols) + " |")

    print()


def print_aggregate_stats(results: list[dict], ground_truth: dict) -> None:
    """Print aggregate statistics when multiple seeds are present."""
    
    groups = defaultdict(list)
    for r in results:
        key = (r["meta"]["model"], r["meta"]["format"])
        groups[key].append(r)

    
    has_multi_seed = any(len(v) > 1 for v in groups.values())
    if not has_multi_seed:
        return

    indicator_names = list(ground_truth["quality_indicators"].keys())

    print("## Aggregate Statistics (across seeds)")
    print()

    header_cols = ["Model", "Format", "Seeds", "Files (min/avg/max)"]
    for name in indicator_names:
        display = name.replace("_", " ").title()
        header_cols.append(f"% {display}")
    header = "| " + " | ".join(header_cols) + " |"
    separator = "|" + "|".join("-" * (len(col) + 2) for col in header_cols) + "|"

    print(header)
    print(separator)

    for (model, fmt), group_results in sorted(groups.items()):
        n = len(group_results)
        file_counts = [r["score"]["file_count"] for r in group_results]
        min_files = min(file_counts)
        max_files = max(file_counts)
        avg_files = sum(file_counts) / n
        total = group_results[0]["score"]["file_total"]

        cols = [
            model,
            fmt,
            str(n),
            f"{min_files}/{avg_files:.1f}/{max_files} of {total}",
        ]

        for name in indicator_names:
            matched_count = sum(
                1 for r in group_results if r["score"]["indicators"][name]["matched"]
            )
            pct = (matched_count / n) * 100
            cols.append(f"{pct:.0f}%")

        print("| " + " | ".join(cols) + " |")

    print()


def print_file_coverage(results: list[dict], ground_truth: dict) -> None:
    """Print per-file coverage across all runs."""
    print("## Per-File Coverage")
    print()
    print("| File | Found In |")
    print("|------|----------|")

    for gt_file in ground_truth["files"]:
        found_in = []
        for r in results:
            if gt_file in r["score"]["files_found"]:
                meta = r["meta"]
                found_in.append(f"{meta['model']}/{meta['format']}/s{meta['seed']}")

        coverage = ", ".join(found_in) if found_in else "NONE"
        count = len(found_in)
        total = len(results)
        print(f"| `{gt_file}` | {count}/{total}: {coverage} |")

    print()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Score benchmark outputs against ground truth"
    )
    parser.add_argument(
        "--ground-truth",
        required=True,
        help="Path to ground truth JSON file",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        help="Directory containing benchmark output files",
    )
    parser.add_argument(
        "--date",
        default=None,
        help="Filter to outputs from this date (YYYY-MM-DD). If omitted, scores all .txt files.",
    )
    args = parser.parse_args()

    
    try:
        ground_truth = load_ground_truth(args.ground_truth)
    except (FileNotFoundError, json.JSONDecodeError, AssertionError) as e:
        print(f"Error loading ground truth: {e}", file=sys.stderr)
        return 1

    
    output_dir = Path(args.output_dir)
    if not output_dir.is_dir():
        print(f"Error: output directory does not exist: {output_dir}", file=sys.stderr)
        return 1

    results = []
    skipped = 0

    for txt_file in sorted(output_dir.glob("*.txt")):
        meta = parse_output_filename(txt_file.name)
        if meta is None:
            skipped += 1
            continue

        
        if args.date and meta["date"] != args.date:
            continue

        content = txt_file.read_text(errors="replace")
        if not content.strip():
            print(f"Warning: empty output file: {txt_file.name}", file=sys.stderr)
            continue

        score = score_output(content, ground_truth)
        results.append({"meta": meta, "score": score, "file": str(txt_file)})

    if not results:
        print("No matching output files found.", file=sys.stderr)
        if skipped > 0:
            print(
                f"  ({skipped} files skipped — did not match expected naming pattern)",
                file=sys.stderr,
            )
        return 1

    
    results.sort(key=lambda r: (r["meta"]["model"], r["meta"]["format"], r["meta"]["seed"]))

    
    print(f"# Benchmark Scoring — Issue {ground_truth['issue']}")
    print(f"# Scored {len(results)} output(s)")

    print_results_table(results, ground_truth)
    print_aggregate_stats(results, ground_truth)
    print_file_coverage(results, ground_truth)

    return 0


if __name__ == "__main__":
    sys.exit(main())
