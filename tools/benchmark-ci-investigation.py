#!/usr/bin/env python3
"""benchmark-ci-investigation.py - reproducible CI investigation benchmark.

Runs `jarvinn ops ci azdo ...` commands against a deterministic synthetic Azure
DevOps build served on loopback, and records request counts, response bytes,
wall time, time to first stdout byte, peak RSS, and stdout size/digest per
command. Results are written as a versioned JSON artifact whose `config` and
`fixture.fingerprint` must match before two artifacts can be compared.

IMPORTANT: timings come from a loopback server with an injected, fixed
per-log-request latency. They show relative request/transfer behaviour of two
binaries on the same fixture; they do NOT represent real Azure DevOps network
latency, throttling, or payload sizes.

Usage:
  # Baseline cases (core build view and bounded log fetches):
  python3 tools/benchmark-ci-investigation.py run --binary zig-out/bin/jarvinn \\
      --mode baseline --repeat 5 --output /tmp/ci-bench-before.json
  # Enhanced cases (adds job/step selection, timeline, silence, and job compare):
  python3 tools/benchmark-ci-investigation.py run --binary zig-out/bin/jarvinn \\
      --mode enhanced --repeat 5 --output /tmp/ci-bench-after.json
  # Only some cases (repeatable --case):
  python3 tools/benchmark-ci-investigation.py run --binary ... --case tail --case selected_tail ...
  # Fair before/after comparison (refuses mismatched fixture/config):
  python3 tools/benchmark-ci-investigation.py compare /tmp/ci-bench-before.json /tmp/ci-bench-after.json
  # Script self-tests (fixture, parsing, accounting, process/descriptor cleanup):
  python3 tools/benchmark-ci-investigation.py self-test

Exit status: `run` exits 0 when every selected case was executed (a command's
own nonzero exit is recorded, not fatal) unless --require-success is given;
`compare` exits 2 when artifacts are not comparable; `self-test` exits 1 on
failure. A synthetic token is placed in the child environment (`AZURE_DEVOPS_EXT_PAT`)
and never passed in argv or written to the artifact; any echo of it in stdout/stderr
is flagged as `token_leaked`.
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import datetime as dt
import hashlib
import http.server
import json
import os
import platform
import selectors
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

SCHEMA = "jarvinn.ci-investigation-benchmark/1"
TOOL_VERSION = 1
SYNTHETIC_TOKEN = "synthetic-benchmark-token-not-a-secret"
ORG, PROJECT, BUILD_ID = "contoso", "mobile-app", "4711"
LOG_LINE_BASE = 1  # Azure startLine/endLine are treated as 1-based inclusive.
STDERR_CAPTURE_LIMIT = 64 * 1024
MAX_FIXTURE_BYTES = 256 * 1024 * 1024
ID_NAMESPACE = uuid.UUID("6f1c2b8e-4d0a-4f7e-9a51-3c2d1e0f9b87")
TIMING_CAVEAT = ("Synthetic loopback server with fixed injected per-log latency; timings compare binaries "
                 "on this fixture only and do not represent real Azure DevOps network behaviour.")


# --------------------------------------------------------------------------- fixture

@dataclass(frozen=True)
class FixtureConfig:
    jobs: int = 2
    steps_per_job: int = 16
    lines_per_log: int = 994
    log_latency_ms: float = 12.0

    def validate(self) -> None:
        if not 1 <= self.jobs <= 64:
            raise ValueError("--jobs must be within 1..64")
        if not 1 <= self.steps_per_job <= 512:
            raise ValueError("--steps must be within 1..512")
        if not 1 <= self.lines_per_log <= 1_000_000:
            raise ValueError("--lines must be within 1..1000000")
        if not 0 <= self.log_latency_ms <= 10_000:
            raise ValueError("--log-latency-ms must be within 0..10000")
        estimate = self.jobs * self.steps_per_job * self.lines_per_log * 64
        if estimate > MAX_FIXTURE_BYTES:
            raise ValueError(f"fixture would need ~{estimate} bytes; bound is {MAX_FIXTURE_BYTES}")


def record_id(name: str) -> str:
    return str(uuid.uuid5(ID_NAMESPACE, name))


def azure_time(base: dt.datetime, seconds: int) -> str:
    return (base + dt.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")


class Fixture:
    """Deterministic Azure-shaped build: Stage -> Job -> Task records with log refs."""

    def __init__(self, config: FixtureConfig):
        config.validate()
        self.config = config
        self.timeline_id = record_id("timeline/primary")
        self.records: list[dict] = []
        self.logs: dict[int, bytes] = {}
        self.line_counts: dict[int, int] = {}
        self.job_ids: list[str] = []
        self.job_indices: list[int] = []
        self.step_ids: dict[str, list[str]] = {}
        self.step_indices: dict[int, list[int]] = {}
        base = dt.datetime(2026, 6, 1, 10, 0, tzinfo=dt.timezone.utc)
        stage = record_id("stage/Build")
        self.records.append(self._record(stage, None, "Stage", "Build", 1, base, 0,
                                         config.steps_per_job * config.lines_per_log, None, "Build"))
        for job_index in range(config.jobs):
            job_name = f"Build {job_index}"
            job = record_id(f"job/{job_index}")
            job_record_index = len(self.records)
            self.job_ids.append(job)
            self.job_indices.append(job_record_index)
            self.step_ids[job] = []
            self.step_indices[job_record_index] = []
            duration = config.steps_per_job * config.lines_per_log
            self.records.append(self._record(job, stage, "Job", job_name, job_index + 1, base, 0, duration, None,
                                             f"Build.Job{job_index}.__default"))
            for step_index in range(config.steps_per_job):
                log_id = job_index * config.steps_per_job + step_index + 1
                step = record_id(f"task/{job_index}/{step_index}")
                step_record_index = len(self.records)
                self.step_ids[job].append(step)
                self.step_indices[job_record_index].append(step_record_index)
                start = step_index * config.lines_per_log
                self.records.append(self._record(step, job, "Task", f"Step {step_index}", step_index + 1, base,
                                                 start, config.lines_per_log, log_id, None))
                body = "".join(f"{azure_time(base, start + i)} [{job_name} / Step {step_index}] output {i}\n"
                               for i in range(config.lines_per_log))
                self.logs[log_id] = body.encode()
                self.line_counts[log_id] = config.lines_per_log
        self.timeline_body = json.dumps({"records": self.records, "lastChangedBy": "00000002-0000-8888-8000-000000000000",
                                         "lastChangedOn": azure_time(base, 0), "id": self.timeline_id,
                                         "changeId": len(self.records), "url": None}, sort_keys=True).encode()
        self.build_body = json.dumps({"id": int(BUILD_ID), "buildNumber": "20260601.1", "status": "completed",
                                      "result": "succeeded", "sourceBranch": "refs/heads/main",
                                      "definition": {"id": 57, "name": "mobile-app-ci"}}, sort_keys=True).encode()
        total = sum(len(body) for body in self.logs.values())
        if total > MAX_FIXTURE_BYTES:
            raise ValueError(f"fixture logs total {total} bytes exceeds bound {MAX_FIXTURE_BYTES}")
        self.total_log_bytes = total

    def _record(self, rid: str, parent: str | None, kind: str, name: str, order: int, base: dt.datetime,
                start: int, duration: int, log_id: int | None, identifier: str | None) -> dict:
        return {"id": rid, "parentId": parent, "type": kind, "name": name, "order": order,
                "state": "completed", "result": "succeeded", "attempt": 1, "previousAttempts": [],
                "identifier": identifier, "startTime": azure_time(base, start),
                "finishTime": azure_time(base, start + duration), "issues": [], "details": None,
                "errorCount": 0, "warningCount": 0,
                "log": None if log_id is None else {"id": log_id, "type": "Container", "url": None},
                "task": {"id": "d9bafed4-0b18-4f58-968d-86655b4d2ce9", "name": "CmdLine", "version": "2.231.1"}
                if kind == "Task" else None}

    def logs_list_body(self) -> bytes:
        return json.dumps({"count": len(self.logs), "value": [
            {"id": log_id, "lineCount": self.line_counts[log_id], "type": "Container"} for log_id in sorted(self.logs)]},
            sort_keys=True).encode()

    def log_slice(self, log_id: int, query: dict[str, list[str]]) -> bytes:
        lines = self.logs[log_id].splitlines(keepends=True)
        count = len(lines)
        first = max(LOG_LINE_BASE, parse_int(query.get("startLine", [None])[0], LOG_LINE_BASE))
        last = min(count, parse_int(query.get("endLine", [None])[0], count))
        if first > last:
            return b""
        return b"".join(lines[first - LOG_LINE_BASE:last - LOG_LINE_BASE + 1])

    def fingerprint(self) -> str:
        digest = hashlib.sha256()
        digest.update(self.timeline_body)
        digest.update(self.build_body)
        for log_id in sorted(self.logs):
            digest.update(str(log_id).encode())
            digest.update(self.logs[log_id])
        return digest.hexdigest()

    def describe(self) -> dict:
        return {"fingerprint": self.fingerprint(), "records": len(self.records), "logs": len(self.logs),
                "total_log_bytes": self.total_log_bytes, "timeline_bytes": len(self.timeline_body),
                "log_line_base": LOG_LINE_BASE, "org_project": f"{ORG}/{PROJECT}", "build_id": BUILD_ID}


def parse_int(text: str | None, fallback: int) -> int:
    if text is None or text == "":
        return fallback
    try:
        return int(text)
    except ValueError:
        return fallback


# --------------------------------------------------------------------------- server

class Accounting:
    """Thread-safe per-case request accounting (bounded by the fixture's log count)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.requests = 0
            self.log_requests = 0
            self.ranged_log_requests = 0
            self.timeline_requests = 0
            self.not_found = 0
            self.response_bytes = 0
            self.log_ids: collections.Counter = collections.Counter()

    def add(self, kind: str, size: int, log_id: int | None = None, ranged: bool = False) -> None:
        with self._lock:
            self.requests += 1
            self.response_bytes += size
            if kind == "log":
                self.log_requests += 1
                self.ranged_log_requests += int(ranged)
                if log_id is not None:
                    self.log_ids[log_id] += 1
            elif kind == "timeline":
                self.timeline_requests += 1
            elif kind == "missing":
                self.not_found += 1

    def snapshot(self) -> dict:
        with self._lock:
            return {"requests": self.requests, "log_requests": self.log_requests,
                    "ranged_log_requests": self.ranged_log_requests, "timeline_requests": self.timeline_requests,
                    "not_found": self.not_found, "response_bytes": self.response_bytes,
                    "distinct_logs_downloaded": len(self.log_ids)}


def classify(fixture: Fixture, method: str, raw_path: str) -> tuple[str, int, bytes, int | None, bool]:
    path, _, query_text = raw_path.partition("?")
    query = urllib.parse.parse_qs(query_text)
    build = f"/{ORG}/{PROJECT}/_apis/build/builds/{BUILD_ID}"
    if method != "GET":
        return "missing", 404, b'{"message":"not part of the read-only benchmark fixture"}', None, False
    if path == build:
        return "build", 200, fixture.build_body, None, False
    if path == build + "/timeline" or path == build + "/timeline/" + fixture.timeline_id:
        return "timeline", 200, fixture.timeline_body, None, False
    if path == build + "/logs":
        return "logs_list", 200, fixture.logs_list_body(), None, False
    if path.startswith(build + "/logs/"):
        log_id = parse_int(path.rsplit("/", 1)[1], -1)
        if log_id in fixture.logs:
            ranged = "startLine" in query or "endLine" in query
            return "log", 200, fixture.log_slice(log_id, query), log_id, ranged
    return "missing", 404, b'{"message":"not found"}', None, False


class FixtureServer(contextlib.AbstractContextManager):
    def __init__(self, fixture: Fixture):
        self.fixture = fixture
        self.accounting = Accounting()
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> "FixtureServer":
        fixture, accounting = self.fixture, self.accounting
        latency = fixture.config.log_latency_ms / 1000.0

        class Handler(http.server.BaseHTTPRequestHandler):
            def _serve(self) -> None:
                length = parse_int(self.headers.get("Content-Length"), 0)
                if 0 < length <= 1024 * 1024:
                    self.rfile.read(length)
                kind, status, body, log_id, ranged = classify(fixture, self.command, self.path)
                if kind == "log" and latency > 0:
                    time.sleep(latency)
                accounting.add(kind, len(body), log_id, ranged)
                self.send_response(status)
                self.send_header("Content-Type", "text/plain" if kind == "log" else "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = _serve

            def log_message(self, *args) -> None:  # silence per-request stderr noise
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05},
                                        name="ci-benchmark-server", daemon=True)
        self._thread.start()
        return self

    @property
    def base_url(self) -> str:
        assert self._server is not None
        return f"http://127.0.0.1:{self._server.server_address[1]}"

    def __exit__(self, *exc) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=10)
        self._server = None
        self._thread = None


# --------------------------------------------------------------------------- cases

@dataclass(frozen=True)
class Case:
    name: str
    verb: str
    args: tuple[str, ...]
    output_format: str
    enhanced_only: bool
    description: str


def build_cases(fixture: Fixture) -> list[Case]:
    job = fixture.job_indices[-1]
    step = fixture.step_indices[job][0]
    left, right = fixture.job_indices[0], fixture.job_indices[-1]
    max_logs = str(max(1, len(fixture.logs)))
    return [
        Case("view", "view", (), "text", False, "run summary with timelines"),
        Case("all_logs", "logs", ("--max-requests", max_logs), "text", False, "bounded fetch of all run logs"),
        Case("tail", "logs", ("--max-lines", "20", "--max-requests", max_logs), "text", False,
             "last 20 lines per log across the run"),
        Case("jobs", "jobs", (), "json", True, "list timeline jobs and zero-based record indices"),
        Case("selected_logs", "logs", ("--job", str(job), "--step", str(step)), "text", True,
             "one step log selected by zero-based record indices"),
        Case("selected_tail", "logs", ("--job", str(job), "--step", str(step), "--max-lines", "20"), "text", True,
             "tail of one selected step log"),
        Case("job_logs", "logs", ("--job", str(job), "--max-requests", max_logs), "json", True,
             "logs scoped to a single timeline job"),
        Case("timeline", "timeline", (), "json", True, "attempt-aware timeline, no log download expected"),
        Case("job_silence", "silence", ("--job", str(job), "--max-requests", max_logs), "json", True,
             "largest observed time gaps per step of one job"),
        Case("compare_jobs", "compare", ("--left-job", str(left), "--right-job", str(right)), "json", True,
             "step comparison of two jobs"),
    ]


def select_cases(all_cases: list[Case], mode: str, names: Iterable[str]) -> list[Case]:
    wanted = list(names)
    known = {case.name: case for case in all_cases}
    unknown = [name for name in wanted if name not in known]
    if unknown:
        raise ValueError(f"unknown case(s): {', '.join(unknown)}; known: {', '.join(known)}")
    pool = [case for case in all_cases if mode == "enhanced" or not case.enhanced_only]
    if not wanted:
        return pool
    chosen = [known[name] for name in dict.fromkeys(wanted)]
    if mode == "baseline":
        blocked = [case.name for case in chosen if case.enhanced_only]
        if blocked:
            raise ValueError(f"case(s) {', '.join(blocked)} need --mode enhanced")
    return chosen


def command_for(binary: str, case: Case, base_url: str) -> list[str]:
    return [binary, "ops", "ci", "azdo", case.verb, BUILD_ID, *case.args,
            "--org", f"{base_url}/{ORG}", "--project", PROJECT, "--format", case.output_format]


def redact(argv: list[str]) -> list[str]:
    return ["<synthetic-token>" if part == SYNTHETIC_TOKEN else part for part in argv]


# --------------------------------------------------------------------------- process runner

def normalize_maxrss(ru_maxrss: int, system: str) -> int:
    """ru_maxrss is bytes on macOS/iOS and kilobytes on Linux/BSD."""
    if ru_maxrss < 0:
        raise ValueError("negative ru_maxrss")
    return ru_maxrss if system == "Darwin" else ru_maxrss * 1024


class TokenScanner:
    """Detects the synthetic token across chunk boundaries without storing output."""

    def __init__(self, token: bytes):
        self.token = token
        self.tail = b""
        self.found = False

    def feed(self, data: bytes) -> None:
        window = self.tail + data
        if self.token in window:
            self.found = True
        self.tail = window[-(len(self.token) - 1):] if len(self.token) > 1 else b""


@dataclass
class Sample:
    exit_code: int | None
    timed_out: bool
    wall_seconds: float
    first_stdout_seconds: float | None
    max_rss_bytes: int | None
    rss_source: str
    stdout_bytes: int
    stdout_sha256: str
    stderr_tail: str
    token_leaked: bool
    server: dict = field(default_factory=dict)


def run_process(argv: list[str], env: dict[str, str], timeout: float) -> Sample:
    """Runs argv with streamed stdout hashing, bounded stderr, timeout kill, and rusage."""
    started = time.monotonic()
    first = None
    count = 0
    digest = hashlib.sha256()
    stderr_buffer = bytearray()
    scanner_out = TokenScanner(SYNTHETIC_TOKEN.encode())
    scanner_err = TokenScanner(SYNTHETIC_TOKEN.encode())
    timed_out = False
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=env, start_new_session=(os.name == "posix"), close_fds=True, bufsize=0)
    selector = selectors.DefaultSelector()
    max_rss = None
    rss_source = "unavailable"
    try:
        selector.register(child.stdout, selectors.EVENT_READ, "out")
        selector.register(child.stderr, selectors.EVENT_READ, "err")
        while selector.get_map():
            remaining = timeout - (time.monotonic() - started)
            if remaining <= 0:
                timed_out = True
                break
            for key, _ in selector.select(min(0.25, remaining)):
                data = os.read(key.fileobj.fileno(), 65536)
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                if key.data == "out":
                    if first is None:
                        first = time.monotonic() - started
                    count += len(data)
                    digest.update(data)
                    scanner_out.feed(data)
                else:
                    scanner_err.feed(data)
                    stderr_buffer.extend(data)
                    if len(stderr_buffer) > STDERR_CAPTURE_LIMIT:
                        del stderr_buffer[:len(stderr_buffer) - STDERR_CAPTURE_LIMIT]
        if timed_out:
            terminate(child)
        status, max_rss, rss_source = reap(child, deadline=10.0)
    finally:
        selector.close()
        if child.returncode is None:
            terminate(child)
            with contextlib.suppress(Exception):
                child.wait(timeout=5)
        for stream in (child.stdout, child.stderr):
            if stream is not None:
                stream.close()
    wall = time.monotonic() - started
    return Sample(exit_code=None if timed_out else status, timed_out=timed_out, wall_seconds=wall,
                  first_stdout_seconds=first, max_rss_bytes=max_rss, rss_source=rss_source, stdout_bytes=count,
                  stdout_sha256=digest.hexdigest(), stderr_tail=stderr_buffer.decode("utf-8", "replace")[-4096:],
                  token_leaked=scanner_out.found or scanner_err.found)


def terminate(child: subprocess.Popen) -> None:
    if child.poll() is not None:
        return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        if os.name == "posix":
            os.killpg(child.pid, signal.SIGKILL)
        else:
            child.kill()


def reap(child: subprocess.Popen, deadline: float) -> tuple[int, int | None, str]:
    """Waits for the child; on POSIX uses wait4 to obtain the child's own peak RSS."""
    if hasattr(os, "wait4"):
        end = time.monotonic() + deadline
        while True:
            pid, status, usage = os.wait4(child.pid, os.WNOHANG)
            if pid == child.pid:
                code = os.waitstatus_to_exitcode(status)
                child.returncode = code
                return code, normalize_maxrss(usage.ru_maxrss, platform.system()), "wait4.ru_maxrss"
            if time.monotonic() > end:
                terminate(child)
                end = time.monotonic() + deadline
            time.sleep(0.005)
    code = child.wait(timeout=deadline)
    return code, None, "unavailable"


def child_environment(home: str) -> dict[str, str]:
    """Hermetic environment: synthetic token only in env (never argv), no user config."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "JARVINN_HOME": home,
           "TMPDIR": home, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
           "AZURE_DEVOPS_EXT_PAT": SYNTHETIC_TOKEN}
    return env


# --------------------------------------------------------------------------- statistics / artifacts

METRICS = ("wall_seconds", "first_stdout_seconds", "max_rss_bytes", "stdout_bytes", "requests", "log_requests",
           "ranged_log_requests", "timeline_requests", "response_bytes", "distinct_logs_downloaded")


def summarize(samples: list[dict]) -> dict:
    summary: dict = {}
    for metric in METRICS:
        values = [sample[metric] for sample in samples if sample.get(metric) is not None]
        summary[metric] = None if not values else {"median": statistics.median(values), "min": min(values),
                                                   "max": max(values), "n": len(values)}
    exits = sorted({sample["exit_code"] for sample in samples}, key=lambda v: (v is None, v))
    summary["exit_codes"] = exits
    summary["timed_out"] = sum(1 for sample in samples if sample["timed_out"])
    summary["token_leaked"] = any(sample["token_leaked"] for sample in samples)
    summary["stdout_stable"] = len({sample["stdout_sha256"] for sample in samples}) <= 1
    return summary


def binary_identity(path: Path) -> dict:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return {"path": str(path), "sha256": digest.hexdigest(), "size_bytes": path.stat().st_size}


def write_atomic(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            json.dump(payload, out, indent=2, sort_keys=True)
            out.write("\n")
        os.replace(temp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp)
        raise


def run_benchmark(args: argparse.Namespace) -> int:
    binary = Path(args.binary).resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        print(f"error: --binary {binary} is not an executable file", file=sys.stderr)
        return 2
    config = FixtureConfig(args.jobs, args.steps, args.lines, args.log_latency_ms)
    try:
        fixture = Fixture(config)
        cases = select_cases(build_cases(fixture), args.mode, args.case or [])
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.repeat < 1 or args.warmup < 0 or args.timeout <= 0:
        print("error: --repeat >= 1, --warmup >= 0 and --timeout > 0 are required", file=sys.stderr)
        return 2
    results = []
    failed = False
    with tempfile.TemporaryDirectory(prefix="jarvinn-ci-bench-") as home, FixtureServer(fixture) as server:
        env = child_environment(home)
        for case in cases:
            argv = command_for(str(binary), case, server.base_url)
            samples = []
            for iteration in range(args.warmup + args.repeat):
                server.accounting.reset()
                sample = run_process(argv, env, args.timeout)
                sample.server = server.accounting.snapshot()
                if iteration < args.warmup:
                    continue
                row = {**{k: v for k, v in sample.__dict__.items() if k != "server"}, **sample.server}
                samples.append(row)
                failed = failed or sample.exit_code != 0 or sample.token_leaked
            summary = summarize(samples)
            results.append({"case": case.name, "description": case.description, "verb": case.verb,
                            "argv": redact(argv[1:]), "enhanced_only": case.enhanced_only,
                            "samples": samples, "summary": summary})
            print(format_row(case.name, summary), flush=True)
    artifact = {
        "schema": SCHEMA, "tool_version": TOOL_VERSION,
        "created_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "label": args.label, "mode": args.mode, "timing_caveat": TIMING_CAVEAT,
        "config": {"jobs": config.jobs, "steps_per_job": config.steps_per_job, "lines_per_log": config.lines_per_log,
                   "log_latency_ms": config.log_latency_ms, "repeat": args.repeat, "warmup": args.warmup,
                   "timeout_seconds": args.timeout, "cases": [case.name for case in cases]},
        "fixture": fixture.describe(), "binary": binary_identity(binary),
        "host": {"system": platform.system(), "release": platform.release(), "machine": platform.machine(),
                 "python": platform.python_version(), "cpu_count": os.cpu_count()},
        "results": results,
    }
    write_atomic(Path(args.output), artifact)
    print(f"wrote {args.output}", file=sys.stderr)
    return 1 if (args.require_success and failed) else 0


def format_row(name: str, summary: dict) -> str:
    def median(metric: str) -> str:
        value = summary.get(metric)
        if value is None:
            return "-"
        number = value["median"]
        return f"{number:.4f}" if isinstance(number, float) else str(number)
    return (f"{name:<18} exit={summary['exit_codes']} wall_med={median('wall_seconds')}s "
            f"requests={median('requests')} logs={median('log_requests')} bytes={median('response_bytes')} "
            f"stdout={median('stdout_bytes')} rss={median('max_rss_bytes')}")


COMPARABLE_KEYS = ("jobs", "steps_per_job", "lines_per_log", "log_latency_ms")


def load_artifact(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        artifact = json.load(handle)
    if artifact.get("schema") != SCHEMA:
        raise ValueError(f"{path}: schema {artifact.get('schema')!r} is not {SCHEMA!r}")
    return artifact


def comparability_problems(before: dict, after: dict) -> list[str]:
    problems = []
    for key in COMPARABLE_KEYS:
        if before["config"].get(key) != after["config"].get(key):
            problems.append(f"config.{key}: {before['config'].get(key)!r} != {after['config'].get(key)!r}")
    if before["fixture"]["fingerprint"] != after["fixture"]["fingerprint"]:
        problems.append("fixture fingerprint differs")
    if before["host"].get("system") != after["host"].get("system") or \
            before["host"].get("machine") != after["host"].get("machine"):
        problems.append("host system/machine differs (timings and RSS are not comparable)")
    return problems


def compare_artifacts(args: argparse.Namespace) -> int:
    try:
        before, after = load_artifact(args.before), load_artifact(args.after)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    problems = comparability_problems(before, after)
    if problems:
        print("artifacts are not comparable:\n  " + "\n  ".join(problems), file=sys.stderr)
        return 2
    by_case = {row["case"]: row for row in before["results"]}
    print(TIMING_CAVEAT)
    print(f"{'case':<18} {'metric':<16} {'before':>14} {'after':>14} {'after/before':>12}")
    for row in after["results"]:
        prior = by_case.get(row["case"])
        for metric in ("wall_seconds", "requests", "log_requests", "response_bytes", "stdout_bytes", "max_rss_bytes"):
            new = (row["summary"].get(metric) or {}).get("median")
            old = (prior["summary"].get(metric) or {}).get("median") if prior else None
            ratio = "-" if not old or new is None else f"{new / old:.3f}"
            print(f"{row['case']:<18} {metric:<16} {fmt(old):>14} {fmt(new):>14} {ratio:>12}")
        if prior is None:
            print(f"{row['case']:<18} (no baseline sample; case only exists in the after artifact)")
        if row["summary"]["exit_codes"] != [0] or (prior and prior["summary"]["exit_codes"] != [0]):
            before_exit = prior["summary"]["exit_codes"] if prior else "-"
            print(f"{row['case']:<18} exit codes before={before_exit} after={row['summary']['exit_codes']}")
    return 0


def fmt(value) -> str:
    if value is None:
        return "-"
    return f"{value:.4f}" if isinstance(value, float) else str(value)


# --------------------------------------------------------------------------- self-tests

FAKE_CLIENT = r"""
import os, sys, urllib.request
argv = sys.argv[1:]
org_url = argv[argv.index('--org') + 1].rstrip('/')
project = argv[argv.index('--project') + 1]
build_id = argv[4]
build = f'{org_url}/{project}/_apis/build/builds/{build_id}'
urllib.request.urlopen(build + '/timeline').read()
step_log = 1 if '--step' in argv else None
ids = [step_log] if step_log else [1, 2]
for i in ids:
    query = '?startLine=2&endLine=2' if '--max-lines' in argv else ''
    sys.stdout.write(urllib.request.urlopen(f'{build}/logs/{i}{query}').read().decode())
if '--leak' in argv:
    tok = os.environ.get('AZURE_DEVOPS_EXT_PAT', '')
    sys.stderr.write(tok[:10]); sys.stderr.flush()
    sys.stderr.write(tok[10:])
sys.exit(3 if '--fail' in argv else 0)
"""


def open_descriptor_count() -> int | None:
    for directory in ("/dev/fd", "/proc/self/fd"):
        with contextlib.suppress(OSError):
            return len(os.listdir(directory))
    return None


class SelfTests(unittest.TestCase):
    def small(self, latency: float = 0.0) -> Fixture:
        return Fixture(FixtureConfig(jobs=2, steps_per_job=3, lines_per_log=5, log_latency_ms=latency))

    def test_fixture_is_deterministic_and_bounded(self):
        a, b = self.small(), self.small()
        self.assertEqual(a.fingerprint(), b.fingerprint())
        self.assertEqual(len(a.logs), 6)
        self.assertEqual(len({r["id"] for r in a.records}), len(a.records))
        self.assertNotEqual(a.fingerprint(), Fixture(FixtureConfig(2, 3, 6, 0)).fingerprint())
        with self.assertRaises(ValueError):
            FixtureConfig(jobs=64, steps_per_job=512, lines_per_log=1_000_000).validate()
        with self.assertRaises(ValueError):
            FixtureConfig(jobs=0).validate()

    def test_log_ranges_are_one_based_inclusive(self):
        fixture = self.small()
        lines = fixture.logs[1].splitlines(keepends=True)
        self.assertEqual(fixture.log_slice(1, {}), fixture.logs[1])
        self.assertEqual(fixture.log_slice(1, {"startLine": ["5"], "endLine": ["5"]}), lines[4])
        self.assertEqual(fixture.log_slice(1, {"startLine": ["1"], "endLine": ["2"]}), b"".join(lines[:2]))
        self.assertEqual(fixture.log_slice(1, {"startLine": ["9"]}), b"")
        self.assertEqual(fixture.log_slice(1, {"startLine": ["x"], "endLine": ["99"]}), fixture.logs[1])

    def test_classify_routes(self):
        fixture = self.small()
        build = f"/{ORG}/{PROJECT}/_apis/build/builds/{BUILD_ID}"
        self.assertEqual(classify(fixture, "GET", build)[0], "build")
        self.assertEqual(classify(fixture, "GET", build + "/timeline?api-version=7.0")[0], "timeline")
        self.assertEqual(classify(fixture, "GET", build + "/logs")[0], "logs_list")
        kind, status, body, log_id, ranged = classify(fixture, "GET", build + "/logs/2?startLine=1&endLine=1")
        self.assertEqual((kind, status, log_id, ranged), ("log", 200, 2, True))
        self.assertEqual(body.count(b"\n"), 1)
        self.assertEqual(classify(fixture, "GET", build + "/logs/99")[1], 404)
        self.assertEqual(classify(fixture, "POST", f"/{ORG}/{PROJECT}/_apis/build/builds")[1], 404)

    def test_case_selection(self):
        cases = build_cases(self.small())
        self.assertEqual([c.name for c in select_cases(cases, "baseline", [])], ["view", "all_logs", "tail"])
        self.assertEqual(len(select_cases(cases, "enhanced", [])), len(cases))
        self.assertEqual([c.name for c in select_cases(cases, "enhanced", ["tail", "tail", "timeline"])],
                         ["tail", "timeline"])
        with self.assertRaises(ValueError):
            select_cases(cases, "baseline", ["selected_logs"])
        with self.assertRaises(ValueError):
            select_cases(cases, "enhanced", ["nope"])
        argv = command_for("/bin/jarvinn", cases[0], "http://127.0.0.1:1")
        self.assertNotIn(SYNTHETIC_TOKEN, argv)
        self.assertIn("--org", argv)
        self.assertIn("--project", argv)
        self.assertNotIn(SYNTHETIC_TOKEN, json.dumps(redact(argv + [SYNTHETIC_TOKEN])))

    def test_rss_normalization_and_token_scanner(self):
        self.assertEqual(normalize_maxrss(2048, "Darwin"), 2048)
        self.assertEqual(normalize_maxrss(2048, "Linux"), 2048 * 1024)
        with self.assertRaises(ValueError):
            normalize_maxrss(-1, "Linux")
        scanner = TokenScanner(b"abcdef")
        for chunk in (b"xxab", b"cd", b"efyy"):
            scanner.feed(chunk)
        self.assertTrue(scanner.found)
        clean = TokenScanner(b"abcdef")
        clean.feed(b"abcde")
        clean.feed(b"xabcdeX")
        self.assertFalse(clean.found)

    def test_summary_medians(self):
        rows = [{"wall_seconds": w, "first_stdout_seconds": None, "max_rss_bytes": None, "stdout_bytes": 5,
                 "requests": 2, "log_requests": 1, "ranged_log_requests": 0, "timeline_requests": 1,
                 "response_bytes": 10, "distinct_logs_downloaded": 1, "exit_code": 0, "timed_out": False,
                 "token_leaked": False, "stdout_sha256": "a"} for w in (3.0, 1.0, 2.0)]
        summary = summarize(rows)
        self.assertEqual(summary["wall_seconds"]["median"], 2.0)
        self.assertEqual(summary["wall_seconds"]["min"], 1.0)
        self.assertIsNone(summary["first_stdout_seconds"])
        self.assertEqual(summary["exit_codes"], [0])
        self.assertTrue(summary["stdout_stable"])

    def test_end_to_end_accounting_and_cleanup(self):
        fixture = self.small(latency=1.0)
        # HTTPServer.server_bind() resolves the host name; on macOS libc keeps a
        # persistent resolver socket open process-wide after the first lookup.
        # Prime it so the descriptor comparison measures only this run.
        with FixtureServer(self.small()):
            pass
        before = open_descriptor_count()
        with tempfile.TemporaryDirectory() as home, FixtureServer(fixture) as server:
            env = child_environment(home)
            base = server.base_url
            argv = [sys.executable, "-c", FAKE_CLIENT, "ops", "ci", "azdo", "logs", BUILD_ID,
                    "--org", f"{base}/{ORG}", "--project", PROJECT]
            server.accounting.reset()
            sample = run_process(argv, env, timeout=30)
            stats = server.accounting.snapshot()
            self.assertEqual(sample.exit_code, 0)
            self.assertEqual(stats["requests"], 3)
            self.assertEqual(stats["log_requests"], 2)
            self.assertEqual(stats["timeline_requests"], 1)
            self.assertEqual(sample.stdout_bytes, len(fixture.logs[1]) + len(fixture.logs[2]))
            self.assertFalse(sample.token_leaked)
            if hasattr(os, "wait4"):
                self.assertGreater(sample.max_rss_bytes, 1024 * 1024)
            server.accounting.reset()
            tail = run_process(argv + ["--step", "2", "--max-lines", "1", "--fail", "--leak"], env, timeout=30)
            stats = server.accounting.snapshot()
            self.assertEqual(tail.exit_code, 3)
            self.assertTrue(tail.token_leaked)
            self.assertEqual((stats["log_requests"], stats["ranged_log_requests"]), (1, 1))
            self.assertEqual(tail.stdout_bytes, len(fixture.logs[1].splitlines(keepends=True)[1]))
            port = int(base.rsplit(":", 1)[1])
        with self.assertRaises(OSError):
            import socket
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                pass
        if before is not None:
            self.assertEqual(open_descriptor_count(), before)

    def test_timeout_kills_process_group(self):
        with tempfile.TemporaryDirectory() as home:
            script = "import subprocess,sys,time; subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']);" \
                     "print('started', flush=True); time.sleep(60)"
            started = time.monotonic()
            sample = run_process([sys.executable, "-c", script], child_environment(home), timeout=1.0)
            self.assertTrue(sample.timed_out)
            self.assertIsNone(sample.exit_code)
            self.assertLess(time.monotonic() - started, 15)
            self.assertGreater(sample.stdout_bytes, 0)

    def test_artifact_roundtrip_and_comparability(self):
        fixture = self.small()
        artifact = {"schema": SCHEMA, "config": {"jobs": 2, "steps_per_job": 3, "lines_per_log": 5,
                                                 "log_latency_ms": 0.0},
                    "fixture": fixture.describe(), "host": {"system": "X", "machine": "Y"}, "results": []}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "a.json"
            write_atomic(path, artifact)
            self.assertEqual(load_artifact(str(path))["fixture"], artifact["fixture"])
            self.assertEqual(os.listdir(directory), ["a.json"])
        other = json.loads(json.dumps(artifact))
        self.assertEqual(comparability_problems(artifact, other), [])
        other["config"]["lines_per_log"] = 6
        other["fixture"]["fingerprint"] = "different"
        self.assertEqual(len(comparability_problems(artifact, other)), 2)


def self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


# --------------------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="benchmark one binary and write an artifact")
    run.add_argument("--binary", required=True, help="jarvinn executable to measure")
    run.add_argument("--mode", choices=("baseline", "enhanced"), default="baseline",
                     help="baseline: commands available before the investigation work; enhanced: all cases")
    run.add_argument("--case", action="append", help="run only this case (repeatable)")
    run.add_argument("--repeat", type=int, default=5, help="measured repetitions per case (medians reported)")
    run.add_argument("--warmup", type=int, default=1, help="unmeasured warm-up runs per case")
    run.add_argument("--timeout", type=float, default=60.0, help="per-command timeout in seconds")
    run.add_argument("--jobs", type=int, default=FixtureConfig.jobs)
    run.add_argument("--steps", type=int, default=FixtureConfig.steps_per_job)
    run.add_argument("--lines", type=int, default=FixtureConfig.lines_per_log)
    run.add_argument("--log-latency-ms", type=float, default=FixtureConfig.log_latency_ms,
                     help="synthetic server delay per log content request")
    run.add_argument("--label", default="", help="free-form label stored in the artifact (e.g. 'before')")
    run.add_argument("--output", required=True, help="artifact JSON path (written atomically)")
    run.add_argument("--require-success", action="store_true",
                     help="exit 1 if any measured command exits nonzero or echoes the token")
    compare = commands.add_parser("compare", help="compare two artifacts made with identical fixture/config")
    compare.add_argument("before")
    compare.add_argument("after")
    commands.add_parser("self-test", help="run the script's own unit tests")
    args = parser.parse_args(argv)
    if args.command == "run":
        return run_benchmark(args)
    if args.command == "compare":
        return compare_artifacts(args)
    return self_test()


if __name__ == "__main__":
    sys.exit(main())
