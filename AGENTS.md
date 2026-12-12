# Jarvinn Development Rules (for all AI agents)

This file mirrors `CLAUDE.md` and applies to ALL AI agents working on this codebase — Claude, Gemini, GPT, Codex, or any other. The rules are identical.

## Architecture & Build (Zig 0.17.1)

- `jarvinn` is written in **Zig 0.17.1** (`build.zig`, `build.zig.zon`, `src/*.zig`) with vendored C libraries (`third_party/sqlite`, `third_party/tree-sitter` + 5 grammars) compiled directly in `build.zig`.
- Shared reusable libraries live in the sibling pure-Zig package `../libjarv` (`term` + C ABI `libjarvterm.a`, `seg` JIDX v2 + Bloom, `sim` DST runtime, `net` origin-strict HTTP, `git`).
- Build & test commands:
  - `zig build` — Debug build (`zig-out/bin/jarvinn`)
  - `zig build -Doptimize=ReleaseFast` — Release build
  - `zig build test` — All unit + integration tests (Debug, leak-checked via `std.testing.allocator`)
  - `zig build test -Doptimize=ReleaseSafe` — Runtime-safety / bounds / overflow validation
  - `zig build test-<module>` — Targeted single-module tests (e.g. `zig build test-codeidx`, `zig build test-dst`)
  - `./zig-out/bin/jarvinn dst run --seeds 10 --ops 200` — Deterministic Simulation Testing

## No Committed Plan / Status / Evidence Docs

Do not create or commit `*_PLAN.md`, `*_STATUS.md`, `*_EVIDENCE.md`, or internal agent scratch documents to the repository. Code, tests, and concise user-facing documentation are the source of truth.

## Code Completeness

Every function must have a real implementation. No stubs, no placeholders, no "deferred to later", no "not wired", no "for now" solutions. This includes empty function bodies, functions that only log/print, functions that return hardcoded success without doing work, and `TODO`/`FIXME`/`HACK` comments that stand in for logic.

Before marking any implementation work as done:
1. Verify zero stub patterns (`TODO`, `FIXME`, `HACK`, `not implemented`, `not wired`, `placeholder`) across `src/` and `../libjarv/src/`.
2. If you wrote a function that returns an error like "not implemented" or "not wired", you are not done. Wire it to the real system.
3. If a function needs infrastructure that doesn't exist yet, build the infrastructure. Do not defer.

## Assertion Discipline

- **Minimum two assertions per non-trivial function.** Precondition + postcondition (`std.debug.assert(...)`).
- **Pair assertions.** Assert at write AND at read.
- **Split compound assertions.** `std.debug.assert(a); std.debug.assert(b);` not `std.debug.assert(a and b);`.
- **Assert the negative space.** Assert what should NOT happen, not just what should.
- **Assertions = programmer errors. Zig error unions = operating errors.**

## Memory Discipline

- Reason about all memory upfront. Pass explicit `std.mem.Allocator` values, prefer `ArenaAllocator` for request-scoped work, and pre-reserve capacity on hot paths.
- Use `std.testing.allocator` in tests so leaks and double-frees fail `zig build test` immediately.
- Zeroize secrets (`cred.SecretBuffer` / `std.crypto.secureZero`) on deinit; never expose secrets in argv, logs, or JSON output.

## Development Checklist

Every new feature, bugfix, or optimization must include ALL of the following before it is considered done:

1. **Tests.** Unit and integration tests covering the new behavior (`zig build test`). No exceptions.
2. **DST wiring.** If the change touches daemon, indexing, search, credentials, tickets, or provider/AzDO paths — `src/dst.zig` must exercise it. Add operations, invariants, or assertions as needed.
3. **Observability.** Structured diagnostics and request logging at operation and credential boundaries without leaking secrets.
4. **Error messages.** Actionable, with provider-specific guidance/URLs where applicable. The user must know what to do next.
5. **Safety validation.** Run `zig build test -Doptimize=ReleaseSafe` on changes touching memory management, C interop (`sqlite.zig`, `ts.zig`, `cred.zig`), or binary formats (`../libjarv/src/seg.zig`).
6. **Benchmarks.** Before/after measurement for performance-sensitive changes. Never decide based on theory — always verify with data.

## Testing

### DST (Deterministic Simulation Testing)

The DST is the primary quality gate. When a DST run finds a failure:

1. **Default assumption: the product has a bug.** Fix jarvinn — the tool — not the test. Never weaken assertions, narrow search terms, lower thresholds, or skip edge cases to make the DST pass.
2. **If a seed fails in a multi-seed run but passes when run solo, the bug is non-determinism between seeds.** Fix seed isolation first.
3. **DST queries, FTS construction, and data patterns must exercise production code paths directly.** Divergence between test and production behavior is itself a bug.

Run DST after any change to daemon, codeidx, codequery, tickets, credentials, or AzDO ops:
```bash
./zig-out/bin/jarvinn dst run --seeds 10 --ops 200
```

### Contract & Conformance Tests

- Every provider (AzDO, GitHub, GitLab, Jira) and LLM client (Anthropic, Gemini, OpenAI-compat, Ollama) is tested against loopback HTTP or injectable transport tests in `src/providers.zig` and `src/llm.zig`.
- `src/cli.zig` derives flags, help text, and `tools-schema` at `comptime` from command option structs, guaranteeing CLI dispatch and schema never drift.
- `src/taste.zig` verifies self-consistency (running detection twice yields identical output) and detector coverage across languages.
- Treat any contract test failure like a DST failure — fix the product code, not the test expectations.

## CLI and Daemon are the Same Code

The daemon (`src/daemon.zig`) is the CLI with in-memory persistence. There is one indexing engine (`src/codeidx.zig`) and one query engine (`src/codequery.zig`) — shared by both modes.

Never duplicate logic between CLI and daemon paths:
- **Indexing & discovery**: All repo discovery, hashing, incremental skipping, tree-sitter extraction, and JIDX v2 writing live in `src/codeidx.zig`.
- **Search / read / callers / imports**: All search, file reading, path-traversal checks, line truncation, caller lookup, and import lookup live in `src/codequery.zig`.
- **Daemon**: `src/daemon.zig` wraps `codeidx` and `codequery` over an authenticated loopback TCP JSON-RPC transport.
- **Formatting**: JSON/text command output lives in `src/main.zig` handlers using the shared result structs.

## Scope

- Every command gets tested. No exceptions.
- Every issue found during implementation gets fixed in that session. No deferring.
- Implement the full design. Do not reduce scope to "quick wins."

## Command Documentation

Every CLI command and its comptime `tools-schema` entry in `src/main.zig` must be self-documenting for both human users and LLM agents:

1. **Top-level description**: Explain what the command does, what data/index it uses, and any mutation/safety gates (e.g. `--yes`).
2. **Parameter descriptions**: Include format, valid values, and constraints.
3. **Single source of truth**: Define flags once in the command's `Opts` struct so `cli.zig` derives parsing, `--help`, and `tools-schema` together.

When a model hallucinates a flag, that is a documentation bug in the comptime schema.

## Dogfooding

Use jarvinn to develop jarvinn. When exploring the codebase, use `jarvinn code search` and `jarvinn code read-file`. When checking project conventions, use `jarvinn taste show`.

If jarvinn can't find something that should be findable, that is a product bug. Fix jarvinn first, then continue the original task.

After implementation, re-index (`jarvinn code index`) and verify the new code is searchable.

## Code Taste

Before writing new code, check the project's conventions with `jarvinn taste show`. Follow the detected patterns. Style refactors are separate tasks from functional changes.

## Cleanup

- Tests must not leak temp directories, file descriptors, memory, or SQLite connections.
- FTS5 virtual tables do not support `INSERT OR REPLACE`. Always `DELETE` the old entry before `INSERT`.
- Credential storage uses platform secure stores (macOS Keychain via `Security.framework`) as primary. Never write secrets, tokens, or passwords to any file outside the secure store.
