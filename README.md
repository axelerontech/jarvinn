# JarviNN

Workspace, incremental code indexing, ticket intelligence, CI operations, and PR workflow CLI written in **Zig 0.17.1**.

Sync work items from Azure DevOps, GitHub, GitLab, or Jira into SQLite FTS5. Index multi-language repositories incrementally with tree-sitter and JIDX v2 + Bloom segments. Run a loopback daemon, diagnose issues with LLMs, operate Azure DevOps CI and signing assets safely, and validate invariants with Deterministic Simulation Testing.

## Build & Install

Requires **Zig 0.17.1**. [`libjarv`](https://github.com/axelerontech/libjarv) is fetched automatically via `build.zig.zon`, and vendored SQLite 3.53.4 and tree-sitter grammars compile directly via `build.zig` with zero Homebrew runtime dependencies (linking only OS system frameworks).

```bash
# Release build -> zig-out/bin/jarvinn
zig build -Doptimize=ReleaseFast

# Run full test suite (Debug + leak checks, and ReleaseSafe)
zig build test
zig build test -Doptimize=ReleaseSafe

# Run Deterministic Simulation Testing
./zig-out/bin/jarvinn dst run --seeds 10 --ops 200
```

## Quick Start

```bash
# Register a workspace and index a repository
jarvinn init --root /path/to/workspace
jarvinn repos add myrepo /path/to/repo
jarvinn code index --repo myrepo

# Search code, inspect files, callers, and imports
jarvinn code search "handleRequest" --repo myrepo
jarvinn code read-file --repo myrepo --path src/main.zig --lines 1-80
jarvinn code callers --repo myrepo --symbol handleRequest
jarvinn code imports --repo myrepo --path src/main.zig

# Store credentials in OS Keychain (never pass secrets in argv)
printf '%s' "$PAT" | jarvinn auth set https://dev.azure.com/myorg --input -
jarvinn auth check https://dev.azure.com/myorg \
  --origin https://dev.azure.com/myorg \
  --url https://dev.azure.com/myorg/_apis/projects

# Sync and search tickets
jarvinn tickets sync
jarvinn tickets search "login timeout"
jarvinn tickets info 12345

# Inspect health and export machine-readable tool schema
jarvinn doctor --format json
jarvinn tools-schema
```

## Command Overview

Run `jarvinn --help`, `jarvinn <group> --help`, or `jarvinn tools-schema` for the exact comptime-derived flag specifications of all 77 commands.

| Group | Commands |
|---|---|
| **Workspace & Config** | `init`, `workspace list\|move`, `repos list\|add\|remove`, `config show`, `status`, `doctor`, `tools-schema` |
| **Credentials** | `auth list\|set\|remove\|check` |
| **Code Index & Search** | `code index\|search\|read-file\|find-file\|callers\|imports` |
| **Daemon** | `daemon start\|status\|refresh\|load-repo\|unload-repo\|logs\|stop` |
| **Tickets** | `tickets sync\|list\|search\|info\|history\|related\|stats\|export\|discover` |
| **CI & AzDO Ops** | `ops ci azdo list\|view\|timeline\|jobs\|logs\|silence\|compare\|rerun\|cancel\|dispatch`, `ops ci azdo secure-file list\|upload\|replace\|authorize\|delete`, `ops ci azdo variable-group set-secret`, `ops ci azdo pipeline resolve`, `ops ci azdo signing preflight` |
| **Pull Requests** | `pr branch\|checkout\|commit\|push\|create\|open\|list\|info\|tracked\|link\|forget\|prune\|generate-title` |
| **LLM** | `llm providers\|diagnose` |
| **Code Taste** | `taste show\|reset\|edit` |
| **DST** | `dst run\|reproduce\|shrink\|flaky\|status` |

## Global Flags

- `--format <auto|json|text>` — Output format (`auto` picks based on command and TTY)
- `-q, --quiet` — Suppress nonessential output
- `--workspace-id <id|name>` — Select a registered workspace (overrides `JARVINN_WORKSPACE` and cwd)
- `--org <url>` / `--project <name>` — Override provider organization or project
- `--daemon-host <host:port>` / `--daemon-key <key>` — Connect to a loopback daemon
- `-h, --help` / `-v, --version` — Show help or version

## Documentation

- [`docs/AZURE_DEVOPS_AUTH.md`](docs/AZURE_DEVOPS_AUTH.md) — Organization-scoped Azure DevOps PAT setup and origin safety
- [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) — Bundled third-party components and licenses

## License

Copyright © 2026 Axeleron Tech.

`jarvinn` is dual-licensed:

- **Open Source:** [GNU Affero General Public License v3.0 (AGPL-3.0-only)](LICENSE). You may use, modify, and redistribute it freely under the terms of the AGPL-3.0.
- **Commercial License & Paid Support:** If you want to embed or redistribute `jarvinn` in proprietary/closed-source software or commercial hosted services without AGPL-3.0 obligations, or need commercial support, contact `lorenzo.ambrosi@axelerontech.com`.
