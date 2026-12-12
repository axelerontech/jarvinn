# Third-Party Notices

This file lists third-party components directly bundled in or invoked by `jarvinn`.

| Component | Relationship | Version | License | Source / Notice |
|---|---|---|---|---|
| `sqlite-amalgamation` | bundled-source | 3.53.4 | Public Domain | `third_party/sqlite/sqlite3.c`, https://sqlite.org/ |
| `tree-sitter` runtime | bundled-source | 0.27.0 | MIT | `third_party/tree-sitter/runtime/LICENSE` |
| `tree-sitter-cpp` | bundled-source | 0.23.4 | MIT | `third_party/tree-sitter/grammars/cpp/LICENSE` |
| `tree-sitter-dart` | bundled-source | 1.0.0 | MIT | `third_party/tree-sitter/grammars/dart/LICENSE` |
| `tree-sitter-go` | bundled-source | 0.25.0 | MIT | `third_party/tree-sitter/grammars/go/LICENSE` |
| `tree-sitter-java` | bundled-source | 0.23.5 | MIT | `third_party/tree-sitter/grammars/java/LICENSE` |
| `tree-sitter-typescript` | bundled-source | 0.23.2 | MIT | `third_party/tree-sitter/grammars/typescript/LICENSE` |
| `CoreFoundation` / `Security` | macOS system frameworks | OS-provided | Apple System | linked dynamically on macOS |
| `git` | runtime subprocess | OS-provided | GPL-2.0-only | invoked via `PATH`, not bundled |

SQLite is public-domain software; its blessing is embedded in `third_party/sqlite/sqlite3.c` and `third_party/sqlite/sqlite3.h`.
System frameworks and external runtime executables are not redistributed in this repository.
