const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const libjarv = b.dependency("libjarv", .{
        .target = target,
        .optimize = optimize,
    });

    // --- Vendored SQLite 3.53.4 (FTS5 + JSON1 + WAL) ---
    const sqlite_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    sqlite_mod.addIncludePath(b.path("third_party/sqlite"));
    sqlite_mod.addCSourceFile(.{
        .file = b.path("third_party/sqlite/sqlite3.c"),
        .flags = &.{
            "-w",
            "-DSQLITE_ENABLE_FTS5",
            "-DSQLITE_ENABLE_JSON1",
            "-DSQLITE_ENABLE_RTREE",
            "-DSQLITE_THREADSAFE=1",
            "-DSQLITE_DQS=0",
            "-DSQLITE_DEFAULT_MEMSTATUS=0",
            "-DSQLITE_DEFAULT_FILE_PERMISSIONS=0600",
            "-DSQLITE_DEFAULT_WAL_SYNCHRONOUS=1",
            "-DSQLITE_TEMP_STORE=3",
            "-DSQLITE_LIKE_DOESNT_MATCH_BLOBS",
            "-DSQLITE_OMIT_DEPRECATED",
            "-DSQLITE_OMIT_SHARED_CACHE",
            "-DSQLITE_USE_ALLOCA",
            "-DSQLITE_OMIT_AUTOINIT",
            "-DHAVE_USLEEP",
        },
    });
    const sqlite_lib = b.addLibrary(.{
        .name = "jarvinn_sqlite",
        .linkage = .static,
        .root_module = sqlite_mod,
    });

    // --- Vendored tree-sitter runtime + 5 language grammars ---
    const ts_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    ts_mod.addIncludePath(b.path("third_party/tree-sitter/runtime/include"));
    ts_mod.addIncludePath(b.path("third_party/tree-sitter/runtime/src"));
    ts_mod.addCSourceFile(.{
        .file = b.path("third_party/tree-sitter/runtime/src/lib.c"),
        .flags = &.{"-w"},
    });

    const GrammarSpec = struct {
        dir: []const u8,
        files: []const []const u8,
    };
    const grammars = [_]GrammarSpec{
        .{ .dir = "third_party/tree-sitter/grammars/go/src", .files = &.{"parser.c"} },
        .{ .dir = "third_party/tree-sitter/grammars/typescript/src", .files = &.{ "parser.c", "scanner.c" } },
        .{ .dir = "third_party/tree-sitter/grammars/java/src", .files = &.{"parser.c"} },
        .{ .dir = "third_party/tree-sitter/grammars/dart/src", .files = &.{ "parser.c", "scanner.c" } },
        .{ .dir = "third_party/tree-sitter/grammars/cpp/src", .files = &.{ "parser.c", "scanner.c" } },
    };
    var grammar_libs: [grammars.len]*std.Build.Step.Compile = undefined;
    for (grammars, 0..) |g, i| {
        const g_mod = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        g_mod.addIncludePath(b.path("third_party/tree-sitter/runtime/include"));
        g_mod.addIncludePath(b.path(g.dir));
        g_mod.addCSourceFiles(.{
            .root = b.path(g.dir),
            .files = g.files,
            .flags = &.{"-w"},
        });
        grammar_libs[i] = b.addLibrary(.{
            .name = b.fmt("ts_grammar_{d}", .{i}),
            .linkage = .static,
            .root_module = g_mod,
        });
    }
    const ts_lib = b.addLibrary(.{
        .name = "jarvinn_treesitter",
        .linkage = .static,
        .root_module = ts_mod,
    });

    // --- Core jarvinn Zig module ---
    const sqlite3_c_mod = b.addTranslateC(.{
        .root_source_file = b.path("third_party/sqlite/sqlite3.h"),
        .target = target,
        .optimize = optimize,
    }).createModule();

    const app_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "term", .module = libjarv.module("term") },
            .{ .name = "seg", .module = libjarv.module("seg") },
            .{ .name = "sim", .module = libjarv.module("sim") },
            .{ .name = "net", .module = libjarv.module("net") },
            .{ .name = "git", .module = libjarv.module("git") },
            .{ .name = "sqlite3", .module = sqlite3_c_mod },
        },
    });
    app_mod.addIncludePath(b.path("third_party/sqlite"));
    app_mod.addIncludePath(b.path("third_party/tree-sitter/runtime/include"));
    app_mod.linkLibrary(sqlite_lib);
    app_mod.linkLibrary(ts_lib);
    for (grammar_libs) |gl| app_mod.linkLibrary(gl);
    if (target.result.os.tag == .macos) {
        app_mod.linkFramework("CoreFoundation", .{});
        app_mod.linkFramework("Security", .{});
    }

    const main_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "app", .module = app_mod },
            .{ .name = "term", .module = libjarv.module("term") },
        },
    });

    const exe = b.addExecutable(.{
        .name = "jarvinn",
        .root_module = main_mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    b.step("run", "Run jarvinn").dependOn(&run_cmd.step);

    const test_step = b.step("test", "Run all jarvinn Zig tests");
    const app_tests = b.addTest(.{ .root_module = app_mod });
    const main_tests = b.addTest(.{ .root_module = main_mod });
    test_step.dependOn(&b.addRunArtifact(app_tests).step);
    test_step.dependOn(&b.addRunArtifact(main_tests).step);

    // Individual module test steps for targeted verification.
    const module_tests = [_]struct { name: []const u8, path: []const u8 }{
        .{ .name = "cli", .path = "src/cli.zig" },
        .{ .name = "config", .path = "src/config.zig" },
        .{ .name = "cred", .path = "src/cred.zig" },
        .{ .name = "sqlite", .path = "src/sqlite.zig" },
        .{ .name = "ts", .path = "src/ts.zig" },
        .{ .name = "codeidx", .path = "src/codeidx.zig" },
        .{ .name = "codequery", .path = "src/codequery.zig" },
        .{ .name = "daemon", .path = "src/daemon.zig" },
        .{ .name = "providers", .path = "src/providers.zig" },
        .{ .name = "tickets", .path = "src/tickets.zig" },
        .{ .name = "ops_ci", .path = "src/ops_ci.zig" },
        .{ .name = "ops_azdo", .path = "src/ops_azdo.zig" },
        .{ .name = "pr", .path = "src/pr.zig" },
        .{ .name = "taste", .path = "src/taste.zig" },
        .{ .name = "llm", .path = "src/llm.zig" },
        .{ .name = "dst", .path = "src/dst.zig" },
    };
    for (module_tests) |mt| {
        const m = b.createModule(.{
            .root_source_file = b.path(mt.path),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{
                .{ .name = "term", .module = libjarv.module("term") },
                .{ .name = "seg", .module = libjarv.module("seg") },
                .{ .name = "sim", .module = libjarv.module("sim") },
                .{ .name = "net", .module = libjarv.module("net") },
                .{ .name = "git", .module = libjarv.module("git") },
                .{ .name = "sqlite3", .module = sqlite3_c_mod },
            },
        });
        m.addIncludePath(b.path("third_party/sqlite"));
        m.addIncludePath(b.path("third_party/tree-sitter/runtime/include"));
        m.linkLibrary(sqlite_lib);
        m.linkLibrary(ts_lib);
        for (grammar_libs) |gl| m.linkLibrary(gl);
        if (target.result.os.tag == .macos) {
            m.linkFramework("CoreFoundation", .{});
            m.linkFramework("Security", .{});
        }
        const t = b.addTest(.{ .root_module = m });
        b.step(b.fmt("test-{s}", .{mt.name}), b.fmt("Run {s} tests", .{mt.name}))
            .dependOn(&b.addRunArtifact(t).step);
    }
}
