//! Seeded, offline integration scenarios. Only filesystem fixtures and the
//! provider wire boundary are simulated; the code under test is production.
const std = @import("std");
const sim = @import("sim");
const git = @import("git");
const net = @import("net");
const codeidx = @import("codeidx.zig");
const codequery = @import("codequery.zig");
const sqlite = @import("sqlite.zig");
const tickets = @import("tickets.zig");
const providers = @import("providers.zig");
const cred = @import("cred.zig");
const config = @import("config.zig");
const azdo = @import("ops_azdo.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const eql = std.mem.eql;
const Json = std.json.Value;

pub const Suite = enum { all, codeidx_search, tickets_sync, credentials_workspace, azdo_resources };
const domains: []const Suite = &.{ .codeidx_search, .tickets_sync, .credentials_workspace, .azdo_resources };

pub const Options = struct {
    suite: Suite = .all,
    seeds: usize = 1,
    seed: ?u64 = null,
    ops: usize = 24,
    shrink: bool = false,
    repetitions: usize = 2,
};
pub const RunOptions = Options;

pub const Failure = struct {
    suite: Suite,
    seed: u64,
    operation: ?usize = null,
    reason: []const u8,
    history: []const sim.OpHistory.Entry = &.{},
    minimized_operations: ?[]const usize = null,
    replay_mismatch: ?sim.SweepRunner.Mismatch = null,
};

pub const CoverageCount = struct { name: []const u8, count: u64 };
pub const Outcome = struct {
    suite: Suite,
    seed: u64,
    passed: bool,
    ops_run: usize,
    /// A compact identifier for humans; replay compares full canonical bytes.
    trace_hash: u64,
};

pub const SweepReport = struct {
    seeds_run: usize = 0,
    ops_run: usize = 0,
    failures: []const Failure = &.{},
    coverage_counts: []const CoverageCount = &.{},
    outcomes: []const Outcome = &.{},
    elapsed_ms: i64 = 0,
    arena: std.heap.ArenaAllocator,

    pub fn deinit(self: *SweepReport) void {
        self.arena.deinit();
        self.* = undefined;
    }

    pub fn jsonStringify(self: SweepReport, jw: *std.json.Stringify) !void {
        try jw.write(.{
            .seeds_run = self.seeds_run,
            .ops_run = self.ops_run,
            .failures = self.failures,
            .coverage_counts = self.coverage_counts,
            .outcomes = self.outcomes,
            .elapsed_ms = self.elapsed_ms,
        });
    }
};

pub fn formatJson(a: Allocator, report: SweepReport) ![]u8 {
    return std.json.Stringify.valueAlloc(a, report, .{});
}

pub fn formatText(a: Allocator, report: SweepReport) ![]u8 {
    var text = Io.Writer.Allocating.init(a);
    errdefer text.deinit();
    const w = &text.writer;
    try w.print("DST: {d} seeds, {d} operations, {d} failures ({d} ms)\n", .{ report.seeds_run, report.ops_run, report.failures.len, report.elapsed_ms });
    for (report.failures) |failure| {
        try w.print("  {s} seed={d}: {s}", .{ @tagName(failure.suite), failure.seed, failure.reason });
        if (failure.operation) |op| try w.print(" at op {d}", .{op});
        if (failure.replay_mismatch) |mismatch| {
            try w.print(" (repetition {d}", .{mismatch.repetition});
            switch (mismatch.reason) {
                .trace_offset => |offset| try w.print(", trace byte {d}", .{offset}),
                .verdict => try w.writeAll(", changed verdict"),
            }
            try w.writeByte(')');
        }
        try w.writeByte('\n');
        for (failure.history) |op| try w.print("    op {d}: {s}{s}{s}\n", .{
            op.time_ns, op.name, if (op.fault != null) " fault=" else "", if (op.fault) |kind| @tagName(kind) else "",
        });
        if (failure.minimized_operations) |ops| {
            try w.writeAll("    minimized operations:");
            for (ops) |op| try w.print(" {d}", .{op});
            try w.writeByte('\n');
        }
    }
    for (report.coverage_counts) |count| try w.print("  {s}: {d}\n", .{ count.name, count.count });
    return text.toOwnedSlice();
}

const Decision = struct { x: u64, y: u64, fault: ?sim.FaultKind };
const State = struct {
    a: Allocator,
    io: Io,
    coverage: sim.CoverageTracker = .{},
    history: sim.OpHistory,
    trace: Io.Writer.Allocating,
    operation: ?usize = null,
    decision: Decision = undefined,

    fn record(self: *State, name: []const u8) void {
        self.history.record(self.operation.?, name, self.decision.fault);
    }
    fn hit(self: *State, name: []const u8) !void {
        try self.coverage.record(self.a, name);
    }
};

const Scenario = struct {
    suite: Suite,
    io: Io,
    ops: usize,
    gpa: Allocator,
    out: Allocator,
    baseline: ?Outcome = null,
    failure: ?Failure = null,
    coverage: []const CoverageCount = &.{},

    fn simulate(self: *const Scenario, seed: u64, indices: ?[]const usize, state: *State) !void {
        // Split each suite and the fault stream from the user seed. A suite's
        // sequence is independent of selection, seed order, and shrink edits.
        const domain_seed = std.hash.Wyhash.hash(seed, @tagName(self.suite));
        var rng = sim.Rng.init(domain_seed);
        var faults = sim.FaultInjector.init(domain_seed ^ 0x97e83bd7aced4803, .{ .chance = 0.4 });
        var code: CodeScenario = .{};
        var ticket: TicketScenario = .{};
        var workspace: WorkspaceScenario = .{};
        defer code.deinit(self.io);
        defer ticket.deinit();
        defer workspace.deinit(self.io);
        var remaining = indices orelse &.{};
        for (0..self.ops) |i| {
            if (indices != null and remaining.len == 0) break;
            const decision: Decision = .{ .x = rng.next(), .y = rng.next(), .fault = faults.inject() };
            if (indices != null) {
                if (remaining[0] != i) continue;
                remaining = remaining[1..];
            }
            state.operation = i;
            state.decision = decision;
            // Every executed operation gets one history entry, even on failure.
            var step = std.heap.ArenaAllocator.init(self.gpa);
            defer step.deinit();
            const result = switch (self.suite) {
                .codeidx_search => code.run(state, step.allocator()),
                .tickets_sync => ticket.run(state, step.allocator()),
                .credentials_workspace => workspace.run(state, step.allocator()),
                .azdo_resources => runAzdo(state, step.allocator()),
                .all => unreachable,
            };
            const last = state.history.at(state.history.len - 1);
            try state.trace.writer.print("{d}:{x}:{x}:{s}:{s}:{s}\n", .{
                i,                                                       decision.x,                                      decision.y, last.name,
                if (decision.fault) |fault| @tagName(fault) else "none", if (result) |_| "ok" else |err| @errorName(err),
            });
            try result;
        }
    }

    fn replay(self: *Scenario, scratch: Allocator, seed: u64) !sim.SweepRunner.Observation {
        var storage: [16]sim.OpHistory.Entry = undefined;
        var state: State = .{ .a = scratch, .io = self.io, .history = .init(&storage), .trace = .init(scratch) };
        defer state.coverage.deinit(scratch);
        const result = self.simulate(seed, null, &state);
        const reason: ?[]const u8 = if (result) |_| null else |err| switch (err) {
            error.OutOfMemory => return err,
            else => @errorName(err),
        };
        try std.json.Stringify.value(state.coverage.counters.values(), .{}, &state.trace.writer);
        // Compare names too: two branches could increment different counters
        // with the same count and have identical values in insertion order.
        try std.json.Stringify.value(state.coverage.counters.keys(), .{}, &state.trace.writer);
        const trace = state.trace.written();
        if (self.baseline == null) {
            self.baseline = .{ .suite = self.suite, .seed = seed, .passed = reason == null, .ops_run = @intCast(state.history.total), .trace_hash = std.hash.Wyhash.hash(0, trace) };
            self.coverage = try copyCoverage(self.out, state.coverage);
            if (reason) |msg| {
                const history = try self.out.alloc(sim.OpHistory.Entry, state.history.len);
                for (history, 0..) |*entry, i| entry.* = state.history.at(i);
                self.failure = .{ .suite = self.suite, .seed = seed, .operation = state.operation, .reason = msg, .history = history };
            }
        }
        return .{ .passed = reason == null, .trace = trace };
    }

    const ShrinkContext = struct {
        scenario: *const Scenario,
        failure: Failure,
        gpa: Allocator,

        fn fails(self: @This(), indices: []const usize) !bool {
            var arena = std.heap.ArenaAllocator.init(self.gpa);
            defer arena.deinit();
            const a = arena.allocator();
            var slot: [1]sim.OpHistory.Entry = undefined;
            var state: State = .{ .a = a, .io = self.scenario.io, .history = .init(&slot), .trace = .init(a) };
            self.scenario.simulate(self.failure.seed, indices, &state) catch |err| {
                if (err == error.OutOfMemory) return err;
                return state.operation == self.failure.operation and eql(u8, @errorName(err), self.failure.reason);
            };
            return false;
        }
    };
};

fn copyCoverage(a: Allocator, tracker: sim.CoverageTracker) ![]const CoverageCount {
    const out = try a.alloc(CoverageCount, tracker.counters.count());
    for (tracker.counters.keys(), tracker.counters.values(), out) |name, count, *slot| {
        slot.* = .{ .name = try a.dupe(u8, name), .count = count };
    }
    std.mem.sortUnstable(CoverageCount, out, {}, struct {
        fn less(_: void, x: CoverageCount, y: CoverageCount) bool {
            return std.mem.lessThan(u8, x.name, y.name);
        }
    }.less);
    return out;
}

/// Logical counts and outcomes exclude replay/shrink work. Each seed is
/// replayed from fresh state; elapsed_ms is intentionally not deterministic.
/// `seed` selects one exact seed; otherwise run 1..seeds inclusive.
pub fn runSuite(gpa: Allocator, io: Io, opts: Options) !SweepReport {
    if (opts.ops == 0 or opts.ops > 10_000) return error.InvalidOperationCount;
    if (opts.repetitions < 2 or opts.repetitions > 100) return error.InvalidRepetitionCount;
    const nseeds = if (opts.seed != null) 1 else opts.seeds;
    if (nseeds == 0 or nseeds > 10_000) return error.InvalidSeedCount;
    const started = Io.Clock.awake.now(io);
    var report: SweepReport = .{ .arena = std.heap.ArenaAllocator.init(gpa) };
    errdefer report.deinit();
    const out = report.arena.allocator();
    var failures: std.ArrayList(Failure) = .empty;
    var outcomes: std.ArrayList(Outcome) = .empty;
    var coverage: sim.CoverageTracker = .{};
    defer coverage.deinit(gpa);
    const runner: sim.SweepRunner = .{ .repetitions = opts.repetitions };
    for (0..nseeds) |i| {
        const seed = opts.seed orelse sim.default_seed + i;
        for (domains) |suite| {
            if (opts.suite != .all and opts.suite != suite) continue;
            var scratch = std.heap.ArenaAllocator.init(gpa);
            defer scratch.deinit();
            const a = scratch.allocator();
            var scenario: Scenario = .{ .suite = suite, .io = io, .ops = opts.ops, .gpa = gpa, .out = a };
            const sweep = try runner.run(gpa, &.{seed}, &scenario, Scenario.replay);
            var outcome = scenario.baseline.?;
            if (sweep == .mismatch) {
                outcome.passed = false;
                try failures.append(out, .{ .suite = suite, .seed = seed, .reason = "ReplayMismatch", .replay_mismatch = sweep.mismatch });
            }
            try outcomes.append(out, outcome);
            report.ops_run += outcome.ops_run;
            for (scenario.coverage) |count| {
                try coverage.record(gpa, count.name);
                coverage.counters.getPtr(count.name).?.* += count.count - 1;
            }
            if (scenario.failure) |original| {
                var failure = original;
                failure.history = try out.dupe(sim.OpHistory.Entry, original.history);
                if (opts.shrink and sweep == .complete) {
                    const initial = try a.alloc(usize, original.operation.? + 1);
                    for (initial, 0..) |*ordinal, index| ordinal.* = index;
                    failure.minimized_operations = try sim.Shrinker.minimize(out, initial, Scenario.ShrinkContext{ .scenario = &scenario, .failure = original, .gpa = gpa }, Scenario.ShrinkContext.fails);
                }
                try failures.append(out, failure);
            }
        }
        report.seeds_run += 1;
    }
    report.coverage_counts = try copyCoverage(out, coverage);
    report.outcomes = outcomes.items;
    report.failures = failures.items;
    report.elapsed_ms = started.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
    return report;
}

const Sandbox = struct {
    parent: Io.Dir,
    dir: Io.Dir,
    name: [32]u8,

    fn init(io: Io) !Sandbox {
        const parent = try Io.Dir.openDirAbsolute(io, "/tmp", .{});
        errdefer parent.close(io);
        // Randomness is exclusively for host resource ownership, never an
        // input to the simulated decisions, oracle, or canonical trace.
        for (0..16) |_| {
            var bytes: [16]u8 = undefined;
            io.random(&bytes);
            const name = std.fmt.bytesToHex(bytes, .lower);
            parent.createDir(io, &name, .fromMode(0o700)) catch |err| switch (err) {
                error.PathAlreadyExists => continue,
                else => return err,
            };
            errdefer parent.deleteTree(io, &name) catch {};
            return .{ .parent = parent, .dir = try parent.openDir(io, &name, .{ .iterate = true, .follow_symlinks = false }), .name = name };
        }
        return error.TempNameExhausted;
    }

    fn deinit(self: Sandbox, io: Io) void {
        self.dir.close(io);
        defer self.parent.close(io);
        self.parent.deleteTree(io, &self.name) catch |err|
            std.log.scoped(.dst).warn("sandbox cleanup failed: {s}", .{@errorName(err)});
    }
};

fn jsonField(value: Json, name: []const u8) ?Json {
    return if (value == .object) value.object.get(name) else null;
}

fn jsonString(value: Json, name: []const u8, expected: []const u8) bool {
    const found = jsonField(value, name) orelse return false;
    return found == .string and eql(u8, found.string, expected);
}

const CodeScenario = struct {
    box: ?Sandbox = null,
    db: ?sqlite.Db = null,
    files: [5]?Document = @splat(null),
    paths: [5][]const u8 = .{ "a.txt", "b.txt", "c.txt", "d.txt", "e.txt" },
    repo: []const u8 = "",
    segments: []const u8 = "",
    published: bool = false,

    const Document = struct { variant: u64, serial: usize };
    const Query = enum { substring, exact, suffix, absent };
    const Action = enum { create, edit, delete, unchanged };

    fn deinit(self: *CodeScenario, io: Io) void {
        if (self.db) |*db| db.close();
        if (self.box) |box| box.deinit(io);
    }

    fn gitInit(a: Allocator, runner: git.Runner, repo: []const u8) !void {
        const result = try runner.run(a, repo, &.{ "init", "--quiet", "--template=", "--initial-branch=main" });
        defer result.deinit(a);
        if (!result.term.success()) return error.GitInitFailed;
    }

    fn lines(doc: Document, serial_line: []const u8) [3][]const u8 {
        return switch (doc.variant) {
            0 => .{ "alpha", serial_line, "omega" },
            1 => .{ "Needle", serial_line, "prefix:NEEDLE!" },
            2 => .{ serial_line, "needle_suffix", "omega" },
            3 => .{ serial_line, "(needle)", "omega" },
            else => unreachable,
        };
    }

    /// Independent oracle: expected line numbers follow from the fixture's
    /// symbolic variant and query type, not a rescan using production logic.
    fn matching(variant: u64, query: Query) []const usize {
        return switch (query) {
            .absent => &.{},
            .suffix => if (variant == 2) &.{2} else &.{},
            .exact => switch (variant) {
                1 => &.{ 1, 3 },
                3 => &.{2},
                else => &.{},
            },
            .substring => switch (variant) {
                1 => &.{ 1, 3 },
                2, 3 => &.{2},
                else => &.{},
            },
        };
    }

    fn verify(self: *const CodeScenario, a: Allocator, groups: []const codequery.FileGroup, query: Query) !void {
        var index: usize = 0;
        for (self.paths, self.files) |path, entry| {
            const doc = entry orelse continue;
            const hits = matching(doc.variant, query);
            if (hits.len == 0) continue;
            if (index >= groups.len) return error.CodeMissingFile;
            const group = groups[index];
            index += 1;
            if (!eql(u8, group.file, path) or !eql(usize, group.lines, hits)) return error.CodeMatchCoordinates;
            if (group.line_texts.len != hits.len or group.definitions.len != 0) return error.CodeMatchShape;
            const source = lines(doc, try std.fmt.allocPrint(a, "stamp {d}", .{doc.serial}));
            for (hits, group.line_texts) |line, text| {
                if (!eql(u8, source[line - 1], text)) return error.CodeMatchText;
            }
        }
        if (index != groups.len) return error.CodeExtraFile;
    }

    fn fileId(db: *const sqlite.Db, path: []const u8) !?i64 {
        var stmt = try db.prepare("SELECT id FROM code_files WHERE path=?");
        defer stmt.finalize();
        try stmt.bindText(1, path);
        if (try stmt.step() == .done) return null;
        return stmt.columnInt(0);
    }

    fn verifyWrites(db: *const sqlite.Db, sql: []const u8, id: ?i64) !void {
        var stmt = try db.prepare(sql);
        defer stmt.finalize();
        const found = try stmt.step();
        if (id) |expected| {
            if (found != .row or stmt.columnInt(0) != expected or try stmt.step() != .done) return error.CodeWrongFileRewritten;
        } else if (found != .done) return error.CodeUnexpectedChunkRewrite;
    }

    fn run(self: *CodeScenario, s: *State, a: Allocator) !void {
        const slot = s.decision.x % self.files.len;
        const action: Action = if ((s.decision.x >> 8) % 5 == 0) .unchanged else if (self.files[slot] == null) .create else if ((s.decision.x >> 16) % 3 == 0) .delete else .edit;
        const op_name = switch (action) {
            .create => "codeidx_search.create",
            .edit => "codeidx_search.edit",
            .delete => "codeidx_search.delete",
            .unchanged => "codeidx_search.unchanged",
        };
        s.record(op_name);
        var env = std.process.Environ.Map.init(a);
        defer env.deinit();
        try env.put("GIT_CONFIG_NOSYSTEM", "1");
        try env.put("GIT_CONFIG_GLOBAL", "/dev/null");
        const process: git.ProcessRunner = .{ .io = s.io, .environ_map = &env };
        const runner = process.runner();
        if (self.box == null) {
            self.box = try Sandbox.init(s.io);
            const root = self.box.?.dir;
            try root.createDir(s.io, "repo", .default_dir);
            var path_storage: [Io.Dir.max_path_bytes]u8 = undefined;
            const base = path_storage[0..try root.realPath(s.io, &path_storage)];
            self.repo = try std.fs.path.join(s.a, &.{ base, "repo" });
            self.segments = try std.fs.path.join(s.a, &.{ base, "segments" });
            try gitInit(a, runner, self.repo);
            self.db = try sqlite.Db.openMemory();
            try self.db.?.initSchema();
            // Observe actual analysis writes, independent of IndexStats. An
            // unchanged file may be stat-verified but must not be reindexed.
            try self.db.?.exec(
                \\CREATE TEMP TABLE dst_chunk_inserts(file_id INTEGER NOT NULL);
                \\CREATE TEMP TABLE dst_chunk_deletes(file_id INTEGER NOT NULL);
                \\CREATE TEMP TRIGGER dst_index_insert AFTER INSERT ON main.code_chunks
                \\BEGIN INSERT INTO dst_chunk_inserts VALUES(new.file_id); END;
                \\CREATE TEMP TRIGGER dst_index_delete AFTER DELETE ON main.code_chunks
                \\BEGIN INSERT INTO dst_chunk_deletes VALUES(old.file_id); END;
            );
        }
        const db = &self.db.?;
        try db.exec("DELETE FROM dst_chunk_inserts; DELETE FROM dst_chunk_deletes");
        const old_id = try fileId(db, self.paths[slot]);
        const dir = try self.box.?.dir.openDir(s.io, "repo", .{});
        defer dir.close(s.io);
        switch (action) {
            .create, .edit => {
                const doc: Document = .{ .variant = s.decision.y % 4, .serial = s.operation.? };
                const source = lines(doc, try std.fmt.allocPrint(a, "stamp {d}", .{doc.serial}));
                const bytes = try std.fmt.allocPrint(a, "{s}\n{s}\n{s}\n", .{ source[0], source[1], source[2] });
                try dir.writeFile(s.io, .{ .sub_path = self.paths[slot], .data = bytes });
                self.files[slot] = doc;
            },
            .delete => {
                try dir.deleteFile(s.io, self.paths[slot]);
                self.files[slot] = null;
            },
            .unchanged => {},
        }
        const lost = self.published and s.decision.fault == .drop;
        if (lost) try self.box.?.dir.deleteTree(s.io, "segments");
        var present: usize = 0;
        for (self.files) |item| present += @intFromBool(item != null);
        const changed: usize = if (self.published) @intFromBool(action == .create or action == .edit) else present;
        const removed: usize = @intFromBool(action == .delete);
        const stats = try codeidx.indexRepo(a, s.io, &self.db.?, self.segments, self.repo, .{ .git_runner = runner });
        if (stats.indexed_files != changed or stats.deleted_files != removed or stats.total_files != present or
            stats.skipped_files != present - changed or stats.incremental != self.published or stats.rebuilt_full == self.published)
            return error.CodeIncrementalCounts;
        const inserted_id = if (changed != 0) (try fileId(db, self.paths[slot])) orelse return error.CodeMissingFileWrite else null;
        try verifyWrites(db, "SELECT DISTINCT file_id FROM dst_chunk_inserts", inserted_id);
        try verifyWrites(db, "SELECT DISTINCT file_id FROM dst_chunk_deletes", if (action == .edit or action == .delete) old_id orelse return error.CodeMissingOldRow else null);
        self.published = true;
        // Explicitly open the index, so a no-segment scan cannot make this
        // check vacuously pass when publication or artifact recovery fails.
        var segment = try codeidx.openSearchIndex(a, s.io, &self.db.?, self.segments, self.repo);
        segment.deinit();
        const query: Query = @fromBackingInt(@intCast((s.decision.y >> 8) % 4));
        const needle = switch (query) {
            .substring, .exact => "nEeDlE",
            .suffix => "NEEDLE_suffix",
            .absent => "never-present",
        };
        const ctx: codequery.Context = .{ .repo_path = self.repo, .db = &self.db.?, .seg_dir = self.segments, .git_runner = runner };
        for ([_]bool{ false, true }) |no_db| {
            var result = try codequery.search(a, s.io, ctx, .{ .query = needle, .exact = query == .exact, .no_db = no_db });
            defer result.deinit();
            try self.verify(a, result.file_groups, query);
        }
        try s.hit(op_name);
        if (lost) try s.hit("codeidx_search.lost_artifact_recovery");
        if (query == .exact) try s.hit("codeidx_search.exact_boundary");
        if (query != .absent) for (self.files) |entry| {
            if (entry != null and matching(entry.?.variant, query).len > 0) {
                try s.hit("codeidx_search.nonempty_search");
                break;
            }
        };
        try s.hit("codeidx_search.incremental_counts");
        try s.hit("codeidx_search.differential_search");
    }
};

const WorkspaceScenario = struct {
    box: ?Sandbox = null,
    roots: [2][]const u8 = undefined,
    ids: [2][]const u8 = .{ "workspace-a", "workspace-b" },
    last_rotation: [2]?usize = @splat(null),
    memory: ?ObservedStore = null,
    const origins: [2][]const u8 = .{ "https://alpha.example.test", "https://beta.example.test:8443" };
    const initial_secrets: [2][]const u8 = .{ "synthetic-alpha", "synthetic-beta" };
    const allowed_urls: [2][]const u8 = .{ "https://ALPHA.example.test:443/api", "https://BETA.example.test:8443/api" };
    const downgraded_urls: [2][]const u8 = .{ "http://alpha.example.test/api", "http://beta.example.test:8443/api" };
    const wrong_ports: [2][]const u8 = .{ "https://alpha.example.test:8443/api", "https://beta.example.test/api" };

    fn deinit(self: *WorkspaceScenario, io: Io) void {
        if (self.memory) |*store| store.memory.deinit();
        if (self.box) |box| box.deinit(io);
    }

    // Instrument the production in-memory backend to detect unauthorized
    // reads even if a credential would subsequently be denied at dispatch.
    const ObservedStore = struct {
        memory: cred.MemoryStore,
        reads: usize = 0,

        pub fn get(self: *ObservedStore, a: Allocator, account: []const u8) cred.StoreError!cred.SecretString {
            self.reads += 1;
            return self.memory.get(a, account);
        }
        pub fn set(self: *ObservedStore, account: []const u8, value: []const u8) cred.StoreError!void {
            return self.memory.set(account, value);
        }
        pub fn delete(self: *ObservedStore, account: []const u8) cred.StoreError!void {
            return self.memory.delete(account);
        }
        pub fn listAccounts(self: *ObservedStore, a: Allocator) cred.StoreError![][]u8 {
            return self.memory.listAccounts(a);
        }
    };

    fn rotation(a: Allocator, op: usize) ![]const u8 {
        return std.fmt.allocPrint(a, "synthetic-rotation-{d}", .{op});
    }

    const Audit = struct {
        allowed: usize = 0,
        denied: usize = 0,
        lookup_failed: usize = 0,

        fn emit(context: ?*anyopaque, event: cred.AuditEvent) void {
            const self: *Audit = @ptrCast(@alignCast(context.?));
            switch (event) {
                .access => self.allowed += 1,
                .denied => self.denied += 1,
                .lookup_failed => self.lookup_failed += 1,
            }
        }
    };

    fn run(self: *WorkspaceScenario, s: *State, a: Allocator) !void {
        const explicit = (s.decision.x & 3) == 0;
        const environmental = (s.decision.x & 12) != 0;
        const cli_index = (s.decision.x >> 4) & 1;
        const cwd_index = (s.decision.x >> 5) & 1;
        // Conflicting lower-priority selectors are deliberate.
        const env_index = if (explicit) 1 - cli_index else 1 - cwd_index;
        const expected = if (explicit) cli_index else if (environmental) env_index else cwd_index;
        const source: config.WorkspaceSource = if (explicit) .explicit else if (environmental) .environment else .cwd;
        const op_name = switch (source) {
            .explicit => "credentials_workspace.explicit",
            .environment => "credentials_workspace.environment",
            .cwd => "credentials_workspace.cwd",
        };
        s.record(op_name);
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        if (self.box == null) {
            self.box = try Sandbox.init(s.io);
            const dir = self.box.?.dir;
            var path_storage: [Io.Dir.max_path_bytes]u8 = undefined;
            const base = path_storage[0..try dir.realPath(s.io, &path_storage)];
            const store: config.Store = .{ .io = s.io, .home = dir };
            for (self.ids, 0..) |id, i| {
                try dir.createDir(s.io, id, .default_dir);
                self.roots[i] = try std.fs.path.join(s.a, &.{ base, id });
                _ = try store.initWorkspace(&arena, .{ .id = id, .uuid = id, .name = id, .root_dir = self.roots[i], .provider = "azdo", .org_url = origins[i] });
            }
        }
        const store: config.Store = .{ .io = s.io, .home = self.box.?.dir };
        var env = std.process.Environ.Map.init(a);
        defer env.deinit();
        if (environmental) try env.put(config.workspace_environment_variable, self.ids[env_index]);
        const selected = (try store.resolveFromEnvironment(&arena, if (explicit) self.ids[cli_index] else null, &env, self.roots[cwd_index])) orelse return error.WorkspaceMissing;
        if (selected.source != source or !eql(u8, selected.workspace.id, self.ids[expected]) or
            !eql(u8, selected.workspace.org_url, origins[expected]) or !eql(u8, selected.workspace.root_dir, self.roots[expected]))
            return error.WorkspacePrecedence;
        if (self.memory == null) {
            self.memory = .{ .memory = cred.MemoryStore.init(s.a) };
            for (self.ids, initial_secrets) |id, value| try self.memory.?.set(id, value);
        }
        const credentials = cred.CredentialStore.from(ObservedStore, &self.memory.?);
        // Simulate credential rotation under the resolved workspace account.
        const current_secret = try rotation(a, s.operation.?);
        try credentials.set(selected.workspace.id, current_secret);
        self.last_rotation[expected] = s.operation.?;
        var untouched = try credentials.get(a, self.ids[1 - expected]);
        defer untouched.deinit();
        const other_secret = if (self.last_rotation[1 - expected]) |ordinal| try rotation(a, ordinal) else initial_secrets[1 - expected];
        if (!eql(u8, untouched.reveal(), other_secret)) return error.WorkspaceCredentialIsolation;
        const binding: cred.CredentialBinding = .{ .account = selected.workspace.id, .origin = selected.workspace.org_url };
        const variant: u64 = if (s.decision.fault) |kind| 1 + @as(u64, @backingInt(kind)) % 3 else s.decision.y % 4;
        const request_url = switch (variant) {
            0 => allowed_urls[expected],
            1 => allowed_urls[1 - expected],
            2 => downgraded_urls[expected],
            3 => wrong_ports[expected],
            else => unreachable,
        };
        const wanted: ?cred.OriginError = switch (variant) {
            0 => null,
            2 => error.InsecureOrigin,
            else => error.OriginMismatch,
        };
        if (cred.validateCredentialOrigin(binding.origin, request_url)) |_| {
            if (wanted != null) return error.CredentialOriginUnexpectedAccept;
        } else |err| if (wanted == null or err != wanted.?) return error.CredentialOriginUnexpectedDenial;
        var audit: Audit = .{};
        self.memory.?.reads = 0;
        if (credentials.getForRequest(a, binding, request_url, .{ .context = &audit, .callback = Audit.emit })) |found| {
            var secret = found;
            defer secret.deinit();
            if (wanted != null or !eql(u8, secret.reveal(), current_secret) or self.memory.?.reads != 1 or audit.allowed != 1 or audit.denied != 0)
                return error.CredentialDispatchAllowed;
        } else |err| {
            if (wanted == null or err != wanted.? or self.memory.?.reads != 0 or audit.denied != 1 or audit.allowed != 0 or audit.lookup_failed != 0)
                return error.CredentialDispatchDenied;
        }
        try s.hit(op_name);
        try s.hit(switch (variant) {
            0 => "credentials_workspace.same_origin",
            1 => "credentials_workspace.cross_origin_denied",
            2 => "credentials_workspace.downgrade_denied",
            3 => "credentials_workspace.port_mismatch_denied",
            else => unreachable,
        });
        try s.hit("credentials_workspace.isolation");
    }
};

const TicketScenario = struct {
    db: ?sqlite.Db = null,
    versions: [2]std.ArrayList(Version) = @splat(.empty),
    const origin = "https://dev.azure.com/dst-org";
    const wit = origin ++ "/DST/_apis/wit/";
    const ids: [2][]const u8 = .{ "1", "2" };
    const stems: [2][]const u8 = .{ "leftv", "rightv" };
    const date_base = "2026-04-04T10:00:00";
    const detail_size = 100;

    const Version = struct {
        stamp: usize,
        priority: u32,
        active: bool,
        linked: bool,

        fn date(v: Version, a: Allocator) ![]const u8 {
            return dateFor(a, v.stamp);
        }
        fn word(v: Version, a: Allocator, id: usize) ![]const u8 {
            return std.fmt.allocPrint(a, "{s}{d}", .{ stems[id], v.stamp });
        }
        fn state(v: Version) []const u8 {
            return if (v.active) "Active" else "New";
        }
    };

    fn dateFor(a: Allocator, stamp: usize) ![]const u8 {
        return std.fmt.allocPrint(a, date_base ++ ".{d:0>9}Z", .{stamp});
    }

    fn deinit(self: *TicketScenario) void {
        if (self.db) |*db| db.close();
        // Version storage is allocated from the per-replay arena.
    }

    const Transport = struct {
        committed: [2][]const Version,
        candidates: [2]Version,
        fault: ?sim.FaultKind,
        sessions: [2]usize = @splat(0),
        completed: [2]bool = @splat(false),
        injected: bool = false,
        unexpected: bool = false,

        fn azure(self: *Transport) providers.Provider {
            return .{
                .http_client = .{ .kind = .azdo, .configured_origin = origin, .transport = .{ .context = self, .fetch_fn = fetch } },
                .scope = .{ .azdo = .{ .project = "DST" } },
            };
        }
        fn bad(self: *Transport) net.FetchError {
            self.unexpected = true;
            return error.InvalidRequest;
        }
        fn fetch(context: *anyopaque, a: Allocator, opt: net.FetchOptions, diag: *net.RequestDiagnostic) net.FetchError!providers.Transport.Response {
            const self: *Transport = @ptrCast(@alignCast(context));
            if (opt.method == .POST and eql(u8, opt.url, wit ++ "wiql?$top=1000&api-version=7.1") and opt.payload != null)
                return .{ .status = .ok, .body = try a.dupe(u8, "{\"workItems\":[{\"id\":1},{\"id\":2}]}") };
            if (opt.method != .GET or opt.payload != null) return self.bad();
            if (eql(u8, opt.url, wit ++ "workitems?ids=1,2&errorPolicy=Fail&api-version=7.1")) {
                const left = try itemJson(a, self.candidates[0], 0);
                defer a.free(left);
                const right = try itemJson(a, self.candidates[1], 1);
                defer a.free(right);
                return .{ .status = .ok, .body = try std.fmt.allocPrint(a, "{{\"value\":[{s},{s}]}}", .{ left, right }) };
            }
            const relative = if (std.mem.startsWith(u8, opt.url, wit ++ "workitems/")) opt.url[(wit ++ "workitems/").len..] else return self.bad();
            if (relative.len < 2 or (relative[0] != '1' and relative[0] != '2')) return self.bad();
            const id: usize = relative[0] - '1';
            const endpoint = relative[1..];
            const current = self.candidates[id];
            const prior = self.committed[id];
            if (eql(u8, endpoint, "/comments?api-version=7.1-preview.4&$top=100")) {
                self.sessions[id] += 1;
                const title = try current.word(a, id);
                defer a.free(title);
                return .{ .status = .ok, .body = try std.fmt.allocPrint(a, "{{\"comments\":[{{\"id\":77,\"text\":\"{s}\"}}]}}", .{title}) };
            }
            const page_url = "/updates?api-version=7.1&$top=100&$skip=";
            if (std.mem.startsWith(u8, endpoint, page_url)) {
                const skip = std.fmt.parseInt(usize, endpoint[page_url.len..], 10) catch return self.bad();
                var body = Io.Writer.Allocating.init(a);
                errdefer body.deinit();
                body.writer.writeAll("{\"value\":[") catch return error.OutOfMemory;
                const extra = prior.len == 0 or current.stamp != prior[prior.len - 1].stamp;
                const len = prior.len + @intFromBool(extra);
                if (skip > len) return self.bad();
                for (skip..@min(len, skip + detail_size)) |i| {
                    const version = if (i == prior.len) current else prior[i];
                    const changed = try version.date(a);
                    defer a.free(changed);
                    const title = try version.word(a, id);
                    defer a.free(title);
                    if (i != skip) body.writer.writeByte(',') catch return error.OutOfMemory;
                    body.writer.print("{{\"rev\":{d},\"fields\":{{", .{i + 1}) catch return error.OutOfMemory;
                    if (i == 0) body.writer.print("\"System.CreatedDate\":{{\"newValue\":\"{s}\"}},", .{changed}) catch return error.OutOfMemory;
                    body.writer.print("\"System.ChangedDate\":{{\"newValue\":\"{s}\"}},\"System.Title\":{{\"newValue\":\"{s}\"}},\"System.State\":{{\"newValue\":\"{s}\"}},\"Priority\":{{\"newValue\":{d}}}}}}}", .{ changed, title, version.state(), version.priority }) catch return error.OutOfMemory;
                }
                body.writer.writeAll("]}") catch return error.OutOfMemory;
                return .{ .status = .ok, .body = try body.toOwnedSlice() };
            }
            if (eql(u8, endpoint, "?$expand=relations&api-version=7.1")) {
                if (id == 1 and self.fault != null) {
                    // Both item rows and the first item's details were written
                    // in the real transaction before this injected failure.
                    self.injected = true;
                    return transportFault(self.fault.?, diag);
                }
                self.completed[id] = true;
                return .{ .status = .ok, .body = if (current.linked)
                    try std.fmt.allocPrint(a, "{{\"id\":{s},\"relations\":[{{\"rel\":\"Parent\",\"url\":\"" ++ origin ++ "/_apis/wit/workItems/{s}\"}}]}}", .{ ids[id], ids[1 - id] })
                else
                    try std.fmt.allocPrint(a, "{{\"id\":{s}}}", .{ids[id]}) };
            }
            return self.bad();
        }

        fn itemJson(a: Allocator, v: Version, id: usize) Allocator.Error![]const u8 {
            const timestamp = try v.date(a);
            defer a.free(timestamp);
            const title = try v.word(a, id);
            defer a.free(title);
            return std.fmt.allocPrint(a, "{{\"id\":{s},\"fields\":{{\"System.Title\":\"{s}\",\"System.Description\":\"orbit tracker\",\"System.State\":\"{s}\",\"System.WorkItemType\":\"Task\",\"Microsoft.VSTS.Common.Priority\":{d},\"System.ChangedDate\":\"{s}\"}}}}", .{ ids[id], title, v.state(), v.priority, timestamp });
        }
    };

    fn snapshot(a: Allocator, db: *const sqlite.Db, ns: tickets.Namespace, id: usize, versions: []const Version, cutoff: usize, complete: bool) !void {
        const until = try dateFor(a, cutoff);
        var result = try tickets.getTicketHistory(a, db, ns, ids[id], until);
        defer result.deinit();
        const observed = result.value.snapshot orelse return error.TicketSnapshotMissing;
        var eligible: usize = 0;
        for (versions) |v| {
            if (v.stamp <= cutoff) eligible += 1;
        }
        const status: @TypeOf(observed.status) = if (!complete) .incomplete else if (eligible == 0) .not_yet_created else .reconstructed;
        if (result.value.publication_complete != complete or result.value.revisions.len != eligible or
            observed.status != status or !eql(u8, observed.until, until))
            return error.TicketSnapshotStatus;
        for (result.value.revisions, 0..) |revision, i| {
            const expected = versions[eligible - i - 1];
            if (revision.rev != eligible - i or revision.changed_at == null or !eql(u8, revision.changed_at.?, try expected.date(a)))
                return error.TicketSnapshotRevision;
        }
        if (eligible == 0) {
            if (observed.fields != .object or observed.fields.object.count() != 0) return error.TicketSnapshotFutureFields;
        } else {
            const expected = versions[eligible - 1];
            const priority = jsonField(observed.fields, "Priority") orelse return error.TicketSnapshotPriority;
            if (priority != .integer or priority.integer != expected.priority or
                !jsonString(observed.fields, "System.Title", try expected.word(a, id)) or
                !jsonString(observed.fields, "System.State", expected.state()) or
                !jsonString(observed.fields, "System.ChangedDate", try expected.date(a))) return error.TicketSnapshotFields;
        }
    }

    fn fts(a: Allocator, db: *const sqlite.Db, ns: tickets.Namespace, query: []const u8, id: ?usize, title: []const u8) !void {
        var result = try tickets.searchTickets(a, db, ns, query, .{});
        defer result.deinit();
        if (result.value.len != @as(usize, @intFromBool(id != null))) return error.TicketFtsCount;
        if (id) |i| {
            if (!eql(u8, result.value[0].id, ids[i]) or !eql(u8, result.value[0].title, title)) return error.TicketFtsRow;
        }
    }

    fn run(self: *TicketScenario, s: *State, a: Allocator) !void {
        const initial = self.versions[0].items.len == 0;
        const full = initial or (s.decision.x & 3) == 0;
        const fault = if (initial) null else s.decision.fault;
        const op_name = if (full) "tickets_sync.full" else "tickets_sync.incremental";
        s.record(op_name);
        if (self.db == null) self.db = try sqlite.Db.openMemory();
        const db = &self.db.?;
        const committed = [2][]const Version{ self.versions[0].items, self.versions[1].items };
        var mock: Transport = .{ .committed = committed, .candidates = undefined, .fault = fault };
        var prior: [2]?Version = @splat(null);
        for (0..2) |i| {
            if (!initial) prior[i] = committed[i][committed[i].len - 1];
            const changes = initial or i == 0 or fault != null or (s.decision.x & 8) != 0;
            mock.candidates[i] = if (changes) .{
                .stamp = s.operation.? * 2 + 2 - i,
                .priority = @intCast((s.decision.y >> @as(u6, @intCast(8 * i))) % 5),
                .active = (s.decision.y & (@as(u64, 32) << @as(u6, @intCast(i)))) != 0,
                .linked = (s.decision.y & (@as(u64, 128) << @as(u6, @intCast(i)))) != 0,
            } else prior[i].?;
        }
        const client = mock.azure();
        const ns = try tickets.providerNamespace(a, client);
        const sync = tickets.syncTickets(a, db, client, .{ .full = full, .detail_pages = .{ .max_pages = 100 } });
        if (mock.unexpected) return error.TicketUnexpectedTransportCall;
        const unchanged = !initial and mock.candidates[1].stamp == prior[1].?.stamp;
        if (fault == null) {
            const result = try sync;
            const skipped = !full and unchanged;
            if (result.full != full or result.listed != 2 or result.skipped != @as(usize, @intFromBool(skipped)) or result.synced != (if (skipped) @as(usize, 1) else 2) or
                mock.sessions[0] != 1 or !mock.completed[0] or mock.sessions[1] != @as(usize, @intFromBool(!skipped)) or mock.completed[1] == skipped)
                return error.TicketSyncAccounting;
            for (&self.versions, mock.candidates, prior) |*history, candidate, previous| {
                if (previous == null or candidate.stamp != previous.?.stamp) try history.append(s.a, candidate);
            }
            if (skipped) try s.hit("tickets_sync.incremental_skip");
        } else {
            if (sync) |_| return error.TicketFaultPublished else |err| if (err != error.ProviderFailure) return err;
            if (!mock.injected or !mock.completed[0] or mock.sessions[1] != 1 or mock.completed[1]) return error.TicketFaultNotMidSync;
        }
        var stats = try tickets.getStats(a, db, ns);
        defer stats.deinit();
        const current = [2]Version{ self.versions[0].getLast(), self.versions[1].getLast() };
        if (stats.value.publication_complete != (fault == null) or stats.value.tickets != 2 or stats.value.comments != 2 or
            stats.value.revisions != self.versions[0].items.len + self.versions[1].items.len or
            stats.value.relations != @as(i64, @intFromBool(current[0].linked)) + @as(i64, @intFromBool(current[1].linked)) or
            !eql(u8, stats.value.checkpoint orelse return error.TicketCheckpointMissing, try current[0].date(a))) return error.TicketPublishedStats;
        var list = try tickets.listTickets(a, db, ns, .{});
        defer list.deinit();
        var shared = try tickets.searchTickets(a, db, ns, "orbit AND tracker", .{});
        defer shared.deinit();
        if (list.value.len != 2 or shared.value.len != 2) return error.TicketSearchListParity;
        var seen_list: u8 = 0;
        var seen_search: u8 = 0;
        for (list.value, shared.value) |left, right| {
            for (ids, 0..) |id, i| {
                const bit = @as(u8, 1) << @as(u3, @intCast(i));
                if (eql(u8, id, left.id)) {
                    if (!eql(u8, left.title, try current[i].word(a, i))) return error.TicketListState;
                    seen_list |= bit;
                }
                if (eql(u8, id, right.id)) {
                    if (!eql(u8, right.title, try current[i].word(a, i))) return error.TicketSearchState;
                    seen_search |= bit;
                }
            }
        }
        if (seen_list != 3 or seen_search != 3) return error.TicketSearchListParity;
        for (current, 0..) |v, i| {
            const title = try v.word(a, i);
            var info = try tickets.getTicketInfo(a, db, ns, ids[i]);
            defer info.deinit();
            if (!eql(u8, info.value.ticket.title, title) or !eql(u8, info.value.ticket.state, v.state()) or info.value.ticket.priority != v.priority or
                info.value.comments.len != 1 or !eql(u8, info.value.comments[0].body, title) or info.value.publication_complete != (fault == null))
                return error.TicketPublishedDetails;
            var outgoing: usize = 0;
            for (info.value.relations) |relation| {
                if (relation.direction != .outgoing) continue;
                if (!eql(u8, relation.target_id, ids[1 - i]) or relation.provenance != .resolved_local) return error.TicketRelationSnapshot;
                outgoing += 1;
            }
            if (outgoing != @intFromBool(v.linked)) return error.TicketRelationSnapshot;
            try fts(a, db, ns, title, i, title);
            const absent = if (fault != null) mock.candidates[i] else prior[i];
            if (absent) |stale| if (stale.stamp != v.stamp) try fts(a, db, ns, try stale.word(a, i), null, "");
            const history = self.versions[i].items;
            try snapshot(a, db, ns, i, history, mock.candidates[i].stamp, fault == null);
            try snapshot(a, db, ns, i, history, v.stamp - 1, fault == null);
            if (history.len > 1) try s.hit("tickets_sync.as_of_historical");
        }
        if (fault != null) try s.hit("tickets_sync.rollback");
        try s.hit(op_name);
        try s.hit("tickets_sync.fts_parity");
        try s.hit("tickets_sync.as_of_snapshot");
    }
};

const AzdoTransport = struct {
    fault: ?sim.FaultKind,
    action: Action,
    old_present: bool = true,
    new_present: bool = false,
    old_grant: bool = false,
    restored: bool = false,
    old_policy_reads: usize = 0,
    old_policy_omitted: bool = false,
    destination_verified: bool = false,
    authorization_patches: usize = 0,
    restoration_patches: usize = 0,
    deletes: usize = 0,
    unsafe_delete: bool = false,
    puts: usize = 0,
    valid_put: bool = false,
    applied_put: bool = false,
    unexpected: bool = false,
    injected: bool = false,

    const Action = enum { replace, authorize, delete, secret };
    const origin = "https://dev.azure.com/dst-org";
    const project = origin ++ "/DST/_apis/";
    const old_id = "11223344-2233-4455-6677-8899aabbccdd";
    const new_id = "22113344-2233-4455-6677-8899aabbccdd";
    const project_id = "33221144-2233-4455-6677-8899aabbccdd";
    const preview = "api-version=7.1-preview.1";
    const api = "api-version=7.1";
    const files = project ++ "distributedtask/securefiles";
    const permissions = project ++ "pipelines/pipelinepermissions/securefile/";
    const checks = project ++ "pipelines/checks/configurations?resourceType=securefile&resourceId=";
    const old_resource = "{\"id\":\"" ++ old_id ++ "\",\"name\":\"previous.p12\",\"modifiedOn\":\"2026-04-04\"}";
    const new_resource = "{\"id\":\"" ++ new_id ++ "\",\"name\":\"replacement.p12\",\"modifiedOn\":\"2026-04-05\"}";
    const empty = "{\"count\":0,\"value\":[]}";
    const omitted = "{\"pipelines\":[{\"id\":42,\"authorized\":true}]}";
    const allowed = "{\"allPipelines\":{\"authorized\":true},\"pipelines\":[{\"id\":42,\"authorized\":true}]}";
    const denied = "{\"allPipelines\":{\"authorized\":false},\"pipelines\":[]}";
    const granted = "{\"allPipelines\":{\"authorized\":false},\"pipelines\":[{\"id\":42,\"authorized\":true}]}";
    const group_base = "{\"id\":42,\"name\":\"Fixture\",\"type\":\"Vsts\",\"description\":\"DST fixture\",\"isShared\":false,\"variableGroupProjectReferences\":[{\"name\":\"Fixture\",\"projectReference\":{\"id\":\"" ++ project_id ++ "\",\"name\":\"DST\"}}],\"variables\":{";
    const group_before = group_base ++ "\"TARGET\":{\"isSecret\":true,\"value\":null}," ++
        "\"MASKED\":{\"isSecret\":true,\"value\":null,\"note\":\"preserve\"},\"MISSING\":{\"isSecret\":true},\"PLAIN\":{\"value\":\"keep\"}}}";
    const group_after = group_base ++ "\"TARGET\":{\"isSecret\":true}," ++
        "\"MASKED\":{\"isSecret\":true,\"note\":\"preserve\"},\"MISSING\":{\"isSecret\":true,\"value\":null},\"PLAIN\":{\"value\":\"keep\"}}}";
    const secret = "synthetic-dst-secret";
    const upload_data = "sample\x00fixture";
    const library_ns = "b7e84409-6553-448a-bbb2-af228e07cbeb";
    const task_ns = "101eae8c-1709-47f9-b228-0e476c35b3ba";

    fn client(self: *AzdoTransport) azdo.Client {
        return .{ .org_url = origin, .project = "DST", .transport = .{ .context = self, .fetch_fn = fetch } };
    }

    fn bad(self: *AzdoTransport) net.FetchError {
        self.unexpected = true;
        return error.InvalidRequest;
    }

    fn response(a: Allocator, status: std.http.Status, body: []const u8) Allocator.Error!providers.Transport.Response {
        return .{ .status = status, .body = try a.dupe(u8, body), .headers = &.{} };
    }

    fn checkPut(a: Allocator, payload: []const u8) Allocator.Error!bool {
        const parsed = std.json.parseFromSlice(Json, a, payload, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return false,
        };
        defer parsed.deinit();
        const value = parsed.value;
        const variables = jsonField(value, "variables") orelse return false;
        if (variables != .object or variables.object.count() != 4) return false;
        for ([_][]const u8{ "MASKED", "MISSING", "TARGET" }) |name| {
            const variable = jsonField(variables, name) orelse return false;
            const flag = jsonField(variable, "isSecret") orelse return false;
            if (flag != .bool or !flag.bool) return false;
            if (eql(u8, name, "TARGET")) {
                if (!jsonString(variable, "value", secret)) return false;
            } else if (jsonField(variable, "value") != null) return false;
            if (eql(u8, name, "MASKED") and !jsonString(variable, "note", "preserve")) return false;
        }
        return jsonString(jsonField(variables, "PLAIN") orelse return false, "value", "keep") and jsonString(value, "name", "Fixture");
    }

    fn hasHeader(opt: net.FetchOptions, key: []const u8, value: []const u8) bool {
        for (opt.headers) |header| if (std.ascii.eqlIgnoreCase(header.name, key) and eql(u8, header.value, value)) return true;
        return false;
    }

    fn fetch(context: *anyopaque, a: Allocator, opt: net.FetchOptions, diag: *net.RequestDiagnostic) net.FetchError!providers.Transport.Response {
        const self: *AzdoTransport = @ptrCast(@alignCast(context));
        const url = opt.url;
        if (opt.max_redirect_hops != 0) return self.bad();
        switch (opt.method.?) {
            .GET => {
                if (opt.payload != null) return self.bad();
                if (eql(u8, url, files ++ "?includeDownloadTickets=false&" ++ preview)) {
                    const body = if (self.old_present and self.new_present) "{\"count\":2,\"value\":[" ++ old_resource ++ "," ++ new_resource ++ "]}" else if (self.old_present) "{\"count\":1,\"value\":[" ++ old_resource ++ "]}" else if (self.new_present) "{\"count\":1,\"value\":[" ++ new_resource ++ "]}" else empty;
                    return response(a, .ok, body);
                }
                if (eql(u8, url, permissions ++ old_id ++ "?" ++ preview) and self.old_present) {
                    self.old_policy_reads += 1;
                    if (self.action == .authorize) {
                        if (self.old_grant and self.fault != null) {
                            self.injected = true;
                            return response(a, .ok, denied);
                        }
                        return response(a, .ok, if (self.old_grant) granted else denied);
                    }
                    if (self.action != .replace) return self.bad();
                    if ((self.fault == .drop and self.old_policy_reads == 1) or
                        (self.fault == .corrupt and self.old_policy_reads >= 3))
                    {
                        self.injected = true;
                        self.old_policy_omitted = true;
                        return response(a, .ok, omitted);
                    }
                    return response(a, .ok, allowed);
                }
                if (eql(u8, url, permissions ++ new_id ++ "?" ++ preview) and self.new_present and self.action == .replace) {
                    if (!self.restored) return response(a, .ok, denied);
                    if (self.fault) |fault| {
                        self.injected = true;
                        return switch (fault) {
                            .partial_write => response(a, .ok, omitted),
                            .disconnect => response(a, .ok, denied),
                            else => transportFault(fault, diag),
                        };
                    }
                    self.destination_verified = true;
                    return response(a, .ok, allowed);
                }
                if (eql(u8, url, project ++ "pipelines/42?" ++ api) and self.action == .authorize)
                    return response(a, .ok, "{\"id\":42,\"name\":\"test-pipeline\",\"folder\":\"\\\\root\"}");
                if (self.action == .replace) {
                    if (eql(u8, url, files ++ "/" ++ old_id ++ "?includeDownloadTicket=false&" ++ preview) and self.old_present)
                        return response(a, .ok, old_resource);
                    if (eql(u8, url, files ++ "/" ++ new_id ++ "?includeDownloadTicket=false&" ++ preview) and self.new_present)
                        return response(a, .ok, new_resource);
                    if (eql(u8, url, checks ++ old_id ++ "&" ++ preview) or eql(u8, url, checks ++ new_id ++ "&" ++ preview))
                        return response(a, .ok, empty);
                    if (eql(u8, url, origin ++ "/_apis/projects/DST?" ++ api))
                        return response(a, .ok, "{\"id\":\"" ++ project_id ++ "\",\"name\":\"DST\"}");
                    if (eql(u8, url, origin ++ "/_apis/securitynamespaces/" ++ library_ns ++ "?" ++ api))
                        return response(a, .ok, namespace(library_ns, "Library"));
                    if (eql(u8, url, origin ++ "/_apis/securitynamespaces/" ++ task_ns ++ "?" ++ api))
                        return response(a, .ok, namespace(task_ns, "DistributedTask"));
                    if (eql(u8, url, aclUrl(library_ns)) or eql(u8, url, aclUrl(task_ns)))
                        return response(a, .ok, empty);
                }
                if (self.action == .secret and eql(u8, url, project ++ "distributedtask/variablegroups/42?" ++ api))
                    return .{
                        .status = .ok,
                        .body = try a.dupe(u8, if (self.applied_put) group_after else group_before),
                        .headers = &.{.{ .name = "etag", .value = "\"dst-v1\"" }},
                    };
            },
            .POST => {
                if (self.action == .replace and !self.new_present and eql(u8, url, files ++ "?name=replacement.p12&authorizePipelines=false&" ++ preview) and
                    eql(u8, opt.payload orelse "", upload_data) and hasHeader(opt, "Content-Type", "application/octet-stream"))
                {
                    self.new_present = true;
                    return response(a, .created, new_resource);
                }
            },
            .PATCH => {
                if (self.action == .authorize and self.old_present and eql(u8, url, permissions ++ old_id ++ "?" ++ preview) and eql(u8, opt.payload orelse "", omitted)) {
                    self.authorization_patches += 1;
                    self.old_grant = true;
                    return response(a, .ok, "{}");
                }
                if (self.action == .replace and self.new_present and eql(u8, url, permissions ++ new_id ++ "?" ++ preview) and eql(u8, opt.payload orelse "", allowed)) {
                    self.restoration_patches += 1;
                    self.restored = true;
                    return response(a, .ok, "{}");
                }
            },
            .DELETE => {
                self.deletes += 1;
                if (self.action == .replace and (!self.destination_verified or self.old_policy_omitted or self.old_policy_reads < 3)) self.unsafe_delete = true;
                if ((self.action != .delete and self.action != .replace) or !self.old_present or
                    !eql(u8, url, files ++ "/" ++ old_id ++ "?" ++ preview) or opt.payload != null) return self.bad();
                if (self.action == .delete and self.fault != null) {
                    self.injected = true;
                    return transportFault(self.fault.?, diag);
                }
                self.old_present = false;
                return response(a, .no_content, "");
            },
            .PUT => {
                self.puts += 1;
                if (self.action != .secret or !eql(u8, url, origin ++ "/_apis/distributedtask/variablegroups/42?" ++ api) or
                    !hasHeader(opt, "If-Match", "\"dst-v1\"")) return self.bad();
                self.valid_put = try checkPut(a, opt.payload orelse return self.bad());
                if (!self.valid_put) return self.bad();
                if (self.fault) |fault| {
                    self.injected = true;
                    return transportFault(fault, diag);
                }
                self.applied_put = true;
                return response(a, .ok, "{}");
            },
            else => {},
        }
        return self.bad();
    }

    fn namespace(comptime id: []const u8, comptime name: []const u8) []const u8 {
        return "{\"count\":1,\"value\":[{\"namespaceId\":\"" ++ id ++ "\",\"name\":\"" ++ name ++
            "\",\"separatorValue\":\"/\",\"structureValue\":1,\"elementLength\":-1,\"useTokenTranslator\":false}]}";
    }
    fn aclUrl(comptime id: []const u8) []const u8 {
        return origin ++ "/_apis/accesscontrollists/" ++ id ++ "?token=Library%2F" ++ project_id ++ "&recurse=true&includeExtendedInfo=false&" ++ api;
    }
};

fn runAzdo(s: *State, a: Allocator) !void {
    const action: AzdoTransport.Action = @fromBackingInt(@intCast(s.decision.x % 4));
    const name = switch (action) {
        .replace => "azdo_resources.replace",
        .authorize => "azdo_resources.authorize",
        .delete => "azdo_resources.delete",
        .secret => "azdo_resources.secret_update",
    };
    s.record(name);
    var mock: AzdoTransport = .{ .action = action, .fault = s.decision.fault };
    const client = mock.client();
    const apply: azdo.WriteGuard = .{ .confirmed = true };
    switch (action) {
        .replace => {
            var result = client.replaceSecureFile(a, .{ .old_file_id = AzdoTransport.old_id, .new_name = "replacement.p12", .bytes = AzdoTransport.upload_data, .guard = apply });
            defer result.deinit();
            if (mock.unsafe_delete) return error.AzdoUnverifiedReplacementDeletedOldFile;
            if (mock.fault) |fault| {
                if (mock.deletes != 0 or !mock.old_present) return error.AzdoReplacementDidNotFailClosed;
                if (!mock.injected or result != .failure or result.failure.delete_status != null) return error.AzdoReplacementFaultNotObserved;
                const omitted_source = fault == .drop or fault == .corrupt;
                const expected_reason: azdo.Reason = if (omitted_source) .unknown_policy else if (fault == .partial_write or fault == .disconnect) .verification_failed else .request_failed;
                const effect: azdo.MutationEffect = if (fault == .drop) .no_write else .uploaded_old_retained;
                if (result.failure.reason != expected_reason or result.failure.effect != effect or mock.new_present != (fault != .drop) or
                    (mock.new_present and (result.failure.new_file_id == null or !eql(u8, &result.failure.new_file_id.?, AzdoTransport.new_id))))
                    return error.AzdoReplacementFaultOutcome;
                if (omitted_source) try s.hit("azdo_resources.omitted_source_policy");
                if (fault == .partial_write) try s.hit("azdo_resources.omitted_destination_policy");
                try s.hit("azdo_resources.fail_closed_replacement");
            } else {
                if (result != .success or !mock.destination_verified or mock.old_present or !mock.new_present or mock.deletes != 1 or mock.restoration_patches != 1 or
                    result.success.value.new_file == null or !eql(u8, &result.success.value.new_file.?.id, AzdoTransport.new_id) or
                    result.success.value.restored_policy != .allowed) return error.AzdoReplacementNotVerified;
                try s.hit("azdo_resources.verified_replacement");
            }
        },
        .authorize => {
            var result = client.authorizeSecureFile(a, AzdoTransport.old_id, 42, apply);
            defer result.deinit();
            if (mock.authorization_patches != 1 or mock.deletes != 0 or !mock.old_present) return error.AzdoAuthorizationUnexpectedMutation;
            if (mock.fault != null) {
                if (!mock.injected or result != .failure or result.failure.reason != .verification_failed) return error.AzdoAuthorizationFaultNotObserved;
                try s.hit("azdo_resources.authorization_readback_denied");
            } else {
                if (result != .success or !result.success.value.grant_verified or result.success.value.already_authorized or result.success.value.all_pipelines != .denied) return error.AzdoAuthorizationNotVerified;
                try s.hit("azdo_resources.authorization_verified");
            }
        },
        .delete => {
            var result = client.deleteSecureFile(a, AzdoTransport.old_id, apply);
            defer result.deinit();
            if (mock.deletes != 1) return error.AzdoDeleteRequestCount;
            if (mock.fault != null) {
                if (!mock.injected or !mock.old_present or result != .failure or result.failure.effect != .deletion_unverified) return error.AzdoDeleteFaultNotObserved;
                try s.hit("azdo_resources.delete_unverified");
            } else {
                if (result != .success or !result.success.value.deletion_verified or mock.old_present) return error.AzdoDeleteNotVerified;
                try s.hit("azdo_resources.delete_verified");
            }
        },
        .secret => {
            var secret = try cred.SecretBuffer.init(a, AzdoTransport.secret);
            defer secret.deinit();
            var result = client.updateVariableGroupSecret(a, .{ .group = .{ .id = 42 }, .variable_name = "TARGET", .guard = apply }, &secret);
            defer result.deinit();
            if (mock.puts != 1 or !mock.valid_put or mock.deletes != 0) return error.AzdoHiddenSecretPayload;
            if (mock.fault != null) {
                if (!mock.injected or mock.applied_put or result != .failure or result.failure.effect != .write_unverified) return error.AzdoPutFaultNotObserved;
                try s.hit("azdo_resources.secret_write_unverified");
            } else {
                if (result != .success or !result.success.value.verified or !mock.applied_put or result.success.value.group_id != 42) return error.AzdoSecretNotVerified;
                try s.hit("azdo_resources.secret_write_verified");
            }
            try s.hit("azdo_resources.hidden_secrets_omitted");
        },
    }
    if (mock.unexpected) return error.AzdoUnexpectedTransportCall;
    try s.hit(name);
}

fn transportFault(kind: sim.FaultKind, diag: *net.RequestDiagnostic) net.FetchError {
    diag.effect = .unknown;
    return switch (kind) {
        .io_error => error.ReadFailed,
        .timeout, .disconnect => error.ReceiveFailed,
        .corrupt => error.UnsupportedEncoding,
        .partial_write => error.SendFailed,
        .drop => blk: {
            diag.http_status = .service_unavailable;
            break :blk error.HttpStatus;
        },
    };
}

const testing = std.testing;

fn assertPassed(report: SweepReport) !void {
    if (report.failures.len != 0) {
        const text = try formatText(testing.allocator, report);
        defer testing.allocator.free(text);
        std.debug.print("{s}", .{text});
        return error.DstScenarioFailed;
    }
}

test "DST: real domains replay identical canonical outcomes and hit meaningful branches" {
    const a = testing.allocator;
    const options: Options = .{ .seeds = 3, .ops = 36 };
    var first = try runSuite(a, testing.io, options);
    defer first.deinit();
    try assertPassed(first);
    var replay = try runSuite(a, testing.io, options);
    defer replay.deinit();
    try assertPassed(replay);
    try testing.expectEqual(@as(usize, 3), first.seeds_run);
    try testing.expectEqual(3 * 36 * domains.len, first.ops_run);
    // Host elapsed time is reported but excluded from deterministic comparison.
    first.elapsed_ms = 0;
    replay.elapsed_ms = 0;
    const x = try formatJson(a, first);
    defer a.free(x);
    const y = try formatJson(a, replay);
    defer a.free(y);
    try testing.expectEqualStrings(x, y);
    var coverage: sim.CoverageTracker = .{};
    defer coverage.deinit(a);
    for (first.coverage_counts) |entry| {
        try coverage.record(a, entry.name);
        coverage.counters.getPtr(entry.name).?.* = entry.count;
    }
    if (coverage.firstMiss(&.{
        .{ .name = "codeidx_search.create" },                  .{ .name = "codeidx_search.edit" },                          .{ .name = "codeidx_search.delete" },
        .{ .name = "codeidx_search.unchanged" },               .{ .name = "codeidx_search.lost_artifact_recovery" },        .{ .name = "codeidx_search.incremental_counts" },
        .{ .name = "codeidx_search.exact_boundary" },          .{ .name = "codeidx_search.nonempty_search" },               .{ .name = "codeidx_search.differential_search" },
        .{ .name = "tickets_sync.full" },                      .{ .name = "tickets_sync.incremental" },                     .{ .name = "tickets_sync.incremental_skip" },
        .{ .name = "tickets_sync.rollback" },                  .{ .name = "tickets_sync.fts_parity" },                      .{ .name = "tickets_sync.as_of_snapshot" },
        .{ .name = "tickets_sync.as_of_historical" },          .{ .name = "credentials_workspace.explicit" },               .{ .name = "credentials_workspace.environment" },
        .{ .name = "credentials_workspace.cwd" },              .{ .name = "credentials_workspace.same_origin" },            .{ .name = "credentials_workspace.cross_origin_denied" },
        .{ .name = "credentials_workspace.downgrade_denied" }, .{ .name = "credentials_workspace.port_mismatch_denied" },   .{ .name = "credentials_workspace.isolation" },
        .{ .name = "azdo_resources.replace" },                 .{ .name = "azdo_resources.verified_replacement" },          .{ .name = "azdo_resources.fail_closed_replacement" },
        .{ .name = "azdo_resources.omitted_source_policy" },   .{ .name = "azdo_resources.omitted_destination_policy" },    .{ .name = "azdo_resources.authorize" },
        .{ .name = "azdo_resources.authorization_verified" },  .{ .name = "azdo_resources.authorization_readback_denied" }, .{ .name = "azdo_resources.delete" },
        .{ .name = "azdo_resources.delete_verified" },         .{ .name = "azdo_resources.delete_unverified" },             .{ .name = "azdo_resources.secret_update" },
        .{ .name = "azdo_resources.hidden_secrets_omitted" },  .{ .name = "azdo_resources.secret_write_verified" },         .{ .name = "azdo_resources.secret_write_unverified" },
    })) |miss| {
        std.debug.print("DST non-vacuity: missing {s}\n", .{miss.requirement.name});
        return error.DstMissingCoverage;
    }
}

test "DST: isolated seed and suite give the same result as a multi-seed sweep" {
    const a = testing.allocator;
    var together = try runSuite(a, testing.io, .{ .seeds = 3, .ops = 8 });
    defer together.deinit();
    try assertPassed(together);
    for (domains, 0..) |suite, i| {
        var alone = try runSuite(a, testing.io, .{ .suite = suite, .seed = 2, .ops = 8, .repetitions = 3, .shrink = true });
        defer alone.deinit();
        try assertPassed(alone);
        try testing.expectEqual(@as(usize, 1), alone.seeds_run);
        try testing.expectEqual(@as(usize, 8), alone.ops_run);
        try testing.expectEqual(together.outcomes[domains.len + i], alone.outcomes[0]);
        try testing.expect(together.outcomes[i].trace_hash != alone.outcomes[0].trace_hash);
    }
}

test "DST sandbox removes nested files without touching another run" {
    const io = testing.io;
    const left = try Sandbox.init(io);
    var removed = false;
    defer if (!removed) left.deinit(io);
    const right = try Sandbox.init(io);
    defer right.deinit(io);
    try left.dir.createDirPath(io, "inner/nested");
    try left.dir.writeFile(io, .{ .sub_path = "inner/nested/fixture", .data = "sample" });
    try right.dir.writeFile(io, .{ .sub_path = "fixture", .data = "other" });
    left.deinit(io);
    removed = true;
    try testing.expectError(error.FileNotFound, right.parent.statFile(io, &left.name, .{}));
    try testing.expectEqual(@as(u64, 5), (try right.dir.statFile(io, "fixture", .{})).size);
}
