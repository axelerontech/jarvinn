//! Incremental repository indexing. SQLite is the source of truth for both
//! analysis and per-file postings; publishing never rereads source files.
const std = @import("std");
const sqlite = @import("sqlite.zig");
const ts = @import("ts.zig");
const seg = @import("seg");
const git = @import("git");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const assert = std.debug.assert;
const eql = std.mem.eql;

pub const max_file_bytes = 2 * 1024 * 1024;
pub const binary_probe_bytes = 8 * 1024;
const racy_window_ns = 2 * std.time.ns_per_s;
const max_walk_depth = 64;
const max_walk_entries = 250_000;

pub const IndexOptions = struct {
    full: bool = false,
    git_runner: ?git.Runner = null,
};
pub const IndexOpts = IndexOptions;

pub const IndexStats = struct {
    /// Visible candidate paths, excluding missing files and filtered directories.
    total_files: usize = 0,
    indexed_files: usize = 0,
    /// Unchanged or ineligible (binary/oversize) regular files.
    skipped_files: usize = 0,
    /// Previously indexed files no longer eligible, including missing files.
    deleted_files: usize = 0,
    chunks_written: usize = 0,
    rebuilt_full: bool = false,
    incremental: bool = false,
};

const Generation = struct {
    id: [32]u8,

    fn segment(self: Generation) [36]u8 {
        return self.id ++ ".seg".*;
    }

    fn bloom(self: Generation) [38]u8 {
        return self.id ++ ".bloom".*;
    }

    fn exists(self: Generation, io: Io, dir: Io.Dir) !bool {
        for ([_][]const u8{ &self.segment(), &self.bloom() }) |name| {
            const stat = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => return false,
                else => return err,
            };
            if (stat.kind != .file) return false;
        }
        return true;
    }

    fn remove(self: Generation, io: Io, dir: Io.Dir) void {
        for ([_][]const u8{ &self.segment(), &self.bloom() }) |name| {
            dir.deleteFile(io, name) catch |err| switch (err) {
                error.FileNotFound => {},
                else => std.log.scoped(.codeidx).warn("cannot remove obsolete index artifact: {s}", .{@errorName(err)}),
            };
        }
    }
};

/// The two immutable artifacts of one committed SQLite generation. Postings
/// reference code_files.id, with one-based lines. Coordinate open/lookup with
/// DB writers if the result must be joined against a particular DB snapshot.
pub const SearchIndex = struct {
    segment: seg.SegmentReader,
    bloom: seg.BloomFilter,

    pub fn deinit(self: *SearchIndex) void {
        self.segment.deinit();
        self.bloom.deinit();
        self.* = undefined;
    }

    /// Look up an entire token. Case folding is ASCII-only.
    pub fn lookupToken(self: SearchIndex, allocator: Allocator, token: []const u8) ![]seg.Posting {
        if (token.len == 0 or token.len > seg.max_term_length) return allocator.alloc(seg.Posting, 0);
        for (token) |byte| if (!isTokenByte(byte)) return allocator.alloc(seg.Posting, 0);
        const normalized = try std.ascii.allocLowerString(allocator, token);
        defer allocator.free(normalized);
        return self.lookup(allocator, normalized);
    }

    /// Look up a three-byte literal (which may include punctuation/spaces).
    pub fn lookupTrigram(self: SearchIndex, allocator: Allocator, bytes: [3]u8) ![]seg.Posting {
        const key: [4]u8 = .{ 0, std.ascii.toLower(bytes[0]), std.ascii.toLower(bytes[1]), std.ascii.toLower(bytes[2]) };
        return self.lookup(allocator, &key);
    }

    fn lookup(self: SearchIndex, allocator: Allocator, key: []const u8) ![]seg.Posting {
        if (!self.bloom.mayContain(key)) return allocator.alloc(seg.Posting, 0);
        return self.segment.lookup(allocator, key);
    }
};

pub fn openSearchIndex(allocator: Allocator, io: Io, db: *const sqlite.Db, seg_dir: []const u8, repo_path: []const u8) !SearchIndex {
    {
        var state = try db.prepare("SELECT 1 FROM sqlite_schema WHERE name='code_index_state' AND type='table'");
        defer state.finalize();
        if (try state.step() == .done) return error.IndexNotPublished;
    }
    const root = try Io.Dir.cwd().openDir(io, repo_path, .{});
    defer root.close(io);
    const dir = try Io.Dir.cwd().openDir(io, seg_dir, .{});
    defer dir.close(io);
    var root_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    var dir_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const repo = root_buf[0..try root.realPath(io, &root_buf)];
    const output = dir_buf[0..try dir.realPath(io, &dir_buf)];

    // A publisher may retire the previously selected generation before we
    // open its artifacts. Never pair a segment with another generation's Bloom.
    for (0..3) |_| {
        const current = (try readGeneration(db, repo, output)) orelse return error.IndexNotPublished;
        var reader = seg.SegmentReader.open(allocator, io, dir, &current.segment()) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        const bloom = seg.BloomFilter.load(allocator, io, dir, &current.bloom()) catch |err| {
            reader.deinit();
            if (err == error.FileNotFound) continue;
            return err;
        };
        return .{ .segment = reader, .bloom = bloom };
    }
    return error.IndexGenerationUnavailable;
}

/// Requires an initialized sqlite.Db and a connection without an open
/// transaction and a segment directory distinct from the repository root.
/// Relative paths in SQLite and Git use '/' regardless of OS.
/// Successful publication commits the SQLite rows and their artifact names
/// together; a failed write preserves the previous committed generation.
pub fn indexRepo(allocator: Allocator, io: Io, db: *const sqlite.Db, seg_dir: []const u8, repo_path: []const u8, opts: IndexOptions) !IndexStats {
    assert(repo_path.len != 0 and seg_dir.len != 0);
    const root = try Io.Dir.cwd().openDir(io, repo_path, .{ .iterate = true });
    defer root.close(io);
    var root_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const repo = root_buf[0..try root.realPath(io, &root_buf)];
    try Io.Dir.cwd().createDirPath(io, seg_dir);
    const output_dir = try Io.Dir.cwd().openDir(io, seg_dir, .{});
    defer output_dir.close(io);
    var output_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const output = output_buf[0..try output_dir.realPath(io, &output_buf)];
    if (eql(u8, repo, output)) return error.SegmentDirectoryIsRepoRoot;

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    const process: git.ProcessRunner = .{ .io = io };
    // Serialize discovery with other publishers: an older discovery result
    // must not delete files a newer invocation has already published.
    try db.exec("BEGIN IMMEDIATE");
    errdefer db.rollback() catch {};
    const paths = try discover(scratch, io, root, repo, output, opts.git_runner orelse process.runner());
    try ensureSchema(db);
    const previous = try readGeneration(db, repo, output);
    var stats: IndexStats = .{};
    stats.rebuilt_full = opts.full or !(try hasIndexState(db, repo));
    stats.incremental = !stats.rebuilt_full;

    var old = try readFiles(scratch, db, repo);
    for (paths) |path| {
        const existing = old.getPtr(path);
        const read = try processFile(allocator, io, db, root, repo, path, existing, stats.rebuilt_full);
        switch (read) {
            .missing => {},
            .ineligible => stats.skipped_files += 1,
            .unchanged => {
                assert(existing != null);
                existing.?.seen = true;
                stats.skipped_files += 1;
            },
            .indexed => |written| {
                if (existing) |entry| entry.seen = true;
                stats.indexed_files += 1;
                stats.chunks_written += written;
            },
        }
        if (read != .missing) stats.total_files += 1;
    }

    var delete = try db.prepare("DELETE FROM code_files WHERE id = ?");
    defer delete.finalize();
    for (old.values()) |entry| {
        if (entry.seen) continue;
        try delete.bindInt(1, entry.id);
        // Cascades clear analysis and cached postings. SQLite's delete trigger
        // on code_chunks deletes the matching FTS5 row before any later insert.
        try execute(&delete);
        assert(db.changes() == 1);
        stats.deleted_files += 1;
    }

    const publish = stats.rebuilt_full or stats.indexed_files != 0 or stats.deleted_files != 0 or
        previous == null or !(try previous.?.exists(io, output_dir));
    var next: ?Generation = null;
    errdefer if (next) |generation| generation.remove(io, output_dir);
    if (publish) {
        next = try publishGeneration(allocator, io, db, output_dir, repo);
        var state = try db.prepare(
            "INSERT INTO code_index_state(repo, segment_dir, generation) VALUES (?, ?, ?) " ++
                "ON CONFLICT(repo) DO UPDATE SET segment_dir=excluded.segment_dir, generation=excluded.generation",
        );
        defer state.finalize();
        try state.bindText(1, repo);
        try state.bindText(2, output);
        try state.bindText(3, &next.?.id);
        try execute(&state);
        assert(db.changes() == 1);
    }
    try db.commit();
    if (publish) if (previous) |generation| generation.remove(io, output_dir);
    assert(stats.indexed_files + stats.skipped_files == stats.total_files);
    assert(stats.deleted_files <= old.count());
    assert(stats.incremental != stats.rebuilt_full);
    assert((stats.chunks_written == 0) == (stats.indexed_files == 0));
    return stats;
}

fn execute(stmt: *sqlite.Stmt) !void {
    const result = try stmt.step();
    assert(result == .done);
    try stmt.reset();
}

const columns = [_]struct { name: []const u8, ddl: [:0]const u8 }{
    // Keep the storage schema's existing path column and its unique key;
    // expose its exact meaning without a second, divergent copy of the path.
    .{ .name = "rel_path", .ddl = "ALTER TABLE code_files ADD COLUMN rel_path TEXT GENERATED ALWAYS AS (path) VIRTUAL" },
    .{ .name = "mtime_ns", .ddl = "ALTER TABLE code_files ADD COLUMN mtime_ns INTEGER" },
    .{ .name = "size_bytes", .ddl = "ALTER TABLE code_files ADD COLUMN size_bytes INTEGER" },
    .{ .name = "ctime_ns", .ddl = "ALTER TABLE code_files ADD COLUMN ctime_ns INTEGER" },
    .{ .name = "fs_inode", .ddl = "ALTER TABLE code_files ADD COLUMN fs_inode INTEGER" },
    .{ .name = "verified_at_ns", .ddl = "ALTER TABLE code_files ADD COLUMN verified_at_ns INTEGER" },
};

fn ensureSchema(db: *const sqlite.Db) !void {
    var present: [columns.len]bool = @splat(false);
    {
        var schema = try db.prepare("PRAGMA table_xinfo('code_files')");
        defer schema.finalize();
        while (try schema.step() == .row) {
            const name = try schema.columnText(1);
            for (columns, &present) |column, *found| {
                if (eql(u8, column.name, name)) found.* = true;
            }
        }
    }
    for (columns, present) |column, found| if (!found) try db.exec(column.ddl);
    try db.exec(
        \\CREATE TABLE IF NOT EXISTS code_index_state (
        \\    repo TEXT PRIMARY KEY NOT NULL,
        \\    segment_dir TEXT NOT NULL,
        \\    generation TEXT NOT NULL CHECK (length(generation) = 32)
        \\) WITHOUT ROWID;
        \\CREATE TABLE IF NOT EXISTS code_index_postings (
        \\    file_id INTEGER NOT NULL REFERENCES code_files(id) ON DELETE CASCADE,
        \\    term BLOB NOT NULL,
        \\    line INTEGER NOT NULL CHECK (line >= 1),
        \\    PRIMARY KEY (file_id, term, line)
        \\) WITHOUT ROWID;
    );
}

fn hasIndexState(db: *const sqlite.Db, repo: []const u8) !bool {
    var stmt = try db.prepare("SELECT 1 FROM code_index_state WHERE repo = ?");
    defer stmt.finalize();
    try stmt.bindText(1, repo);
    return try stmt.step() == .row;
}

fn readGeneration(db: *const sqlite.Db, repo: []const u8, output: []const u8) !?Generation {
    var stmt = try db.prepare("SELECT generation FROM code_index_state WHERE repo = ? AND segment_dir = ?");
    defer stmt.finalize();
    try stmt.bindText(1, repo);
    try stmt.bindText(2, output);
    if (try stmt.step() == .done) return null;
    const id = try stmt.columnText(0);
    if (id.len != 32) return error.InvalidIndexGeneration;
    for (id) |byte| if (!std.ascii.isHex(byte)) return error.InvalidIndexGeneration;
    return .{ .id = id[0..32].* };
}

const Stamp = struct {
    mtime: i64,
    ctime: i64,
    inode: i64,
    size: i64,

    fn fromStat(stat: Io.File.Stat) !Stamp {
        assert(stat.kind == .file and stat.size <= max_file_bytes);
        return .{
            .mtime = std.math.cast(i64, stat.mtime.nanoseconds) orelse return error.InvalidFileTimestamp,
            .ctime = std.math.cast(i64, stat.ctime.nanoseconds) orelse return error.InvalidFileTimestamp,
            .inode = @bitCast(@as(u64, @intCast(stat.inode))),
            .size = @intCast(stat.size),
        };
    }

    fn settled(self: Stamp, observed_at: i64) bool {
        return @as(i128, @max(self.mtime, self.ctime)) + racy_window_ns <= observed_at;
    }
};

const OldFile = struct {
    id: i64,
    stamp: Stamp,
    verified_at: i64,
    hash: [64]u8,
    valid: bool,
    seen: bool = false,
};

fn readFiles(allocator: Allocator, db: *const sqlite.Db, repo: []const u8) !std.StringArrayHashMapUnmanaged(OldFile) {
    var files: std.StringArrayHashMapUnmanaged(OldFile) = .empty;
    errdefer {
        for (files.keys()) |path| allocator.free(path);
        files.deinit(allocator);
    }
    var stmt = try db.prepare("SELECT id, rel_path, mtime_ns, ctime_ns, fs_inode, size_bytes, verified_at_ns, content_hash FROM code_files WHERE repo = ?");
    defer stmt.finalize();
    try stmt.bindText(1, repo);
    while (try stmt.step() == .row) {
        const path = try allocator.dupe(u8, try stmt.columnText(1));
        errdefer allocator.free(path);
        const hash = try stmt.columnText(7);
        var valid = hash.len == 64;
        for (2..7) |column| valid = valid and !stmt.columnIsNull(@intCast(column));
        try files.putNoClobber(allocator, path, .{
            .id = stmt.columnInt(0),
            .stamp = .{ .mtime = stmt.columnInt(2), .ctime = stmt.columnInt(3), .inode = stmt.columnInt(4), .size = stmt.columnInt(5) },
            .verified_at = stmt.columnInt(6),
            .hash = if (valid) hash[0..64].* else @splat(0),
            .valid = valid,
        });
    }
    return files;
}

const FileResult = union(enum) { missing, ineligible, unchanged, indexed: usize };

fn processFile(allocator: Allocator, io: Io, db: *const sqlite.Db, root: Io.Dir, repo: []const u8, path: []const u8, old: ?*const OldFile, full: bool) !FileResult {
    assert(path.len > 0);
    assert(!std.fs.path.isAbsolute(path));
    // Open every directory component without following links; Git can list a
    // tracked child of a directory replaced locally with a symlink.
    var parts = std.mem.splitScalar(u8, path, '/');
    var parent = root;
    var owns_parent = false;
    defer if (owns_parent) parent.close(io);
    var name = parts.next().?;
    while (parts.next()) |next| {
        const dir = parent.openDir(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound, error.NotDir, error.SymLinkLoop => return .missing,
            else => return err,
        };
        if (owns_parent) parent.close(io);
        parent = dir;
        owns_parent = true;
        name = next;
    }
    const observed_at = std.math.cast(i64, Io.Clock.real.now(io).nanoseconds) orelse return error.InvalidFileTimestamp;
    const stat = parent.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return .missing,
        else => return err,
    };
    if (stat.kind != .file) return .missing;
    if (stat.size > max_file_bytes) return .ineligible;
    const stamp = try Stamp.fromStat(stat);

    // Only trust a same-size, same-mtime match once it was observed outside
    // the two-second racy window AND inode/ctime agree. In particular a write
    // that restores mtime still requires SHA-256 verification. An unsettled
    // match gets a verification read, never analysis unless the bytes differ.
    if (!full) if (old) |entry| {
        if (entry.valid and std.meta.eql(stamp, entry.stamp) and stamp.settled(entry.verified_at)) return .unchanged;
    };

    const file = parent.openFile(io, name, .{ .follow_symlinks = false, .allow_directory = false }) catch |err| switch (err) {
        error.FileNotFound, error.SymLinkLoop, error.IsDir, error.NotDir => return .missing,
        else => return err,
    };
    defer file.close(io);
    const open_stat = try file.stat(io);
    if (open_stat.kind != .file) return .missing;
    if (open_stat.size > max_file_bytes) return .ineligible;
    const open_stamp = try Stamp.fromStat(open_stat);
    const length: usize = @intCast(open_stamp.size);
    var probe: [binary_probe_bytes]u8 = undefined;
    const prefix = probe[0..@min(length, probe.len)];
    if (try file.readPositionalAll(io, prefix, 0) != prefix.len) return error.FileChangedDuringIndex;
    if (std.mem.findScalar(u8, prefix, 0) != null) {
        try verifyOpenStamp(io, file, open_stamp);
        return .ineligible;
    }
    const source = try allocator.alloc(u8, length + 1);
    defer allocator.free(source);
    @memcpy(source[0..prefix.len], prefix);
    if (try file.readPositionalAll(io, source[prefix.len..], prefix.len) != length - prefix.len)
        return error.FileChangedDuringIndex;
    try verifyOpenStamp(io, file, open_stamp);

    const content = source[0..length];
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(content, &digest, .{});
    const hash = std.fmt.bytesToHex(digest, .lower);
    if (!full) if (old) |entry| {
        if (entry.valid and eql(u8, &hash, &entry.hash)) {
            if (!std.meta.eql(entry.stamp, open_stamp) or (open_stamp.settled(observed_at) and !open_stamp.settled(entry.verified_at)))
                try updateStamp(db, entry.id, open_stamp, observed_at);
            return .unchanged;
        }
    };
    const language = ts.detectLanguage(path);
    var result = try ts.extractAnalysis(allocator, language, content);
    defer result.deinit();
    const id = try storeFile(db, repo, path, old, language, open_stamp, observed_at, &hash);
    const chunks = try storeAnalysis(allocator, db, id, path, content, result);
    _ = std.ascii.lowerString(content, content);
    try storePostings(allocator, db, id, content);
    return .{ .indexed = chunks };
}

fn verifyOpenStamp(io: Io, file: Io.File, before: Stamp) !void {
    const after = try file.stat(io);
    if (after.kind != .file or after.size > max_file_bytes or !std.meta.eql(before, try Stamp.fromStat(after)))
        return error.FileChangedDuringIndex;
}

fn bindStamp(stmt: *const sqlite.Stmt, first: c_int, stamp: Stamp, verified_at: i64) !void {
    try stmt.bindInt(first, stamp.mtime);
    try stmt.bindInt(first + 1, stamp.size);
    try stmt.bindInt(first + 2, stamp.ctime);
    try stmt.bindInt(first + 3, stamp.inode);
    try stmt.bindInt(first + 4, verified_at);
}

fn updateStamp(db: *const sqlite.Db, id: i64, stamp: Stamp, verified_at: i64) !void {
    var stmt = try db.prepare("UPDATE code_files SET mtime_ns=?,size_bytes=?,ctime_ns=?,fs_inode=?,verified_at_ns=? WHERE id=?");
    defer stmt.finalize();
    try bindStamp(&stmt, 1, stamp, verified_at);
    try stmt.bindInt(6, id);
    try execute(&stmt);
    assert(db.changes() == 1);
}

fn storeFile(db: *const sqlite.Db, repo: []const u8, path: []const u8, old: ?*const OldFile, language: ts.Language, stamp: Stamp, verified_at: i64, hash: *const [64]u8) !i64 {
    var stmt = try db.prepare(
        "INSERT INTO code_files(repo,path,language,content_hash,mtime_ns,size_bytes,ctime_ns,fs_inode,verified_at_ns) " ++
            "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(repo,path) DO UPDATE SET " ++
            "language=excluded.language,content_hash=excluded.content_hash,indexed_at=CURRENT_TIMESTAMP," ++
            "mtime_ns=excluded.mtime_ns,size_bytes=excluded.size_bytes,ctime_ns=excluded.ctime_ns," ++
            "fs_inode=excluded.fs_inode,verified_at_ns=excluded.verified_at_ns RETURNING id",
    );
    defer stmt.finalize();
    try stmt.bindText(1, repo);
    try stmt.bindText(2, path);
    try stmt.bindText(3, @tagName(language));
    try stmt.bindText(4, hash);
    try bindStamp(&stmt, 5, stamp, verified_at);
    if (try stmt.step() != .row) return error.MissingFileId;
    const id = stmt.columnInt(0);
    if (std.math.cast(u32, id) == null or id == 0) return error.InvalidFileId;
    if (try stmt.step() != .done) return error.UnexpectedFileId;
    assert(db.changes() == 1);
    if (old) |entry| {
        assert(entry.id == id);
        // Explicit base-table deletes invoke the FTS5 delete trigger. Never
        // REPLACE analysis rows (which could leave an old FTS token behind).
        inline for (.{ "code_chunks", "symbols", "imports", "call_edges", "code_index_postings" }) |table| {
            var delete = try db.prepare("DELETE FROM " ++ table ++ " WHERE file_id=?");
            defer delete.finalize();
            try delete.bindInt(1, id);
            try execute(&delete);
        }
    }
    return id;
}

fn nestedPath(parent: []const u8, absolute: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, absolute, parent) or absolute.len <= parent.len) return null;
    if (parent[parent.len - 1] == std.fs.path.sep) return absolute[parent.len..];
    if (absolute[parent.len] != std.fs.path.sep) return null;
    return absolute[parent.len + 1 ..];
}

fn portablePath(allocator: Allocator, path: []const u8) ![]const u8 {
    if (builtin.os.tag != .windows) return path;
    const result = try allocator.dupe(u8, path);
    for (result) |*byte| if (byte.* == '\\') {
        byte.* = '/';
    };
    return result;
}

fn filteredComponent(name: []const u8) bool {
    inline for (.{ ".git", ".hg", ".svn", "build", "node_modules", ".zig-cache", "zig-out", ".codeidx" }) |excluded| {
        if (std.ascii.eqlIgnoreCase(name, excluded)) return true;
    }
    return false;
}

fn validComponent(name: []const u8) bool {
    return name.len != 0 and !eql(u8, name, ".") and !eql(u8, name, "..") and
        std.mem.findScalar(u8, name, 0) == null and
        (builtin.os.tag != .windows or std.mem.findAny(u8, name, "\\:") == null);
}

fn eligiblePath(path: []const u8, excluded_path: ?[]const u8) !bool {
    if (std.fs.path.isAbsolute(path)) return error.InvalidDiscoveredPath;
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (!validComponent(part)) return error.InvalidDiscoveredPath;
        if (filteredComponent(part)) return false;
    }
    if (excluded_path) |excluded| {
        if (eql(u8, path, excluded) or (std.mem.startsWith(u8, path, excluded) and path[excluded.len] == '/')) return false;
    }
    return true;
}

fn hasGitMarker(io: Io, repo: []const u8) !bool {
    // Do not silently bypass ignore rules when Git is unavailable or fails
    // without an explicit not-a-repository result.
    var path: ?[]const u8 = repo;
    while (path) |absolute| : (path = std.fs.path.dirname(absolute)) {
        const dir = try Io.Dir.openDirAbsolute(io, absolute, .{});
        defer dir.close(io);
        _ = dir.statFile(io, ".git", .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        return true;
    }
    return false;
}

fn gitWorktree(allocator: Allocator, io: Io, repo: []const u8, runner: git.Runner) !?[]const u8 {
    const result = runner.run(allocator, repo, &.{ "rev-parse", "--show-toplevel" }) catch |err| switch (err) {
        error.FileNotFound => if (try hasGitMarker(io, repo)) return err else return null,
        else => return err,
    };
    // The raw exit is needed to distinguish Git's explicit negative result
    // (also respects GIT_CEILING_DIRECTORIES) from I/O or ownership failures.
    if (!result.term.success()) {
        defer result.deinit(allocator);
        switch (result.term) {
            .exited => |code| if (code == 128) {
                if (std.mem.startsWith(u8, result.stderr, "fatal: not a git repository")) return null;
                if (!std.mem.startsWith(u8, result.stderr, "fatal: this operation must be run in a work tree") and
                    !try hasGitMarker(io, repo)) return null;
            },
            else => {},
        }
        return error.CommandFailed;
    }
    defer allocator.free(result.stderr);
    const out = result.stdout;
    if (out.len < 2 or out[out.len - 1] != '\n' or std.mem.findScalar(u8, out, 0) != null) return error.InvalidGitOutput;
    return out[0 .. out.len - 1];
}

pub fn discoverPaths(
    allocator: Allocator,
    io: Io,
    repo_path: []const u8,
    seg_dir: ?[]const u8,
    git_runner: ?git.Runner,
) ![][]const u8 {
    assert(repo_path.len != 0);
    const root = try Io.Dir.cwd().openDir(io, repo_path, .{ .iterate = true });
    defer root.close(io);
    var root_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const repo = root_buf[0..try root.realPath(io, &root_buf)];
    var output_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const output: []const u8 = if (seg_dir) |sd| blk: {
        const out_dir = Io.Dir.cwd().openDir(io, sd, .{}) catch break :blk "";
        defer out_dir.close(io);
        break :blk output_buf[0..try out_dir.realPath(io, &output_buf)];
    } else "";
    const process: git.ProcessRunner = .{ .io = io };
    return discover(allocator, io, root, repo, output, git_runner orelse process.runner());
}

// The discovery allocator is a call-scoped arena, including Git's backing
// storage and the generated fallback paths.
fn discover(allocator: Allocator, io: Io, root: Io.Dir, repo: []const u8, output: []const u8, runner: git.Runner) ![][]const u8 {
    const excluded = if (output.len != 0)
        if (nestedPath(repo, output)) |path| try portablePath(allocator, path) else null
    else
        null;
    var paths: std.ArrayList([]const u8) = .empty;
    if (try gitWorktree(allocator, io, repo, runner)) |worktree| {
        if (!std.fs.path.isAbsolute(worktree)) return error.InvalidGitOutput;
        var canonical_buf: [Io.Dir.max_path_bytes]u8 = undefined;
        const canonical = canonical_buf[0..try Io.Dir.realPathFileAbsolute(io, worktree, &canonical_buf)];
        const prefix = if (eql(u8, canonical, repo)) "" else try portablePath(allocator, nestedPath(canonical, repo) orelse return error.InvalidGitOutput);
        const files = try runner.listTrackedAndUntrackedFiles(allocator, worktree);
        for (files.items) |path| {
            const rel = if (prefix.len == 0) path else blk: {
                if (path.len <= prefix.len or !std.mem.startsWith(u8, path, prefix) or path[prefix.len] != '/') continue;
                break :blk path[prefix.len + 1 ..];
            };
            if (try eligiblePath(rel, excluded)) try paths.append(allocator, rel);
        }
    } else {
        var remaining: usize = max_walk_entries;
        try walk(allocator, io, root, "", excluded, 0, &remaining, &paths);
    }
    std.mem.sortUnstable([]const u8, paths.items, {}, struct {
        fn less(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.less);
    return paths.items;
}

fn walk(allocator: Allocator, io: Io, dir: Io.Dir, prefix: []const u8, excluded: ?[]const u8, depth: usize, remaining: *usize, paths: *std.ArrayList([]const u8)) !void {
    if (depth > max_walk_depth) return error.DiscoveryLimitExceeded;
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (remaining.* == 0) return error.DiscoveryLimitExceeded;
        remaining.* -= 1;
        if (filteredComponent(entry.name)) continue;
        if (!validComponent(entry.name)) return error.InvalidDiscoveredPath;
        const kind = if (entry.kind != .unknown) entry.kind else blk: {
            const stat = dir.statFile(io, entry.name, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
            break :blk stat.kind;
        };
        if (kind != .file and kind != .directory) continue;
        const path = if (prefix.len == 0) try allocator.dupe(u8, entry.name) else try std.fmt.allocPrint(allocator, "{s}/{s}", .{ prefix, entry.name });
        if (excluded) |skip| if (eql(u8, path, skip)) continue;
        if (kind == .directory) {
            const child = dir.openDir(io, entry.name, .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound, error.NotDir, error.SymLinkLoop => continue,
                else => return err,
            };
            defer child.close(io);
            try walk(allocator, io, child, path, excluded, depth + 1, remaining, paths);
        } else {
            try paths.append(allocator, path);
        }
    }
}

fn insertChunk(stmt: *sqlite.Stmt, id: i64, lines: []const u32, start: usize, end: usize, kind: []const u8, name: []const u8, signature: []const u8, source: []const u8) !void {
    assert(start >= 1 and start <= end and end < lines.len);
    try stmt.bindInt(1, id);
    try stmt.bindInt(2, @intCast(start));
    try stmt.bindInt(3, @intCast(end));
    try stmt.bindText(4, kind);
    try stmt.bindText(5, name);
    try stmt.bindText(6, signature);
    try stmt.bindText(7, source[lines[start - 1]..lines[end]]);
    try execute(stmt);
}

fn storeGap(stmt: *sqlite.Stmt, id: i64, lines: []const u32, start: usize, end_exclusive: usize, path: []const u8, source: []const u8) !usize {
    var first = start;
    var written: usize = 0;
    while (first < end_exclusive) {
        const end = @min(first + 80, end_exclusive);
        try insertChunk(stmt, id, lines, first, end - 1, "text", path, "", source);
        written += 1;
        first = end;
    }
    return written;
}

fn storeAnalysis(allocator: Allocator, db: *const sqlite.Db, id: i64, path: []const u8, source: []const u8, result: ts.Analysis) !usize {
    var lines: std.ArrayList(u32) = .empty;
    defer lines.deinit(allocator);
    try lines.append(allocator, 0);
    for (source, 0..) |byte, i| if (byte == '\n' and i + 1 < source.len) try lines.append(allocator, @intCast(i + 1));
    try lines.append(allocator, @intCast(source.len));
    const chunks = try allocator.dupe(ts.Chunk, result.chunks);
    defer allocator.free(chunks);
    std.mem.sortUnstable(ts.Chunk, chunks, {}, struct {
        fn less(_: void, a: ts.Chunk, b: ts.Chunk) bool {
            return a.start_line < b.start_line or (a.start_line == b.start_line and a.end_line < b.end_line);
        }
    }.less);
    var chunk = try db.prepare("INSERT INTO code_chunks(file_id,start_line,end_line,kind,name,signature,content) VALUES (?,?,?,?,?,?,?)");
    defer chunk.finalize();
    var next_line: usize = 1;
    var written: usize = 0;
    for (chunks) |item| {
        assert(item.name.len > 0);
        written += try storeGap(&chunk, id, lines.items, next_line, item.start_line, path, source);
        try insertChunk(&chunk, id, lines.items, item.start_line, item.end_line, @tagName(item.kind), item.name, item.signature, source);
        written += 1;
        next_line = @max(next_line, item.end_line + 1);
    }
    written += try storeGap(&chunk, id, lines.items, next_line, lines.items.len, path, source);
    assert(written > 0);

    var symbol = try db.prepare("INSERT INTO symbols(file_id,name,kind,line) VALUES (?,?,?,?) ON CONFLICT(file_id,line,column,name) DO NOTHING");
    defer symbol.finalize();
    for (result.symbols) |item| {
        assert(item.line > 0 and item.name.len > 0);
        try symbol.bindInt(1, id);
        try symbol.bindText(2, item.name);
        try symbol.bindText(3, @tagName(item.kind));
        try symbol.bindInt(4, @intCast(item.line));
        try execute(&symbol);
    }
    var import = try db.prepare("INSERT INTO imports(file_id,line,target) VALUES (?,?,?) ON CONFLICT(file_id,line,target) DO NOTHING");
    defer import.finalize();
    for (result.imports) |item| {
        assert(item.line > 0 and item.path.len > 0);
        try import.bindInt(1, id);
        try import.bindInt(2, @intCast(item.line));
        try import.bindText(3, item.path);
        try execute(&import);
    }
    var call = try db.prepare("INSERT INTO call_edges(file_id,line,caller,callee) VALUES (?,?,?,?) ON CONFLICT(file_id,line,column,caller,callee) DO NOTHING");
    defer call.finalize();
    for (result.calls) |item| {
        assert(item.line > 0 and item.callee_name.len > 0);
        try call.bindInt(1, id);
        try call.bindInt(2, @intCast(item.line));
        try call.bindText(3, item.caller_name);
        try call.bindText(4, item.callee_name);
        try execute(&call);
    }
    return written;
}

fn isTokenByte(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '_' or byte >= 0x80;
}

fn insertPosting(stmt: *sqlite.Stmt, term: []const u8) !void {
    assert(term.len != 0 and term.len <= seg.max_term_length);
    try stmt.bindBlob(2, term);
    try execute(stmt);
}

fn storePostings(allocator: Allocator, db: *const sqlite.Db, id: i64, normalized: []const u8) !void {
    var stmt = try db.prepare("INSERT INTO code_index_postings(file_id,term,line) VALUES (?,?,?)");
    defer stmt.finalize();
    try stmt.bindInt(1, id);
    var tokens: std.StringHashMapUnmanaged(void) = .empty;
    defer tokens.deinit(allocator);
    var trigrams: std.AutoHashMapUnmanaged(u24, void) = .empty;
    defer trigrams.deinit(allocator);
    var lines = std.mem.splitScalar(u8, normalized, '\n');
    var line_number: i64 = 0;
    while (lines.next()) |line| {
        line_number += 1;
        try stmt.bindInt(3, line_number);
        tokens.clearRetainingCapacity();
        trigrams.clearRetainingCapacity();
        var end: usize = 0;
        while (end < line.len) {
            const start = end;
            end += 1;
            if (!isTokenByte(line[start])) continue;
            while (end < line.len and isTokenByte(line[end])) : (end += 1) {}
            const token = line[start..end];
            if (token.len <= seg.max_term_length and !(try tokens.getOrPut(allocator, token)).found_existing)
                try insertPosting(&stmt, token);
        }
        if (line.len >= 3) for (0..line.len - 2) |i| {
            const trigram = line[i..][0..3];
            const key = std.mem.readInt(u24, trigram, .little);
            if (!(try trigrams.getOrPut(allocator, key)).found_existing)
                try insertPosting(&stmt, &(.{0} ++ trigram.*));
        };
    }
}

fn publishGeneration(allocator: Allocator, io: Io, db: *const sqlite.Db, dir: Io.Dir, repo: []const u8) !Generation {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const terms_allocator = arena.allocator();
    const Term = struct { key: []const u8, start: usize };
    var terms: std.ArrayList(Term) = .empty;
    defer terms.deinit(allocator);
    var postings: std.ArrayList(seg.Posting) = .empty;
    defer postings.deinit(allocator);
    {
        var rows = try db.prepare(
            "SELECT p.term,p.file_id,p.line FROM code_index_postings p JOIN code_files f ON f.id=p.file_id " ++
                "WHERE f.repo=? ORDER BY p.term,p.file_id,p.line",
        );
        defer rows.finalize();
        try rows.bindText(1, repo);
        while (try rows.step() == .row) {
            const term = try rows.columnBlob(0);
            assert(term.len != 0);
            if (terms.items.len == 0 or !eql(u8, terms.items[terms.items.len - 1].key, term)) {
                if (terms.items.len == seg.max_segment_terms) return error.TooManyTerms;
                try terms.append(allocator, .{ .key = try terms_allocator.dupe(u8, term), .start = postings.items.len });
            }
            if (postings.items.len == seg.max_decoded_postings) return error.TooManyPostings;
            const file_id = std.math.cast(u32, rows.columnInt(1)) orelse return error.InvalidFileId;
            const line = std.math.cast(u32, rows.columnInt(2)) orelse return error.InvalidLine;
            assert(file_id > 0 and line > 0);
            const posting: seg.Posting = .{ .file_id = file_id, .line = line };
            if (postings.items.len > terms.items[terms.items.len - 1].start)
                assert(postings.items[postings.items.len - 1].order(posting) == .lt);
            try postings.append(allocator, posting);
        }
    }
    const entries = try allocator.alloc(seg.TermEntry, terms.items.len);
    defer allocator.free(entries);
    var bloom = try seg.BloomFilter.init(allocator, @intCast(entries.len), 0.01);
    defer bloom.deinit();
    for (terms.items, entries, 0..) |term, *entry, i| {
        const end = if (i + 1 == entries.len) postings.items.len else terms.items[i + 1].start;
        assert(term.start < end);
        entry.* = .{ .term = term.key, .postings = postings.items[term.start..end] };
        bloom.add(term.key);
    }

    var random: [16]u8 = undefined;
    io.random(&random);
    const generation: Generation = .{ .id = std.fmt.bytesToHex(random, .lower) };
    try seg.SegmentWriter.write(allocator, io, dir, &generation.segment(), entries);
    errdefer generation.remove(io, dir);
    try bloom.save(io, dir, &generation.bloom());
    assert(try generation.exists(io, dir));
    return generation;
}

const testing = std.testing;

fn expectInt(db: *const sqlite.Db, sql: []const u8, value: i64) !void {
    var stmt = try db.prepare(sql);
    defer stmt.finalize();
    try testing.expectEqual(sqlite.Step.row, try stmt.step());
    try testing.expectEqual(value, stmt.columnInt(0));
    try testing.expectEqual(sqlite.Step.done, try stmt.step());
}

fn expectStats(stats: IndexStats, total: usize, indexed: usize, skipped: usize, deleted: usize, full: bool) !void {
    try testing.expectEqual(total, stats.total_files);
    try testing.expectEqual(indexed, stats.indexed_files);
    try testing.expectEqual(skipped, stats.skipped_files);
    try testing.expectEqual(deleted, stats.deleted_files);
    try testing.expectEqual(full, stats.rebuilt_full);
    try testing.expectEqual(!full, stats.incremental);
    try testing.expectEqual(indexed == 0, stats.chunks_written == 0);
}

fn expectHit(db: *const sqlite.Db, repo: []const u8, output: []const u8, token: []const u8, trigram: [3]u8, expected: ?seg.Posting) !void {
    const allocator = testing.allocator;
    var index = try openSearchIndex(allocator, testing.io, db, output, repo);
    defer index.deinit();
    try testing.expectEqual(@as(u16, 2), index.segment.header.version);
    try testing.expect(index.segment.termCount() > 0);
    for (0..index.segment.termCount()) |i| try testing.expect(index.bloom.mayContain(index.segment.termAt(i)));
    const token_hits = try index.lookupToken(allocator, token);
    defer allocator.free(token_hits);
    const trigram_hits = try index.lookupTrigram(allocator, trigram);
    defer allocator.free(trigram_hits);
    if (expected) |hit| {
        try testing.expectEqualSlices(seg.Posting, &.{hit}, token_hits);
        try testing.expectEqualSlices(seg.Posting, &.{hit}, trigram_hits);
    } else {
        try testing.expectEqual(0, token_hits.len);
        try testing.expectEqual(0, trigram_hits.len);
    }
}

fn nonGitEnvironment(allocator: Allocator, repo: []const u8) !std.process.Environ.Map {
    // testing.tmpDir lives under .zig-cache, which can itself be in a Git
    // checkout; isolate it from Git's ancestor worktree discovery.
    var env = std.process.Environ.Map.init(allocator);
    errdefer env.deinit();
    try env.put("GIT_CEILING_DIRECTORIES", std.fs.path.dirname(repo).?);
    try env.put("LC_ALL", "C");
    return env;
}

test "initial index, no-op, same-stamp one-file edit of five, deletion and segment recovery" {
    const allocator = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const repo = root_buf[0..try tmp.dir.realPath(io, &root_buf)];
    const output = try std.fs.path.join(allocator, &.{ repo, "search-artifacts" });
    defer allocator.free(output);
    var env = try nonGitEnvironment(allocator, repo);
    defer env.deinit();
    const process: git.ProcessRunner = .{ .io = io, .environ_map = &env };
    const opts: IndexOptions = .{ .git_runner = process.runner() };
    const initial = "import { x } from './old';\nfunction Quasar() { return firstcall(); }\n";
    const edited = "import { x } from './new';\nfunction Nebula() { return aftercall(); }\n";
    comptime assert(initial.len == edited.len);
    try tmp.dir.writeFile(io, .{ .sub_path = "a.ts", .data = initial });
    for ([_][]const u8{ "b.ts", "c.ts", "d.ts", "e.ts" }) |path| {
        try tmp.dir.writeFile(io, .{ .sub_path = path, .data = "function retained() { return xyz(); }\n" });
    }
    var db = try sqlite.Db.openMemory();
    defer db.close();
    try db.initSchema();
    try testing.expectError(error.IndexNotPublished, openSearchIndex(allocator, io, &db, output, repo));
    const first = try indexRepo(allocator, io, &db, output, repo, opts);
    try expectStats(first, 5, 5, 0, 0, true);
    try testing.expectEqual(6, first.chunks_written);
    const original_generation = (try readGeneration(&db, repo, output)).?;
    try expectInt(&db, "SELECT count(*) FROM code_files WHERE length(content_hash)=64 AND size_bytes>0 AND mtime_ns IS NOT NULL AND rel_path=path", 5);
    try expectInt(&db, "SELECT count(*) FROM code_chunks_fts WHERE code_chunks_fts MATCH 'quasar'", 1);
    try expectInt(&db, "SELECT count(*) FROM symbols WHERE name='Quasar'", 1);
    try expectInt(&db, "SELECT count(*) FROM imports WHERE target='./old'", 1);
    try expectInt(&db, "SELECT count(*) FROM call_edges WHERE caller='Quasar' AND callee='firstcall'", 1);
    var file_id_stmt = try db.prepare("SELECT id FROM code_files WHERE path='a.ts'");
    defer file_id_stmt.finalize();
    try testing.expectEqual(sqlite.Step.row, try file_id_stmt.step());
    const a_id = file_id_stmt.columnInt(0);
    try testing.expectEqual(sqlite.Step.done, try file_id_stmt.step());
    const a_hit: seg.Posting = .{ .file_id = @intCast(a_id), .line = 2 };
    try expectHit(&db, repo, output, "QUASAR", "QUA".*, a_hit);

    // Any analysis rewrite for an unchanged file aborts the transaction,
    // even if the implementation falsely reports it as skipped.
    try db.exec(
        \\CREATE TRIGGER forbid_other_delete BEFORE DELETE ON code_chunks
        \\WHEN (SELECT path FROM code_files WHERE id=old.file_id) <> 'a.ts'
        \\BEGIN SELECT RAISE(ABORT, 'unexpected rewrite of an unchanged chunk'); END;
        \\CREATE TRIGGER forbid_other_insert BEFORE INSERT ON code_chunks
        \\WHEN (SELECT path FROM code_files WHERE id=new.file_id) <> 'a.ts'
        \\BEGIN SELECT RAISE(ABORT, 'unexpected rewrite of an unchanged chunk'); END;
    );
    try expectStats(try indexRepo(allocator, io, &db, output, repo, opts), 5, 0, 5, 0, false);
    try testing.expectEqual(original_generation, (try readGeneration(&db, repo, output)).?);

    const old_stat = try tmp.dir.statFile(io, "a.ts", .{});
    try tmp.dir.writeFile(io, .{ .sub_path = "a.ts", .data = edited });
    {
        const file = try tmp.dir.openFile(io, "a.ts", .{ .mode = .read_write });
        defer file.close(io);
        try file.setTimestamps(io, .{ .modify_timestamp = .{ .new = old_stat.mtime } });
    }
    const new_stat = try tmp.dir.statFile(io, "a.ts", .{});
    try testing.expectEqual(old_stat.mtime, new_stat.mtime);
    try testing.expectEqual(old_stat.size, new_stat.size);

    // Fail after both artifacts have been staged but before the DB commits.
    try db.exec(
        \\CREATE TRIGGER forbid_publish BEFORE UPDATE ON code_index_state
        \\BEGIN SELECT RAISE(ABORT, 'forced publication failure'); END;
    );
    try testing.expectError(error.Constraint, indexRepo(allocator, io, &db, output, repo, opts));
    try testing.expectEqual(original_generation, (try readGeneration(&db, repo, output)).?);
    try expectInt(&db, "SELECT count(*) FROM code_chunks_fts WHERE code_chunks_fts MATCH 'quasar'", 1);
    try expectInt(&db, "SELECT count(*) FROM symbols WHERE name='Nebula'", 0);
    try expectHit(&db, repo, output, "QUASAR", "QUA".*, a_hit);
    try db.exec("DROP TRIGGER forbid_publish");

    const changed = try indexRepo(allocator, io, &db, output, repo, opts);
    try expectStats(changed, 5, 1, 4, 0, false);
    try testing.expectEqual(2, changed.chunks_written);
    const changed_generation = (try readGeneration(&db, repo, output)).?;
    try testing.expect(!std.meta.eql(original_generation, changed_generation));
    try expectInt(&db, "SELECT count(*) FROM code_chunks_fts WHERE code_chunks_fts MATCH 'quasar OR firstcall'", 0);
    try expectInt(&db, "SELECT count(*) FROM code_chunks_fts WHERE code_chunks_fts MATCH 'nebula AND aftercall'", 1);
    try expectInt(&db, "SELECT count(*) FROM symbols WHERE name='Quasar'", 0);
    try expectInt(&db, "SELECT count(*) FROM symbols WHERE name='Nebula'", 1);
    try expectInt(&db, "SELECT count(*) FROM imports WHERE target='./old'", 0);
    try expectInt(&db, "SELECT count(*) FROM imports WHERE target='./new'", 1);
    try expectInt(&db, "SELECT count(*) FROM call_edges WHERE callee='firstcall'", 0);
    try expectInt(&db, "SELECT count(*) FROM call_edges WHERE caller='Nebula' AND callee='aftercall'", 1);
    try expectHit(&db, repo, output, "QUASAR", "QUA".*, null);
    try expectHit(&db, repo, output, "NEBULA", "BUL".*, a_hit);

    try tmp.dir.deleteFile(io, "a.ts");
    try expectStats(try indexRepo(allocator, io, &db, output, repo, opts), 4, 0, 4, 1, false);
    try expectInt(&db, "SELECT count(*) FROM code_files WHERE path='a.ts'", 0);
    try expectInt(&db, "SELECT count(*) FROM code_chunks", 4);
    try expectInt(&db, "SELECT count(*) FROM code_chunks_fts", 4);
    try expectInt(&db, "SELECT count(*) FROM code_chunks_fts WHERE code_chunks_fts MATCH 'nebula OR aftercall'", 0);
    try expectInt(&db, "SELECT count(*) FROM symbols WHERE name='Nebula'", 0);
    try expectInt(&db, "SELECT count(*) FROM imports", 0);
    try expectInt(&db, "SELECT count(*) FROM call_edges WHERE callee='aftercall'", 0);
    try expectHit(&db, repo, output, "NEBULA", "BUL".*, null);

    const dir = try Io.Dir.openDirAbsolute(io, output, .{ .iterate = true });
    defer dir.close(io);
    const generation = (try readGeneration(&db, repo, output)).?;
    var files = dir.iterate();
    var count: usize = 0;
    while (try files.next(io)) |entry| {
        try testing.expect(eql(u8, entry.name, &generation.segment()) or eql(u8, entry.name, &generation.bloom()));
        count += 1;
    }
    try testing.expectEqual(2, count);
    try dir.deleteFile(io, &generation.bloom());
    try expectStats(try indexRepo(allocator, io, &db, output, repo, opts), 4, 0, 4, 0, false);
    const repaired = (try readGeneration(&db, repo, output)).?;
    try testing.expect(try repaired.exists(io, dir));
    try testing.expect(!std.meta.eql(generation, repaired));
    try expectHit(&db, repo, output, "NEBULA", "BUL".*, null);
}

test "non-Git discovery filters generated directories, binaries and oversize sources" {
    const io = testing.io;
    const allocator = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const repo = root_buf[0..try tmp.dir.realPath(io, &root_buf)];
    const output = try std.fs.path.join(allocator, &.{ repo, "generated-index" });
    defer allocator.free(output);
    var env = try nonGitEnvironment(allocator, repo);
    defer env.deinit();
    const process: git.ProcessRunner = .{ .io = io, .environ_map = &env };
    const opts: IndexOptions = .{ .git_runner = process.runner() };
    for ([_][]const u8{ "build", "node_modules", ".zig-cache", "generated-index" }) |path| {
        const dir = try tmp.dir.createDirPathOpen(io, path, .{});
        defer dir.close(io);
        try dir.writeFile(io, .{ .sub_path = "junk.ts", .data = "function junk() {}" });
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "blob.ts", .data = "foo\x00bar" });
    try tmp.dir.writeFile(io, .{ .sub_path = "readme", .data = "docs and guide" });
    const large = try tmp.dir.createFile(io, "large.ts", .{});
    defer large.close(io);
    try large.setLength(io, max_file_bytes + 1);
    var db = try sqlite.Db.openMemory();
    defer db.close();
    try db.initSchema();
    try expectStats(try indexRepo(allocator, io, &db, output, repo, opts), 3, 1, 2, 0, true);
    try expectInt(&db, "SELECT count(*) FROM code_files", 1);
    try expectInt(&db, "SELECT count(*) FROM code_chunks_fts WHERE code_chunks_fts MATCH 'guide'", 1);
    try tmp.dir.writeFile(io, .{ .sub_path = "readme", .data = "no\x00longer text" });
    try expectStats(try indexRepo(allocator, io, &db, output, repo, opts), 3, 0, 3, 1, false);
    var index = try openSearchIndex(allocator, io, &db, output, repo);
    defer index.deinit();
    try testing.expectEqual(0, index.segment.termCount());
    try testing.expect(!index.bloom.mayContain("guide"));
}

fn gitSetup(runner: git.Runner, repo: []const u8, args: []const []const u8) !void {
    const result = try runner.run(testing.allocator, repo, args);
    defer result.deinit(testing.allocator);
    try testing.expect(result.term.success());
}

test "Git discovery respects ignores and removes a tracked file missing from disk" {
    const io = testing.io;
    const allocator = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const repo = root_buf[0..try tmp.dir.realPath(io, &root_buf)];
    const output = try std.fs.path.join(allocator, &.{ repo, "artifact-dir" });
    defer allocator.free(output);
    var env = std.process.Environ.Map.init(allocator);
    defer env.deinit();
    try env.put("GIT_CONFIG_NOSYSTEM", "1");
    const config_path = try std.fs.path.join(allocator, &.{ repo, "nonexistent-gitconfig" });
    defer allocator.free(config_path);
    try env.put("GIT_CONFIG_GLOBAL", config_path);
    const process: git.ProcessRunner = .{ .io = io, .environ_map = &env };
    const runner = process.runner();
    try gitSetup(runner, repo, &.{ "init", "--quiet", "--template=", "--initial-branch=main" });
    try tmp.dir.writeFile(io, .{ .sub_path = ".gitignore", .data = "*.hidden\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "tracked.ts", .data = "function tracked() {}" });
    try tmp.dir.writeFile(io, .{ .sub_path = "ignored.hidden", .data = "exclude me" });
    try tmp.dir.writeFile(io, .{ .sub_path = "untracked.ts", .data = "function visible() {}" });
    try gitSetup(runner, repo, &.{ "add", "--", "tracked.ts" });
    const opts: IndexOptions = .{ .git_runner = runner };
    var db = try sqlite.Db.openMemory();
    defer db.close();
    try db.initSchema();
    try expectStats(try indexRepo(allocator, io, &db, output, repo, opts), 3, 3, 0, 0, true);
    try expectInt(&db, "SELECT count(*) FROM code_files WHERE path='ignored.hidden'", 0);
    try tmp.dir.deleteFile(io, "tracked.ts");
    try expectStats(try indexRepo(allocator, io, &db, output, repo, opts), 2, 0, 2, 1, false);
    try expectInt(&db, "SELECT count(*) FROM symbols WHERE name='tracked'", 0);
    try expectInt(&db, "SELECT count(*) FROM symbols WHERE name='visible'", 1);
    try expectStats(try indexRepo(allocator, io, &db, output, repo, .{ .git_runner = runner, .full = true }), 2, 2, 0, 0, true);
}
