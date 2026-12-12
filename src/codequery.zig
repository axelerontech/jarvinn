//! Shared repository queries for transient CLI and daemon clients.
//! Results own their storage and must be deinitialized by the caller.
const std = @import("std");
const builtin = @import("builtin");
const codeidx = @import("codeidx.zig");
const sqlite = @import("sqlite.zig");
const ts = @import("ts.zig");
const seg = @import("seg");
const git = @import("git");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Arena = std.heap.ArenaAllocator;
const assert = std.debug.assert;
const eql = std.mem.eql;
const log = std.log.scoped(.codequery);

pub const Context = struct {
    repo_path: []const u8,
    db: ?*const sqlite.Db = null,
    seg_dir: ?[]const u8 = null,
    git_runner: ?git.Runner = null,
};
pub const SearchContext = Context;
pub const SearchOptions = struct {
    query: []const u8,
    no_db: bool = false,
    /// Require identifier boundaries at the edges of a literal whose first
    /// or last byte is an identifier byte. Matching remains ASCII-insensitive.
    exact: bool = false,
    path_filter: []const u8 = "",
    file_pattern: []const u8 = "",
    file_type: []const u8 = "",
    /// Maximum number of returned file groups (not matching lines).
    limit: usize = 30,
};
pub const QueryOptions = SearchOptions;
pub const Format = enum { json, text };

pub const Definition = struct { name: []const u8, kind: []const u8, line: usize };
pub const FileGroup = struct {
    file: []const u8,
    lines: []const usize,
    line_texts: []const []const u8,
    definitions: []const Definition,
};
pub const SearchResult = struct {
    arena: Arena,
    file_groups: []const FileGroup,
    pub const write = writeSearch;
    pub fn deinit(self: *SearchResult) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
pub const ReadOptions = struct {
    start_line: usize = 0,
    end_line: usize = 0,
    lines: ?[]const u8 = null,
    full: bool = false,
};
pub const ReadResult = struct {
    arena: Arena,
    path: []const u8,
    lines: []const []const u8,
    start_line: usize,
    end_line: usize,
    total_lines: usize,
    truncated: bool,
    pub const write = writeRead;
    pub fn deinit(self: *ReadResult) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
pub const FindResult = struct {
    arena: Arena,
    files: []const []const u8,
    total: usize,
    truncated: bool,
    pub const write = writeFind;
    pub fn deinit(self: *FindResult) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
pub const Caller = struct {
    repo: []const u8,
    file: []const u8,
    line: usize,
    column: usize,
    enclosing_scope: []const u8,
    definition_line: ?usize,
};
pub const CallersResult = struct {
    arena: Arena,
    symbol: []const u8,
    callers: []const Caller,
    pub const write = writeCallers;
    pub fn deinit(self: *CallersResult) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
pub const Import = struct {
    repo: []const u8,
    file: []const u8,
    line: usize,
    target: []const u8,
    enclosing_scope: []const u8,
};
pub const ImportsResult = struct {
    arena: Arena,
    path: []const u8,
    imports: []const Import,
    imported_by: []const Import,
    pub const write = writeImports;
    pub fn deinit(self: *ImportsResult) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

const auto_lines = 200;
const max_read_bytes = 32 * 1024 * 1024;

fn pathValid(path: []const u8) bool {
    if (path.len == 0 or std.fs.path.isAbsolute(path) or std.mem.findScalar(u8, path, 0) != null) return false;
    if (builtin.os.tag == .windows and std.mem.findAny(u8, path, "\\:") != null) return false;
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or eql(u8, part, ".") or eql(u8, part, "..")) return false;
    }
    assert(path[0] != '/');
    return true;
}

/// Traverse relative to a held root descriptor, never through an untrusted
/// symlink. An explicit read may first canonicalize a symlink target, then
/// re-open the canonical relative path using this same traversal.
fn openRegular(io: Io, root: Io.Dir, path: []const u8) !Io.File {
    assert(pathValid(path));
    var parts = std.mem.splitScalar(u8, path, '/');
    var parent = root;
    var owns_parent = false;
    defer if (owns_parent) parent.close(io);
    var name = parts.next().?;
    while (parts.next()) |next| {
        const child = try parent.openDir(io, name, .{ .follow_symlinks = false });
        if (owns_parent) parent.close(io);
        parent = child;
        owns_parent = true;
        name = next;
    }
    switch ((try parent.statFile(io, name, .{ .follow_symlinks = false })).kind) {
        .file => {},
        .sym_link => return error.SymLinkLoop,
        else => return error.NotRegularFile,
    }
    const file = try parent.openFile(io, name, .{ .follow_symlinks = false, .allow_directory = false });
    errdefer file.close(io);
    const stat = try file.stat(io);
    if (stat.kind != .file) return error.NotRegularFile;
    assert(stat.kind == .file);
    return file;
}

fn relativeWithin(root: []const u8, absolute: []const u8) ?[]const u8 {
    assert(root.len != 0);
    if (!std.mem.startsWith(u8, absolute, root) or absolute.len <= root.len) return null;
    const start = if (std.fs.path.isSep(root[root.len - 1])) root.len else blk: {
        if (!std.fs.path.isSep(absolute[root.len])) return null;
        break :blk root.len + 1;
    };
    assert(start <= absolute.len);
    return absolute[start..];
}

fn readSource(allocator: Allocator, io: Io, file: Io.File, max_size: usize) ![]u8 {
    assert(max_size > 0);
    var buffer: [8192]u8 = undefined;
    var reader = file.reader(io, &buffer);
    const source = reader.interface.allocRemaining(allocator, .limited(max_size)) catch |err| switch (err) {
        error.ReadFailed => return reader.err orelse err,
        else => return err,
    };
    assert(source.len <= max_size);
    return source;
}

const Lines = struct {
    remaining: []const u8,
    fn next(self: *Lines) ?[]const u8 {
        if (self.remaining.len == 0) return null;
        const last = std.mem.findScalar(u8, self.remaining, '\n') orelse self.remaining.len;
        const line = self.remaining[0..last];
        self.remaining = if (last == self.remaining.len) "" else self.remaining[last + 1 ..];
        return if (line.len > 0 and line[line.len - 1] == '\r') line[0 .. line.len - 1] else line;
    }
};

const LineRange = struct { first: usize, last: usize };
fn parseRange(options: ReadOptions) !LineRange {
    if (options.lines) |s| {
        const dash = std.mem.findScalar(u8, s, '-') orelse return error.InvalidLineRange;
        if (dash == 0 or dash == s.len - 1) return error.InvalidLineRange;
        for (s[0..dash]) |c| if (!std.ascii.isDigit(c)) return error.InvalidLineRange;
        for (s[dash + 1 ..]) |c| if (!std.ascii.isDigit(c)) return error.InvalidLineRange;
        const first = std.fmt.parseInt(usize, s[0..dash], 10) catch return error.InvalidLineRange;
        const last = std.fmt.parseInt(usize, s[dash + 1 ..], 10) catch return error.InvalidLineRange;
        if (first == 0 or first > last) return error.InvalidLineRange;
        assert(last != 0);
        return .{ .first = first, .last = last };
    }
    const first = @max(options.start_line, 1);
    const last = if (options.end_line == 0) std.math.maxInt(usize) else options.end_line;
    if (first > last) return error.InvalidLineRange;
    assert(first <= last);
    return .{ .first = first, .last = last };
}

/// Read an explicit, repository-relative path. In-root symlinks are allowed;
/// external targets and traversal are rejected before reading file data.
pub fn readFile(allocator: Allocator, io: Io, repo_path: []const u8, rel_path: []const u8, options: ReadOptions) !ReadResult {
    if (repo_path.len == 0 or !pathValid(rel_path)) return error.InvalidPath;
    const requested = try parseRange(options);
    const root = try Io.Dir.cwd().openDir(io, repo_path, .{});
    defer root.close(io);
    var root_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const canonical_root = root_buf[0..try root.realPath(io, &root_buf)];
    const file = openRegular(io, root, rel_path) catch |err| switch (err) {
        error.SymLinkLoop, error.NotDir => blk: {
            var target_buf: [Io.Dir.max_path_bytes]u8 = undefined;
            const canonical = target_buf[0..try root.realPathFile(io, rel_path, &target_buf)];
            const relative = relativeWithin(canonical_root, canonical) orelse return error.PathOutsideRepo;
            if (builtin.os.tag == .windows) for (target_buf[canonical.len - relative.len .. canonical.len]) |*c| {
                if (c.* == '\\') c.* = '/';
            };
            if (!pathValid(relative)) return error.InvalidPath;
            break :blk try openRegular(io, root, relative);
        },
        else => return err,
    };
    defer file.close(io);
    var file_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const actual = file_buf[0..try file.realPath(io, &file_buf)];
    if (relativeWithin(canonical_root, actual) == null) return error.PathOutsideRepo;

    var arena = Arena.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    const source = try readSource(a, io, file, max_read_bytes);
    var list: std.ArrayList([]const u8) = .empty;
    var iter: Lines = .{ .remaining = source };
    var total: usize = 0;
    var truncated = false;
    while (iter.next()) |line| {
        total += 1;
        if (total < requested.first or total > requested.last) continue;
        if (!options.full and list.items.len == auto_lines) {
            truncated = true;
            continue;
        }
        try list.append(a, line);
    }
    const first = if (list.items.len == 0) 0 else requested.first;
    const last = if (first == 0) 0 else first + list.items.len - 1;
    assert(last <= total);
    assert(options.full or list.items.len <= auto_lines);
    assert(!truncated or list.items.len == auto_lines);
    return .{
        .path = try a.dupe(u8, rel_path),
        .lines = list.items,
        .start_line = first,
        .end_line = last,
        .total_lines = total,
        .truncated = truncated,
        .arena = arena,
    };
}

fn isToken(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_' or c >= 0x80;
}

fn matchesLine(line: []const u8, options: SearchOptions) bool {
    assert(options.query.len > 0);
    const query = options.query;
    var start: usize = 0;
    while (std.ascii.findIgnoreCasePos(line, start, query)) |i| {
        const end = i + query.len;
        assert(end <= line.len);
        if (!options.exact or
            ((!isToken(query[0]) or i == 0 or !isToken(line[i - 1])) and
                (!isToken(query[query.len - 1]) or end == line.len or !isToken(line[end])))) return true;
        start = i + 1;
    }
    return false;
}

const GlobAtom = struct { consumed: usize, matches: bool };
fn globAtom(pattern: []const u8, byte: u8, insensitive: bool) GlobAtom {
    assert(pattern.len > 0);
    const c = if (insensitive) std.ascii.toLower(byte) else byte;
    switch (pattern[0]) {
        '?' => return .{ .consumed = 1, .matches = true },
        '\\' => if (pattern.len >= 2) return .{ .consumed = 2, .matches = c == fold(pattern[1], insensitive) },
        '[' => {
            const invert = pattern.len > 1 and (pattern[1] == '!' or pattern[1] == '^');
            const first: usize = if (invert) 2 else 1;
            var i = first;
            var matched = false;
            while (i < pattern.len and (i == first or pattern[i] != ']')) {
                const low = fold(pattern[i], insensitive);
                if (i + 2 < pattern.len and pattern[i + 1] == '-' and pattern[i + 2] != ']') {
                    matched = matched or (low <= c and c <= fold(pattern[i + 2], insensitive));
                    i += 3;
                } else {
                    matched = matched or c == low;
                    i += 1;
                }
            }
            if (i < pattern.len) {
                assert(i > first);
                return .{ .consumed = i + 1, .matches = matched != invert };
            }
        },
        else => {},
    }
    return .{ .consumed = 1, .matches = c == fold(pattern[0], insensitive) };
}

fn fold(c: u8, insensitive: bool) u8 {
    return if (insensitive) std.ascii.toLower(c) else c;
}

/// '*' may cross '/', consistent with repository path globs. A '**/' prefix
/// or component also matches zero directories. Backtracking uses constant space.
fn globMatch(pattern: []const u8, path: []const u8, insensitive: bool) bool {
    var p: usize = 0;
    var i: usize = 0;
    var retry_pattern: usize = 0;
    var retry_path: usize = 0;
    var star = false;
    var directories = false;
    while (true) {
        if (p < pattern.len and pattern[p] == '*') {
            const first = p;
            while (p < pattern.len and pattern[p] == '*') : (p += 1) {}
            directories = p - first >= 2 and (first == 0 or pattern[first - 1] == '/') and p < pattern.len and pattern[p] == '/';
            if (directories) p += 1;
            retry_pattern = p;
            retry_path = i;
            star = true;
            continue;
        }
        if (p == pattern.len and i == path.len) return true;
        if (p < pattern.len and i < path.len) {
            const atom = globAtom(pattern[p..], path[i], insensitive);
            assert(atom.consumed <= pattern.len - p);
            if (atom.matches) {
                p += atom.consumed;
                i += 1;
                continue;
            }
        }
        if (!star or retry_path == path.len) return false;
        if (directories) {
            retry_path += (std.mem.findScalar(u8, path[retry_path..], '/') orelse return false) + 1;
        } else retry_path += 1;
        p = retry_pattern;
        i = retry_path;
        assert(retry_path <= path.len);
    }
}

fn matchPath(pattern: []const u8, path: []const u8) bool {
    if (std.mem.findAny(u8, pattern, "*?[") != null) return globMatch(pattern, path, true);
    return std.ascii.findIgnoreCase(path, pattern) != null;
}

fn matchFilePattern(patterns: []const u8, path: []const u8) bool {
    assert(path.len != 0);
    var split = std.mem.splitScalar(u8, patterns, ',');
    var any = false;
    while (split.next()) |part| {
        const pattern = std.mem.trim(u8, part, " \t");
        if (pattern.len == 0) continue;
        any = true;
        const name = if (std.mem.findScalar(u8, pattern, '/') != null) path else std.fs.path.basenamePosix(path);
        if (globMatch(pattern, name, false)) return true;
    }
    return !any;
}

fn languagePattern(name: []const u8) ![]const u8 {
    if (name.len == 0) return "";
    const entries = .{
        .{ "dart", "*.dart" },                                                                    .{ "go", "*.go" },               .{ "zig", "*.zig" },
        .{ "cpp", "*.cpp,*.cc,*.cxx,*.c++,*.C,*.h,*.hh,*.hpp,*.hxx,*.h++,*.H,*.ixx,*.cppm,*.c" }, .{ "c", "*.c,*.h" },             .{ "typescript,ts", "*.ts,*.tsx,*.mts,*.cts" },
        .{ "javascript,js", "*.js,*.jsx,*.mjs,*.cjs" },                                           .{ "java", "*.java" },           .{ "python,py", "*.py" },
        .{ "rust,rs", "*.rs" },                                                                   .{ "ruby,rb", "*.rb" },          .{ "swift", "*.swift" },
        .{ "kotlin,kt", "*.kt,*.kts" },                                                           .{ "csharp,cs", "*.cs" },        .{ "php", "*.php" },
        .{ "html", "*.html,*.htm" },                                                              .{ "css", "*.css" },             .{ "scss", "*.scss,*.sass" },
        .{ "sql", "*.sql" },                                                                      .{ "yaml,yml", "*.yaml,*.yml" }, .{ "json", "*.json" },
        .{ "xml", "*.xml" },                                                                      .{ "proto", "*.proto" },         .{ "shell,sh", "*.sh,*.bash,*.zsh" },
        .{ "markdown,md", "*.md" },                                                               .{ "lua", "*.lua" },             .{ "elixir,ex", "*.ex,*.exs" },
        .{ "scala", "*.scala" },                                                                  .{ "haskell,hs", "*.hs" },       .{ "ocaml,ml", "*.ml,*.mli" },
    };
    inline for (entries) |entry| {
        var names = std.mem.splitScalar(u8, entry[0], ',');
        while (names.next()) |alias| {
            if (std.ascii.eqlIgnoreCase(alias, name)) return entry[1];
        }
    }
    return error.UnknownFileType;
}

fn pathAllowed(path: []const u8, options: SearchOptions, type_pattern: []const u8) bool {
    assert(path.len > 0);
    return (options.path_filter.len == 0 or matchPath(options.path_filter, path)) and
        matchFilePattern(options.file_pattern, path) and matchFilePattern(type_pattern, path);
}

/// Open an index-eligible source, including the same regular-file, size and
/// binary-prefix rules as the index writer. Missing/unusable paths are skipped;
/// permission and other I/O failures remain visible to the caller.
fn openEligible(io: Io, root: Io.Dir, path: []const u8) !?Io.File {
    assert(pathValid(path));
    const file = openRegular(io, root, path) catch |err| switch (err) {
        error.FileNotFound, error.NotDir, error.SymLinkLoop, error.IsDir, error.NotRegularFile => return null,
        else => return err,
    };
    var keep = false;
    defer if (!keep) file.close(io);
    const stat = try file.stat(io);
    assert(stat.kind == .file);
    if (stat.size > codeidx.max_file_bytes) return null;
    var probe: [codeidx.binary_probe_bytes]u8 = undefined;
    const needed: usize = @min(probe.len, stat.size);
    if (try file.readPositionalAll(io, probe[0..needed], 0) != needed) return error.FileChangedDuringQuery;
    if (std.mem.findScalar(u8, probe[0..needed], 0) != null) return null;
    keep = true;
    return file;
}

const GroupBuilder = struct {
    numbers: std.ArrayList(usize) = .empty,
    texts: std.ArrayList([]const u8) = .empty,
    definitions: std.ArrayList(Definition) = .empty,

    fn append(self: *GroupBuilder, a: Allocator, line: usize, text: []const u8) !void {
        assert(line > 0);
        assert(self.numbers.items.len == 0 or self.numbers.items[self.numbers.items.len - 1] < line);
        try self.numbers.append(a, line);
        try self.texts.append(a, try a.dupe(u8, text));
        assert(self.numbers.items.len == self.texts.items.len);
    }

    fn definition(self: *GroupBuilder, a: Allocator, options: SearchOptions, name: []const u8, kind: []const u8, line: usize) !void {
        assert(line != 0);
        if (!matchesLine(name, options) or std.sort.binarySearch(usize, self.numbers.items, line, orderLine) == null) return;
        try self.definitions.append(a, .{ .name = try a.dupe(u8, name), .kind = try a.dupe(u8, kind), .line = line });
        assert(self.definitions.items[self.definitions.items.len - 1].line == line);
    }

    fn finish(self: GroupBuilder, a: Allocator, path: []const u8) !FileGroup {
        assert(path.len != 0);
        assert(self.numbers.items.len != 0);
        assert(self.numbers.items.len == self.texts.items.len);
        return .{ .file = try a.dupe(u8, path), .lines = self.numbers.items, .line_texts = self.texts.items, .definitions = self.definitions.items };
    }
};

fn orderLine(key: usize, item: usize) std.math.Order {
    return std.math.order(key, item);
}

fn searchDisk(allocator: Allocator, a: Allocator, io: Io, ctx: Context, options: SearchOptions, type_pattern: []const u8, groups: *std.ArrayList(FileGroup)) !void {
    assert(groups.items.len == 0);
    var scratch = Arena.init(allocator);
    defer scratch.deinit();
    const paths = try codeidx.discoverPaths(scratch.allocator(), io, ctx.repo_path, ctx.seg_dir, ctx.git_runner);
    const root = try Io.Dir.cwd().openDir(io, ctx.repo_path, .{});
    defer root.close(io);
    for (paths) |path| {
        if (groups.items.len == options.limit) break;
        if (!pathAllowed(path, options, type_pattern)) continue;
        const file = (try openEligible(io, root, path)) orelse continue;
        defer file.close(io);
        const source = try readSource(allocator, io, file, codeidx.max_file_bytes);
        defer allocator.free(source);
        var group: GroupBuilder = .{};
        var iter: Lines = .{ .remaining = source };
        var n: usize = 0;
        while (iter.next()) |line| {
            n += 1;
            if (matchesLine(line, options)) try group.append(a, n, line);
        }
        if (group.numbers.items.len == 0) continue;
        var analysis = try ts.extractAnalysis(allocator, ts.detectLanguage(path), source);
        defer analysis.deinit();
        for (analysis.symbols) |symbol| try group.definition(a, options, symbol.name, @tagName(symbol.kind), symbol.line);
        try groups.append(a, try group.finish(a, path));
    }
    assert(groups.items.len <= options.limit);
}

const null_postings: ?[]seg.Posting = null;
fn candidatePostings(allocator: Allocator, io: Io, db: *const sqlite.Db, ctx: Context, options: SearchOptions) !?[]seg.Posting {
    assert(options.query.len != 0);
    const seg_dir = ctx.seg_dir orelse return null;
    var token = options.exact and options.query.len <= seg.max_term_length;
    for (options.query) |c| token = token and isToken(c);
    if (!token and options.query.len < 3) return null;
    var index = codeidx.openSearchIndex(allocator, io, db, seg_dir, ctx.repo_path) catch |err| switch (err) {
        error.FileNotFound, error.IndexNotPublished, error.IndexGenerationUnavailable => return null_postings,
        else => return err,
    };
    defer index.deinit();
    if (token) return try index.lookupToken(allocator, options.query);
    const query = options.query;
    const first = query[0..3].*;
    const postings = try index.lookupTrigram(allocator, first);
    errdefer allocator.free(postings);
    const last = query[query.len - 3 ..][0..3].*;
    if (postings.len == 0 or std.ascii.eqlIgnoreCase(&first, &last)) return postings;
    const other = try index.lookupTrigram(allocator, last);
    defer allocator.free(other);
    var i: usize = 0;
    var j: usize = 0;
    var n: usize = 0;
    while (i < postings.len and j < other.len) switch (postings[i].order(other[j])) {
        .lt => i += 1,
        .gt => j += 1,
        .eq => {
            postings[n] = postings[i];
            n += 1;
            i += 1;
            j += 1;
        },
    };
    assert(n <= postings.len);
    return try allocator.realloc(postings, n);
}

const Candidate = struct {
    file_id: i64,
    path: []const u8,
    postings: []const seg.Posting,
    fn less(_: void, lhs: Candidate, rhs: Candidate) bool {
        return std.mem.lessThan(u8, lhs.path, rhs.path);
    }
};

const IndexedSearch = struct {
    allocator: Allocator,
    groups: *std.ArrayList(FileGroup),
    options: SearchOptions,
    chunks: sqlite.Stmt,
    symbols: sqlite.Stmt,

    fn scan(self: *IndexedSearch, file_id: i64, path: []const u8, postings: ?[]const seg.Posting) !void {
        assert(file_id > 0);
        assert(self.groups.items.len < self.options.limit);
        var group: GroupBuilder = .{};
        try self.chunks.bindInt(1, file_id);
        var seen_until: usize = 0;
        var posting: usize = 0;
        while (try self.chunks.step() == .row) {
            const first = try positive(self.chunks.columnInt(0));
            const last = try positive(self.chunks.columnInt(1));
            if (last < first or first - 1 > seen_until) return error.InvalidIndexedLine;
            if (last <= seen_until) continue;
            const source = try self.chunks.columnText(2);
            var iter: Lines = .{ .remaining = source };
            var line_no = first;
            while (iter.next()) |line| : (line_no += 1) {
                if (line_no <= seen_until) continue;
                if (line_no > last) return error.InvalidIndexedLine;
                if (postings) |hits| {
                    while (posting < hits.len and hits[posting].line < line_no) : (posting += 1) {}
                    if (posting == hits.len or hits[posting].line != line_no) continue;
                }
                if (matchesLine(line, self.options)) try group.append(self.allocator, line_no, line);
            }
            // The empty-file index represents a single zero-byte chunk.
            if (line_no - 1 != last and !(source.len == 0 and first == 1 and last == 1)) return error.InvalidIndexedLine;
            seen_until = last;
        }
        try self.chunks.reset();
        if (group.numbers.items.len == 0) return;
        try self.symbols.bindInt(1, file_id);
        while (try self.symbols.step() == .row) {
            try group.definition(self.allocator, self.options, try self.symbols.columnText(0), try self.symbols.columnText(1), try positive(self.symbols.columnInt(2)));
        }
        try self.symbols.reset();
        try self.groups.append(self.allocator, try group.finish(self.allocator, path));
        assert(self.groups.items.len <= self.options.limit);
    }
};

fn searchIndexed(allocator: Allocator, a: Allocator, io: Io, db: *const sqlite.Db, ctx: Context, options: SearchOptions, type_pattern: []const u8, groups: *std.ArrayList(FileGroup)) !void {
    assert(groups.items.len == 0);
    const root = try Io.Dir.cwd().openDir(io, ctx.repo_path, .{});
    defer root.close(io);
    var root_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const repo = root_buf[0..try root.realPath(io, &root_buf)];
    // Pin generation lookup, file ids and line verification to one DB snapshot.
    // A generation retired before it can be opened falls back to these chunks.
    try db.exec("SAVEPOINT codequery_search");
    errdefer db.exec("ROLLBACK TO codequery_search; RELEASE codequery_search") catch {};
    const postings = try candidatePostings(allocator, io, db, ctx, options);
    defer if (postings) |hits| allocator.free(hits);
    if (postings == null or postings.?.len != 0) {
        var searcher: IndexedSearch = .{
            .allocator = a,
            .groups = groups,
            .options = options,
            .chunks = try db.prepare("SELECT start_line,end_line,content FROM code_chunks WHERE file_id=? ORDER BY start_line,end_line,id"),
            .symbols = undefined,
        };
        defer searcher.chunks.finalize();
        searcher.symbols = try db.prepare("SELECT name,kind,line FROM symbols WHERE file_id=? ORDER BY line,column,name");
        defer searcher.symbols.finalize();
        if (postings) |hits| {
            var scratch = Arena.init(allocator);
            defer scratch.deinit();
            const work = scratch.allocator();
            var candidates: std.ArrayList(Candidate) = .empty;
            var file = try db.prepare("SELECT path FROM code_files WHERE id=? AND repo=?");
            defer file.finalize();
            try file.bindText(2, repo);
            var i: usize = 0;
            while (i < hits.len) {
                const start = i;
                const id = hits[i].file_id;
                while (i < hits.len and hits[i].file_id == id) : (i += 1) {}
                try file.bindInt(1, id);
                if (try file.step() != .row) return error.InvalidIndexedFile;
                const path = try file.columnText(0);
                if (!pathValid(path)) return error.InvalidIndexedFile;
                if (pathAllowed(path, options, type_pattern)) {
                    try candidates.append(work, .{ .file_id = id, .path = try work.dupe(u8, path), .postings = hits[start..i] });
                }
                try file.reset();
            }
            std.mem.sortUnstable(Candidate, candidates.items, {}, Candidate.less);
            for (candidates.items) |candidate| {
                if (groups.items.len == options.limit) break;
                try searcher.scan(candidate.file_id, candidate.path, candidate.postings);
            }
        } else {
            var files = try db.prepare("SELECT id,path FROM code_files WHERE repo=? ORDER BY path");
            defer files.finalize();
            try files.bindText(1, repo);
            while (groups.items.len < options.limit and try files.step() == .row) {
                const id = files.columnInt(0);
                const path = try files.columnText(1);
                if (id <= 0 or !pathValid(path)) return error.InvalidIndexedFile;
                if (pathAllowed(path, options, type_pattern)) try searcher.scan(id, path, null);
            }
        }
    }
    try db.exec("RELEASE codequery_search");
    assert(groups.items.len <= options.limit);
}

/// In indexed mode, verify against the indexed source snapshot, not mutable
/// worktree files. When no segment is available or the literal is too short
/// for trigrams, scan the SQLite source snapshot. `no_db` never touches SQLite.
pub fn search(allocator: Allocator, io: Io, ctx: Context, options: SearchOptions) !SearchResult {
    if (ctx.repo_path.len == 0) return error.InvalidPath;
    if (options.query.len == 0 or std.mem.findAny(u8, options.query, "\n\x00") != null) return error.InvalidQuery;
    const type_pattern = try languagePattern(options.file_type);
    var arena = Arena.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    var groups: std.ArrayList(FileGroup) = .empty;
    const db = if (options.no_db) null else ctx.db;
    if (options.limit != 0) {
        if (db) |connection| {
            try searchIndexed(allocator, a, io, connection, ctx, options, type_pattern, &groups);
        } else {
            try searchDisk(allocator, a, io, ctx, options, type_pattern, &groups);
        }
    }
    assert(groups.items.len <= options.limit);
    log.debug("search completed (db={any}, groups={d})", .{ db != null, groups.items.len });
    return .{ .file_groups = groups.items, .arena = arena };
}

fn positive(value: i64) !usize {
    if (value <= 0) return error.InvalidIndexedLine;
    const line = std.math.cast(usize, value) orelse return error.InvalidIndexedLine;
    assert(line != 0);
    return line;
}

pub fn findFiles(allocator: Allocator, io: Io, db: ?*const sqlite.Db, repo_path: []const u8, pattern: []const u8, limit: usize) !FindResult {
    return findFilesWithContext(allocator, io, .{ .repo_path = repo_path, .db = db }, pattern, limit);
}

pub fn findFilesWithContext(allocator: Allocator, io: Io, ctx: Context, pattern: []const u8, limit: usize) !FindResult {
    if (ctx.repo_path.len == 0) return error.InvalidPath;
    if (pattern.len == 0 or std.mem.findScalar(u8, pattern, 0) != null) return error.InvalidPattern;
    var arena = Arena.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    var files: std.ArrayList([]const u8) = .empty;
    var total: usize = 0;
    const root = try Io.Dir.cwd().openDir(io, ctx.repo_path, .{});
    defer root.close(io);
    if (ctx.db) |db| {
        var root_buf: [Io.Dir.max_path_bytes]u8 = undefined;
        const repo = root_buf[0..try root.realPath(io, &root_buf)];
        var rows = try db.prepare("SELECT path FROM code_files WHERE repo=? ORDER BY path");
        defer rows.finalize();
        try rows.bindText(1, repo);
        while (try rows.step() == .row) {
            const path = try rows.columnText(0);
            if (!pathValid(path)) return error.InvalidIndexedFile;
            if (!matchPath(pattern, path)) continue;
            total += 1;
            if (files.items.len < limit) try files.append(a, try a.dupe(u8, path));
        }
    } else {
        var scratch = Arena.init(allocator);
        defer scratch.deinit();
        const paths = try codeidx.discoverPaths(scratch.allocator(), io, ctx.repo_path, ctx.seg_dir, ctx.git_runner);
        for (paths) |path| {
            if (!matchPath(pattern, path)) continue;
            const file = (try openEligible(io, root, path)) orelse continue;
            file.close(io);
            total += 1;
            if (files.items.len < limit) try files.append(a, try a.dupe(u8, path));
        }
    }
    assert(files.items.len == @min(total, limit));
    return .{ .files = files.items, .total = total, .truncated = total > files.items.len, .arena = arena };
}

pub fn findCallers(allocator: Allocator, db: *const sqlite.Db, symbol: []const u8, limit: usize) !CallersResult {
    if (symbol.len == 0 or std.mem.findScalar(u8, symbol, 0) != null) return error.InvalidSymbol;
    var arena = Arena.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    var callers: std.ArrayList(Caller) = .empty;
    var rows = try db.prepare(
        \\SELECT f.repo,f.path,c.line,c.column,c.caller,
        \\ (SELECT s.line FROM symbols s WHERE s.file_id=c.file_id AND s.name=c.caller AND s.line<=c.line ORDER BY s.line DESC LIMIT 1)
        \\FROM call_edges c JOIN code_files f ON f.id=c.file_id
        \\WHERE c.callee=? ORDER BY f.repo,f.path,c.line,c.column,c.caller LIMIT ?
    );
    defer rows.finalize();
    try rows.bindText(1, symbol);
    try rows.bindInt(2, std.math.cast(i64, limit) orelse std.math.maxInt(i64));
    while (try rows.step() == .row) {
        const line = try positive(rows.columnInt(2));
        const scope_line = if (rows.columnIsNull(5)) null else try positive(rows.columnInt(5));
        assert(scope_line == null or scope_line.? <= line);
        try callers.append(a, .{
            .repo = try a.dupe(u8, try rows.columnText(0)),
            .file = try a.dupe(u8, try rows.columnText(1)),
            .line = line,
            .column = std.math.cast(usize, rows.columnInt(3)) orelse return error.InvalidIndexedLine,
            .enclosing_scope = try a.dupe(u8, try rows.columnText(4)),
            .definition_line = scope_line,
        });
    }
    assert(callers.items.len <= limit);
    return .{ .symbol = try a.dupe(u8, symbol), .callers = callers.items, .arena = arena };
}

/// Resolve lexical path imports, not language-specific package names or aliases.
fn importsPath(allocator: Allocator, from: []const u8, target: []const u8, file_path: []const u8) !bool {
    assert(file_path.len != 0);
    if (target.len == 0 or std.fs.path.isAbsolute(target) or std.mem.findScalar(u8, target, ':') != null) return false;
    const relative = std.mem.startsWith(u8, target, "./") or std.mem.startsWith(u8, target, "../");
    if (!relative) {
        switch (ts.detectLanguage(from)) {
            .zig, .cpp, .dart => if (std.fs.path.extension(target).len == 0) return false,
            else => return false,
        }
    }
    var parts: std.ArrayList([]const u8) = .empty;
    defer parts.deinit(allocator);
    if (std.mem.findScalarLast(u8, from, '/')) |slash| {
        var dirs = std.mem.splitScalar(u8, from[0..slash], '/');
        while (dirs.next()) |part| try parts.append(allocator, part);
    }
    var dirs = std.mem.splitScalar(u8, target, '/');
    while (dirs.next()) |part| {
        if (part.len == 0 or eql(u8, part, ".")) continue;
        if (eql(u8, part, "..")) {
            if (parts.pop() == null) return false;
        } else try parts.append(allocator, part);
    }
    const resolved = try std.mem.join(allocator, "/", parts.items);
    defer allocator.free(resolved);
    assert(resolved.len <= from.len + target.len);
    if (eql(u8, resolved, file_path)) return true;
    // JS/TS-style extensionless relative imports, including directory index modules.
    const ext = std.fs.path.extension(file_path);
    if (ext.len == 0 or std.fs.path.extension(resolved).len != 0 or ts.detectLanguage(file_path) != .typescript) return false;
    const stem = file_path[0 .. file_path.len - ext.len];
    if (eql(u8, stem, resolved)) return true;
    return std.mem.endsWith(u8, stem, "/index") and eql(u8, stem[0 .. stem.len - "/index".len], resolved);
}

pub fn findImports(allocator: Allocator, db: *const sqlite.Db, file_path: []const u8) !ImportsResult {
    return findImportsInRepo(allocator, db, null, file_path);
}

/// When specified, `repo` is the canonical repo path stored in code_files.
pub fn findImportsInRepo(allocator: Allocator, db: *const sqlite.Db, repo: ?[]const u8, file_path: []const u8) !ImportsResult {
    if (!pathValid(file_path)) return error.InvalidPath;
    var arena = Arena.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    var imports: std.ArrayList(Import) = .empty;
    var imported_by: std.ArrayList(Import) = .empty;
    var rows = try db.prepare(
        \\SELECT f.repo,f.path,i.line,i.target,
        \\ coalesce((SELECT ch.name FROM code_chunks ch WHERE ch.file_id=i.file_id AND ch.kind<>'text'
        \\  AND ch.start_line<=i.line AND ch.end_line>=i.line ORDER BY ch.start_line DESC,ch.end_line,ch.id LIMIT 1),'')
        \\FROM code_files f JOIN imports i ON i.file_id=f.id
        \\WHERE (?1 IS NULL OR f.repo=?1) AND (f.path=?2 OR EXISTS
        \\ (SELECT 1 FROM code_files subject WHERE subject.repo=f.repo AND subject.path=?2))
        \\ORDER BY f.repo,f.path,i.line,i.target
    );
    defer rows.finalize();
    if (repo) |value| try rows.bindText(1, value) else try rows.bindNull(1);
    try rows.bindText(2, file_path);
    while (try rows.step() == .row) {
        const from = try rows.columnText(1);
        const target = try rows.columnText(3);
        const outgoing = eql(u8, from, file_path);
        const incoming = try importsPath(allocator, from, target, file_path);
        if (!outgoing and !incoming) continue;
        const entry: Import = .{
            .repo = try a.dupe(u8, try rows.columnText(0)),
            .file = try a.dupe(u8, from),
            .line = try positive(rows.columnInt(2)),
            .target = try a.dupe(u8, target),
            .enclosing_scope = try a.dupe(u8, try rows.columnText(4)),
        };
        if (outgoing) try imports.append(a, entry);
        if (incoming) try imported_by.append(a, entry);
        assert(entry.line != 0);
    }
    return .{ .path = try a.dupe(u8, file_path), .imports = imports.items, .imported_by = imported_by.items, .arena = arena };
}

pub fn writeSearch(result: SearchResult, writer: *Io.Writer, format: Format) Io.Writer.Error!void {
    switch (format) {
        .json => try std.json.Stringify.value(.{ .file_groups = result.file_groups }, .{}, writer),
        .text => for (result.file_groups) |group| {
            assert(group.lines.len == group.line_texts.len);
            for (group.lines, group.line_texts) |line, text| try writer.print("{s}:{d}: {s}\n", .{ group.file, line, text });
            for (group.definitions) |def| try writer.print("  {s}:{d}: {s} definition {s}\n", .{ group.file, def.line, def.kind, def.name });
        },
    }
}

pub fn writeRead(result: ReadResult, writer: *Io.Writer, format: Format) Io.Writer.Error!void {
    assert(result.end_line <= result.total_lines);
    switch (format) {
        .json => try std.json.Stringify.value(.{
            .path = result.path,
            .lines = result.lines,
            .start_line = result.start_line,
            .end_line = result.end_line,
            .total_lines = result.total_lines,
            .truncated = result.truncated,
        }, .{}, writer),
        .text => {
            for (result.lines, result.start_line..) |line, number| try writer.print("{d}: {s}\n", .{ number, line });
            if (result.truncated) try writer.print("… truncated, {d} total lines (use --full)\n", .{result.total_lines});
        },
    }
}

pub fn writeFind(result: FindResult, writer: *Io.Writer, format: Format) Io.Writer.Error!void {
    assert(result.files.len <= result.total);
    switch (format) {
        .json => try std.json.Stringify.value(.{ .files = result.files, .total = result.total, .truncated = result.truncated }, .{}, writer),
        .text => {
            for (result.files) |file| try writer.print("{s}\n", .{file});
            if (result.truncated) try writer.print("… {d} total matches\n", .{result.total});
        },
    }
}

pub fn writeCallers(result: CallersResult, writer: *Io.Writer, format: Format) Io.Writer.Error!void {
    assert(result.symbol.len != 0);
    switch (format) {
        .json => try std.json.Stringify.value(.{ .symbol = result.symbol, .callers = result.callers }, .{}, writer),
        .text => for (result.callers) |caller| {
            try writer.print("{s}:{d}", .{ caller.file, caller.line });
            if (caller.enclosing_scope.len != 0) try writer.print(" in {s}", .{caller.enclosing_scope});
            try writer.writeByte('\n');
        },
    }
}

pub fn writeImports(result: ImportsResult, writer: *Io.Writer, format: Format) Io.Writer.Error!void {
    assert(result.path.len != 0);
    switch (format) {
        .json => try std.json.Stringify.value(.{ .path = result.path, .imports = result.imports, .importedBy = result.imported_by }, .{}, writer),
        .text => {
            try writer.print("{s}\nImports:\n", .{result.path});
            for (result.imports) |item| {
                try writer.print("  {d}: {s}", .{ item.line, item.target });
                if (item.enclosing_scope.len != 0) try writer.print(" in {s}", .{item.enclosing_scope});
                try writer.writeByte('\n');
            }
            try writer.writeAll("Imported by:\n");
            for (result.imported_by) |item| {
                try writer.print("  {s}:{d}", .{ item.file, item.line });
                if (item.enclosing_scope.len != 0) try writer.print(" in {s}", .{item.enclosing_scope});
                try writer.writeByte('\n');
            }
        },
    }
}

const testing = std.testing;

fn testGit(runner: git.Runner, repo: []const u8, args: []const []const u8) !void {
    const result = try runner.run(testing.allocator, repo, args);
    defer result.deinit(testing.allocator);
    try testing.expect(result.term.success());
}

test "indexed and no-db search share eligibility, filters, grouping and definitions" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var repo_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const repo = repo_buf[0..try tmp.dir.realPath(io, &repo_buf)];
    const output = try std.fs.path.join(a, &.{ repo, "artifacts" });
    defer a.free(output);
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    try env.put("GIT_CONFIG_NOSYSTEM", "1");
    try env.put("GIT_CONFIG_GLOBAL", "/dev/null");
    const process: git.ProcessRunner = .{ .io = io, .environ_map = &env };
    const runner = process.runner();
    try testGit(runner, repo, &.{ "init", "--quiet", "--template=", "--initial-branch=main" });
    try tmp.dir.createDirPath(io, "src");
    try tmp.dir.createDirPath(io, "build");
    try tmp.dir.createDirPath(io, "artifacts");
    try tmp.dir.writeFile(io, .{ .sub_path = ".gitignore", .data = "ignored.ts\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "a.ts", .data = "function Needle() {}\nconst needle_suffix = 1;\n// aaBB xx YYcc\n// Needle Needle\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "src/b.ts", .data = "function needle() {}\r\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "src/c.go", .data = "package example\nfunc needle() {}\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "src/target.ts", .data = "// bbYY and x\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "ignored.ts", .data = "function needle() {}\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "build/generate.ts", .data = "function needle() {}\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "artifacts/generated.ts", .data = "function needle() {}\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "src/binary.ts", .data = "\x00needle\n" });
    try testGit(runner, repo, &.{ "add", "--", "a.ts" });
    const large = try tmp.dir.createFile(io, "src/big.ts", .{});
    defer large.close(io);
    try large.setLength(io, codeidx.max_file_bytes + 1);
    if (builtin.os.tag != .windows) try tmp.dir.symLink(io, "a.ts", "symlink.ts", .{});
    var db = try sqlite.Db.openMemory();
    defer db.close();
    try db.initSchema();
    const stats = try codeidx.indexRepo(a, io, &db, output, repo, .{ .git_runner = runner });
    try testing.expectEqual(5, stats.indexed_files);
    const ctx: Context = .{ .repo_path = repo, .db = &db, .seg_dir = output, .git_runner = runner };

    for ([_]bool{ false, true }) |no_db| {
        var all = try search(a, io, ctx, .{ .query = "nEEdle", .no_db = no_db });
        defer all.deinit();
        try testing.expectEqual(3, all.file_groups.len);
        try testing.expectEqualStrings("a.ts", all.file_groups[0].file);
        try testing.expectEqualSlices(usize, &.{ 1, 2, 4 }, all.file_groups[0].lines);
        try testing.expectEqualStrings("// Needle Needle", all.file_groups[0].line_texts[2]);
        try testing.expectEqual(2, all.file_groups[0].definitions.len);
        try testing.expectEqualStrings("Needle", all.file_groups[0].definitions[0].name);
        try testing.expectEqualStrings("needle_suffix", all.file_groups[0].definitions[1].name);
        try testing.expectEqualStrings("function needle() {}", all.file_groups[1].line_texts[0]);

        var exact = try search(a, io, ctx, .{ .query = "NEEDLE", .exact = true, .limit = 1, .no_db = no_db });
        defer exact.deinit();
        try testing.expectEqual(1, exact.file_groups.len);
        try testing.expectEqualSlices(usize, &.{ 1, 4 }, exact.file_groups[0].lines);
        try testing.expectEqual(1, exact.file_groups[0].definitions.len);
        try testing.expectEqualStrings("Needle", exact.file_groups[0].definitions[0].name);
        var filtered = try search(a, io, ctx, .{ .query = "needle", .path_filter = "SRC/", .file_pattern = "[bc].*", .file_type = "TS", .no_db = no_db });
        defer filtered.deinit();
        try testing.expectEqual(1, filtered.file_groups.len);
        try testing.expectEqualStrings("src/b.ts", filtered.file_groups[0].file);

        // The first and last trigrams occur on the same line, but not the literal.
        var false_positive = try search(a, io, ctx, .{ .query = "aabbYYcc", .no_db = no_db });
        defer false_positive.deinit();
        try testing.expectEqual(0, false_positive.file_groups.len);
        var punctuation = try search(a, io, ctx, .{ .query = "needle()", .no_db = no_db });
        defer punctuation.deinit();
        try testing.expectEqual(3, punctuation.file_groups.len);
        var short = try search(a, io, ctx, .{ .query = "x", .path_filter = "target", .no_db = no_db });
        defer short.deinit();
        try testing.expectEqual(1, short.file_groups.len);

        var find_ctx = ctx;
        if (no_db) find_ctx.db = null;
        var found = try findFilesWithContext(a, io, find_ctx, "**/*.TS", 2);
        defer found.deinit();
        try testing.expectEqual(3, found.total);
        try testing.expect(found.truncated);
        try testing.expectEqualStrings("a.ts", found.files[0]);
        try testing.expectEqualStrings("src/b.ts", found.files[1]);
    }
    var found = try findFiles(a, io, &db, repo, "target", 10);
    defer found.deinit();
    try testing.expectEqualStrings("src/target.ts", found.files[0]);
    try testing.expectError(error.InvalidQuery, search(a, io, ctx, .{ .query = "" }));
    try testing.expectError(error.UnknownFileType, search(a, io, ctx, .{ .query = "needle", .file_type = "nonsense" }));

    // Indexed results describe the published snapshot. no_db sees live edits.
    try tmp.dir.writeFile(io, .{ .sub_path = "a.ts", .data = "// liveOnly\n" });
    var indexed = try search(a, io, ctx, .{ .query = "Needle", .path_filter = "a.ts" });
    defer indexed.deinit();
    try testing.expectEqual(1, indexed.file_groups.len);
    var live = try search(a, io, ctx, .{ .query = "liveOnly", .no_db = true });
    defer live.deinit();
    try testing.expectEqual(1, live.file_groups.len);
    try tmp.dir.deleteTree(io, "artifacts");
    var missing_segment = try search(a, io, ctx, .{ .query = "Needle", .path_filter = "a.ts" });
    defer missing_segment.deinit();
    try testing.expectEqual(1, missing_segment.file_groups.len);

    var writer: Io.Writer.Allocating = .init(a);
    defer writer.deinit();
    try indexed.write(&writer.writer, .json);
    try testing.expect(std.mem.find(u8, writer.written(), "\"definitions\":[{\"name\":\"Needle\"") != null);
    writer.clearRetainingCapacity();
    try indexed.write(&writer.writer, .text);
    try testing.expect(std.mem.startsWith(u8, writer.written(), "a.ts:1: function Needle()"));
    writer.clearRetainingCapacity();
    try found.write(&writer.writer, .json);
    try testing.expectEqualStrings("{\"files\":[\"src/target.ts\"],\"total\":1,\"truncated\":false}", writer.written());
}

test "read ranges, auto-truncation, full read, and root containment" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "repo");
    try tmp.dir.createDirPath(io, "repo-other");
    var root_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const abs = root_buf[0..try tmp.dir.realPath(io, &root_buf)];
    const repo = try std.fs.path.join(a, &.{ abs, "repo" });
    defer a.free(repo);
    var fixture: Io.Writer.Allocating = .init(a);
    defer fixture.deinit();
    for (1..206) |line| try fixture.writer.print("line {d}\r\n", .{line});
    try tmp.dir.writeFile(io, .{ .sub_path = "repo/main.ts", .data = fixture.written() });
    try tmp.dir.writeFile(io, .{ .sub_path = "repo/empty.ts", .data = "" });
    try tmp.dir.writeFile(io, .{ .sub_path = "repo-other/secret.ts", .data = "private" });
    var ranged = try readFile(a, io, repo, "main.ts", .{ .lines = "4-6" });
    defer ranged.deinit();
    try testing.expectEqual(205, ranged.total_lines);
    try testing.expectEqual(4, ranged.start_line);
    try testing.expectEqual(6, ranged.end_line);
    try testing.expectEqualStrings("line 4", ranged.lines[0]);
    try testing.expectEqualStrings("line 6", ranged.lines[2]);
    try testing.expect(!ranged.truncated);
    var capped = try readFile(a, io, repo, "main.ts", .{});
    defer capped.deinit();
    try testing.expectEqual(200, capped.lines.len);
    try testing.expect(capped.truncated);
    var full = try readFile(a, io, repo, "main.ts", .{ .start_line = 2, .end_line = 999, .full = true });
    defer full.deinit();
    try testing.expectEqual(204, full.lines.len);
    try testing.expectEqual(205, full.end_line);
    try testing.expect(!full.truncated);
    var empty = try readFile(a, io, repo, "empty.ts", .{});
    defer empty.deinit();
    try testing.expectEqual(0, empty.total_lines);
    try testing.expectEqual(0, empty.lines.len);
    try testing.expectError(error.InvalidLineRange, readFile(a, io, repo, "main.ts", .{ .lines = "4-2" }));
    try testing.expectError(error.InvalidPath, readFile(a, io, repo, "../repo-other/secret.ts", .{}));
    try testing.expectError(error.InvalidPath, readFile(a, io, repo, "/main.ts", .{}));
    if (builtin.os.tag != .windows) {
        try tmp.dir.symLink(io, "../repo-other/secret.ts", "repo/out.ts", .{});
        try tmp.dir.symLink(io, "../repo-other", "repo/dir", .{ .is_directory = true });
        try tmp.dir.symLink(io, "main.ts", "repo/in.ts", .{});
        try testing.expectError(error.PathOutsideRepo, readFile(a, io, repo, "out.ts", .{}));
        try testing.expectError(error.PathOutsideRepo, readFile(a, io, repo, "dir/secret.ts", .{}));
        var internal = try readFile(a, io, repo, "in.ts", .{ .end_line = 1 });
        defer internal.deinit();
        try testing.expectEqualStrings("line 1", internal.lines[0]);
    }
    fixture.clearRetainingCapacity();
    try ranged.write(&fixture.writer, .text);
    try testing.expectEqualStrings("4: line 4\n5: line 5\n6: line 6\n", fixture.written());
    fixture.clearRetainingCapacity();
    try capped.write(&fixture.writer, .json);
    try testing.expect(std.mem.endsWith(u8, fixture.written(), "\"total_lines\":205,\"truncated\":true}"));
}

test "call and import graph report source and enclosing scopes from indexed data" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var repo_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const repo = repo_buf[0..try tmp.dir.realPath(io, &repo_buf)];
    const output = try std.fs.path.join(a, &.{ repo, ".codeidx" });
    defer a.free(output);
    var env = std.process.Environ.Map.init(a);
    defer env.deinit();
    try env.put("GIT_CEILING_DIRECTORIES", std.fs.path.dirname(repo).?);
    try env.put("LC_ALL", "C");
    const process: git.ProcessRunner = .{ .io = io, .environ_map = &env };
    try tmp.dir.createDirPath(io, "sub");
    try tmp.dir.writeFile(io, .{ .sub_path = "sub/dependent.ts", .data = "import { callee } from '../dep';\nfunction enclosing() {\n  callee();\n}\ncallee();\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "dep.ts", .data = "export function callee() {}\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "nested.zig", .data = "pub fn enclosing() void {\n    const x = @import(\"dep.zig\");\n    _ = x;\n}\n" });
    var db = try sqlite.Db.openMemory();
    defer db.close();
    try db.initSchema();
    _ = try codeidx.indexRepo(a, io, &db, output, repo, .{ .git_runner = process.runner() });
    var callers = try findCallers(a, &db, "callee", 10);
    defer callers.deinit();
    try testing.expectEqual(2, callers.callers.len);
    try testing.expectEqualStrings("sub/dependent.ts", callers.callers[0].file);
    try testing.expectEqual(3, callers.callers[0].line);
    try testing.expectEqualStrings("enclosing", callers.callers[0].enclosing_scope);
    try testing.expectEqual(@as(?usize, 2), callers.callers[0].definition_line);
    try testing.expectEqualStrings("", callers.callers[1].enclosing_scope);
    var limited = try findCallers(a, &db, "callee", 1);
    defer limited.deinit();
    try testing.expectEqual(1, limited.callers.len);
    var outgoing = try findImports(a, &db, "sub/dependent.ts");
    defer outgoing.deinit();
    try testing.expectEqual(1, outgoing.imports.len);
    try testing.expectEqualStrings("../dep", outgoing.imports[0].target);
    try testing.expectEqual(1, outgoing.imports[0].line);
    var incoming = try findImports(a, &db, "dep.ts");
    defer incoming.deinit();
    try testing.expectEqual(1, incoming.imported_by.len);
    try testing.expectEqualStrings("sub/dependent.ts", incoming.imported_by[0].file);
    var nested = try findImports(a, &db, "nested.zig");
    defer nested.deinit();
    try testing.expectEqual(1, nested.imports.len);
    try testing.expectEqualStrings("enclosing", nested.imports[0].enclosing_scope);

    var out: Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try incoming.write(&out.writer, .json);
    try testing.expect(std.mem.find(u8, out.written(), "\"importedBy\":[{") != null);
    out.clearRetainingCapacity();
    try callers.write(&out.writer, .text);
    try testing.expectEqualStrings("sub/dependent.ts:3 in enclosing\nsub/dependent.ts:5\n", out.written());
}
