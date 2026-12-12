//! Deterministic, per-language conventions inferred from project source. No
//! timestamps or filesystem iteration order enter the persisted profile.
const std = @import("std");
const ts = @import("ts.zig");
const Allocator = std.mem.Allocator;
const Arena = std.heap.ArenaAllocator;
const Io = std.Io;
const Dir = Io.Dir;
const assert = std.debug.assert;
const path = std.fs.path;
const filename = "taste.json";
const max_profile_bytes = 1024 * 1024;
const max_source_bytes = 2 * 1024 * 1024;

pub const Language = enum { cpp, dart, go, java, typescript, zig };

pub const Convention = enum {
    tabs,
    two_spaces,
    four_spaces,
    snake_case,
    camelCase,
    PascalCase,
    up_to_80,
    up_to_100,
    up_to_120,
    over_120,
    same_line,
    next_line,
    result,
    expected,
    error_union,
    exceptions,
    go_error_return,
    underscore_test,
    dot_test,
    dot_spec,
    test_suffix,
    test_prefix,
    inline_test,
    directory_only,
    test_directory,
    colocated,
    inline_source,
};

pub const Detector = enum {
    braces,
    error_handling,
    function_naming,
    indentation,
    line_length,
    test_naming,
    test_placement,
    type_naming,

    fn choices(self: Detector) []const Convention {
        return switch (self) {
            .braces => &.{ .same_line, .next_line },
            .error_handling => &.{ .result, .expected, .error_union, .exceptions, .go_error_return },
            .function_naming, .type_naming => &.{ .snake_case, .camelCase, .PascalCase },
            .indentation => &.{ .tabs, .two_spaces, .four_spaces },
            .line_length => &.{ .up_to_80, .up_to_100, .up_to_120, .over_120 },
            .test_naming => &.{ .underscore_test, .dot_test, .dot_spec, .test_suffix, .test_prefix, .inline_test, .directory_only },
            .test_placement => &.{ .test_directory, .colocated, .inline_source },
        };
    }

    /// Walk a directory without following symlinks. Hidden directories and
    /// common dependency/build directories are excluded; only regular source
    /// files up to 2 MiB are considered.
    pub fn detect(a: Allocator, io: Io, repo_dir: []const u8) !TasteProfile {
        if (!validPath(repo_dir)) return error.InvalidPath;
        const dir = try Dir.cwd().openDir(io, repo_dir, .{ .iterate = true });
        defer dir.close(io);
        var scratch = Arena.init(a);
        defer scratch.deinit();
        const tmp = scratch.allocator();
        var paths: std.ArrayList([]const u8) = .empty;
        try collectPaths(tmp, io, dir, "", &paths);
        std.mem.sort([]const u8, paths.items, {}, stringLessThan);
        var suite: Suite = .{};
        for (paths.items) |relative| {
            const info = dir.statFile(io, relative, .{ .follow_symlinks = false }) catch |err| switch (err) {
                error.FileNotFound => continue,
                else => return err,
            };
            if (info.kind != .file or info.size > max_source_bytes) continue;
            const source = readBytes(a, io, dir, relative, max_source_bytes) catch |err| switch (err) {
                error.FileNotFound, error.StreamTooLong => continue,
                else => return err,
            };
            defer a.free(source);
            try suite.add(a, relative, source);
        }
        var absolute: [Dir.max_path_bytes]u8 = undefined;
        const n = try dir.realPath(io, &absolute);
        const base = path.basename(absolute[0..n]);
        return suite.finish(a, if (base.len == 0) absolute[0..n] else base);
    }

    /// Analyze an explicit snapshot. Paths identify the language and test
    /// conventions; duplicate paths are rejected rather than counted twice.
    pub fn detectFiles(a: Allocator, repo: []const u8, files: []const SourceFile) !TasteProfile {
        const sorted = try a.dupe(SourceFile, files);
        defer a.free(sorted);
        std.mem.sort(SourceFile, sorted, {}, struct {
            fn lessThan(_: void, x: SourceFile, y: SourceFile) bool {
                return stringLessThan({}, x.path, y.path);
            }
        }.lessThan);
        var suite: Suite = .{};
        for (sorted, 0..) |file, i| {
            if (!validPath(file.path)) return error.InvalidPath;
            if (i != 0 and eql(sorted[i - 1].path, file.path)) return error.DuplicateSourcePath;
            try suite.add(a, file.path, file.source);
        }
        return suite.finish(a, repo);
    }
};

pub const SourceFile = struct { path: []const u8, source: []const u8 };
pub const Rule = struct {
    language: Language,
    detector: Detector,
    value: Convention,
    confidence: f64,
    /// Number of observations supporting this rule and number evaluated.
    evidence: usize,
    total: usize,
};

const ProfileData = struct {
    repo: []const u8,
    languages: []const Language,
    rules: []const Rule,
};

/// Results from detection and loading own their storage; call deinit once.
/// A profile assembled from borrowed literals/slices does not own them.
pub const TasteProfile = struct {
    repo: []const u8,
    languages: []const Language = &.{},
    rules: []const Rule = &.{},
    arena: ?Arena = null,

    pub fn deinit(self: *TasteProfile) void {
        if (self.arena) |*arena| arena.deinit();
        self.* = undefined;
    }

    pub fn find(self: TasteProfile, lang: Language, detector: Detector) ?Rule {
        for (self.rules) |rule| {
            if (rule.language == lang and rule.detector == detector) return rule;
        }
        return null;
    }

    fn data(self: TasteProfile) ProfileData {
        return .{ .repo = self.repo, .languages = self.languages, .rules = self.rules };
    }
};

fn enumLen(comptime T: type) usize {
    return std.enums.values(T).len;
}

const Suite = struct {
    languages: [enumLen(Language)]bool = @splat(false),
    votes: [enumLen(Language)]Votes = @splat(.{}),

    fn add(self: *Suite, a: Allocator, relative: []const u8, source: []const u8) !void {
        const lang = languageOf(relative) orelse return;
        if (std.mem.indexOfScalar(u8, source, 0) != null) return;
        const votes = &self.votes[@backingInt(lang)];
        var analysis = try ts.extractAnalysis(a, toTs(lang), source);
        defer analysis.deinit();
        self.languages[@backingInt(lang)] = true;
        for (analysis.symbols) |symbol| {
            const detector: Detector = switch (symbol.kind) {
                .function, .method => .function_naming,
                .class, .@"struct", .interface, .@"enum", .@"union", .type_alias => .type_naming,
                else => continue,
            };
            if (nameConvention(symbol.name)) |style| votes.add(detector, style);
        }
        if (lang == .zig) {
            for (analysis.chunks) |chunk| {
                if (chunk.kind != .function and chunk.kind != .method) continue;
                if (zigErrorUnion(chunk.signature)) votes.add(.error_handling, .error_union);
            }
        }
        measureLayout(votes, source, lang);
        const inline_test = measureSyntax(votes, source, lang);
        measureTestPath(votes, relative, inline_test);
        assert(self.languages[@backingInt(lang)]);
    }

    fn finish(self: *const Suite, a: Allocator, repo: []const u8) !TasteProfile {
        if (!validRepo(repo)) return error.InvalidRepository;
        var arena = Arena.init(a);
        errdefer arena.deinit();
        const storage = arena.allocator();
        var languages: std.ArrayList(Language) = .empty;
        var rules: std.ArrayList(Rule) = .empty;
        for (std.enums.values(Language)) |lang| {
            const i = @backingInt(lang);
            if (!self.languages[i]) continue;
            try languages.append(storage, lang);
            for (std.enums.values(Detector)) |detector| {
                if (self.votes[i].winner(lang, detector)) |rule| try rules.append(storage, rule);
            }
        }
        const owned_repo = try storage.dupe(u8, repo);
        const result: TasteProfile = .{
            .repo = owned_repo,
            .languages = languages.items,
            .rules = rules.items,
            .arena = arena,
        };
        assert(validData(result.data()));
        return result;
    }
};

const Votes = struct {
    counts: [enumLen(Detector)][enumLen(Convention)]usize = @splat(@splat(0)),

    fn add(self: *Votes, detector: Detector, value: Convention) void {
        assert(supports(detector, value));
        const count = &self.counts[@backingInt(detector)][@backingInt(value)];
        count.* += 1;
        assert(count.* != 0);
    }

    fn winner(self: *const Votes, lang: Language, detector: Detector) ?Rule {
        const counts = &self.counts[@backingInt(detector)];
        var best: Convention = undefined;
        var support: usize = 0;
        var total: usize = 0;
        // Ties use lexical order, independent of sample order.
        for (detector.choices()) |choice| {
            const n = counts[@backingInt(choice)];
            total += n;
            if (n != 0 and (n > support or (n == support and stringLessThan({}, @tagName(choice), @tagName(best))))) {
                best = choice;
                support = n;
            }
        }
        if (total == 0) return null;
        assert(support > 0);
        assert(support <= total);
        return .{
            .language = lang,
            .detector = detector,
            .value = best,
            .confidence = ratio(support, total),
            .evidence = support,
            .total = total,
        };
    }
};

fn supports(detector: Detector, value: Convention) bool {
    return std.mem.indexOfScalar(Convention, detector.choices(), value) != null;
}

fn ratio(n: usize, total: usize) f64 {
    assert(n <= total);
    assert(total != 0);
    return @as(f64, @floatFromInt(n)) / @as(f64, @floatFromInt(total));
}

fn languageOf(relative: []const u8) ?Language {
    return switch (ts.detectLanguage(relative)) {
        .generic => null,
        inline else => |lang| @field(Language, @tagName(lang)),
    };
}

fn toTs(lang: Language) ts.Language {
    return switch (lang) {
        inline else => |value| @field(ts.Language, @tagName(value)),
    };
}

fn nameConvention(raw: []const u8) ?Convention {
    const name = std.mem.trim(u8, raw, "_$");
    if (name.len == 0 or !std.ascii.isAlphabetic(name[0])) return null;
    var upper = false;
    var lower = false;
    var snake = false;
    for (name) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '_') return null;
        upper = upper or std.ascii.isUpper(ch);
        lower = lower or std.ascii.isLower(ch);
        snake = snake or ch == '_';
    }
    if (snake) return if (!upper) .snake_case else null;
    if (std.ascii.isUpper(name[0])) return if (lower) .PascalCase else null;
    // Single-word lowercase names do not distinguish camelCase and snake_case.
    return if (upper) .camelCase else null;
}

fn measureLayout(votes: *Votes, source: []const u8, lang: Language) void {
    var lines = std.mem.splitScalar(u8, source, '\n');
    var lengths: [4]usize = @splat(0);
    var total: usize = 0;
    var previous_spaces: usize = 0;
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, " \t\r");
        if (line.len == 0) continue;
        var columns: usize = 0;
        for (line) |ch| {
            if (ch == '\t') {
                columns += 4 - columns % 4;
            } else if (ch & 0xC0 != 0x80) {
                columns += 1;
            }
        }
        lengths[if (columns <= 80) @as(usize, 0) else if (columns <= 100) 1 else if (columns <= 120) 2 else 3] += 1;
        total += 1;
        const content = std.mem.trimStart(u8, line, " \t");
        const indent = line[0 .. line.len - content.len];
        if (starts(content, "//") or starts(content, "/*") or starts(content, "* ") or starts(content, "*/") or
            (lang == .cpp and starts(content, "#"))) continue;
        if (indent.len == 0) {
            previous_spaces = 0;
        } else if (indent[0] == '\t') {
            votes.add(.indentation, .tabs);
            previous_spaces = 0;
        } else if (std.mem.indexOfScalar(u8, indent, '\t') == null and indent.len % 2 == 0) {
            // Infer the unit from changes in depth, not absolute indentation:
            // e.g. four columns nested under two are another two-space vote.
            if (indent.len > previous_spaces) {
                switch (indent.len - previous_spaces) {
                    2 => votes.add(.indentation, .two_spaces),
                    4 => votes.add(.indentation, .four_spaces),
                    else => {},
                }
            }
            previous_spaces = indent.len;
        }
    }
    if (total == 0) return;
    // One vote per file: the smallest conventional width containing 90% of
    // its nonblank lines. This prevents a large file from drowning out others.
    var remaining = total - total / 10;
    for (lengths, Detector.line_length.choices()) |count, limit| {
        if (remaining <= count) {
            votes.add(.line_length, limit);
            return;
        }
        remaining -= count;
    }
    unreachable;
}

fn zigErrorUnion(signature: []const u8) bool {
    var lexer: Lexer = .{ .source = signature, .language = .zig };
    var depth: usize = 0;
    var params_done = false;
    while (lexer.next()) |token| {
        if (eql(token.text, "(")) depth += 1;
        if (eql(token.text, ")") and depth != 0) {
            depth -= 1;
            if (depth == 0) params_done = true;
        }
        if (params_done and depth == 0 and eql(token.text, "!")) return true;
    }
    return false;
}

const Token = struct { text: []const u8, line_start: bool };
const Lexer = struct {
    source: []const u8,
    language: Language,
    offset: usize = 0,
    at_line_start: bool = true,

    fn next(self: *Lexer) ?Token {
        const source = self.source;
        while (self.offset < source.len) {
            const start = self.offset;
            const ch = source[start];
            const tail = source[start..];
            self.offset += 1;
            if (std.ascii.isWhitespace(ch)) {
                if (ch == '\n') self.at_line_start = true;
                continue;
            }
            if (starts(tail, "//") or (self.language == .zig and starts(tail, "\\\\")) or
                (self.language == .cpp and self.at_line_start and ch == '#'))
            {
                self.offset = start + (std.mem.indexOfScalar(u8, tail, '\n') orelse tail.len);
                continue;
            }
            if (starts(tail, "/*") and self.language != .zig) {
                const end = if (std.mem.indexOf(u8, tail[2..], "*/")) |n| n + 4 else tail.len;
                if (std.mem.indexOfScalar(u8, tail[0..end], '\n') != null) self.at_line_start = true;
                self.offset = start + end;
                continue;
            }
            const first = self.at_line_start;
            self.at_line_start = false;
            if (ch == '"' or ch == '\'' or ch == '`') {
                const triple = (self.language == .dart or self.language == .java) and tail.len >= 3 and tail[1] == ch and tail[2] == ch;
                const quote = tail[0..if (triple) @as(usize, 3) else 1];
                self.offset = start + quote.len;
                while (self.offset < source.len) {
                    const rest = source[self.offset..];
                    if (starts(rest, quote)) {
                        self.offset += quote.len;
                        break;
                    }
                    if (rest[0] == '\\' and rest.len > 1 and !(ch == '`' and self.language == .go)) self.offset += 1;
                    self.offset += 1;
                }
                return .{ .text = "<literal>", .line_start = first };
            }
            if (std.ascii.isAlphanumeric(ch) or ch == '_' or ch == '$') {
                while (self.offset < source.len) : (self.offset += 1) {
                    const c = source[self.offset];
                    if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '$') break;
                }
            } else if (starts(tail, "!=") or starts(tail, "=>") or starts(tail, "::")) {
                self.offset += 1;
            }
            assert(start < self.offset);
            assert(self.offset <= source.len);
            return .{ .text = source[start..self.offset], .line_start = first };
        }
        return null;
    }
};

fn measureSyntax(votes: *Votes, source: []const u8, lang: Language) bool {
    var lexer: Lexer = .{ .source = source, .language = lang };
    var previous: []const u8 = "";
    var before_previous: []const u8 = "";
    var third_previous: []const u8 = "";
    var inline_test = false;
    while (lexer.next()) |token| {
        const text = token.text;
        const initializer = eql(previous, "return") or eql(before_previous, "return") or
            (lang == .zig and eql(previous, "."));
        if (eql(text, "{") and previous.len != 0 and !initializer and !oneOf(previous, &.{ "=", ":", ",", "(", "[", "{", "}", ";", "error" })) {
            votes.add(.braces, if (token.line_start) .next_line else .same_line);
        }
        if (eql(text, "<")) {
            if (eql(previous, "Result") and lang != .zig and lang != .go) votes.add(.error_handling, .result);
            if (eql(previous, "expected") and lang == .cpp) votes.add(.error_handling, .expected);
        }
        if (lang == .go and eql(text, "nil") and eql(previous, "!=") and eql(before_previous, "err") and eql(third_previous, "if")) {
            votes.add(.error_handling, .go_error_return);
        }
        if (lang != .go and lang != .zig and eql(previous, "throw")) votes.add(.error_handling, .exceptions);
        if (lang != .go and lang != .zig and eql(text, "(") and eql(previous, "catch") and !oneOf(before_previous, &.{ ".", "::" })) {
            votes.add(.error_handling, .exceptions);
        }
        if (lang == .zig and (eql(text, "try") or eql(text, "catch"))) {
            votes.add(.error_handling, .error_union);
        }
        if (lang == .zig and (eql(text, "<literal>") or eql(text, "{")) and eql(previous, "test")) inline_test = true;
        third_previous = before_previous;
        before_previous = previous;
        previous = text;
    }
    return inline_test;
}

fn measureTestPath(votes: *Votes, source_path: []const u8, inline_test: bool) void {
    const base = path.basename(source_path);
    const stem = base[0 .. base.len - path.extension(base).len];
    const parent = source_path[0 .. source_path.len - base.len];
    var components = std.mem.tokenizeAny(u8, parent, if (path.sep == '\\') "/\\" else "/");
    var test_dir = false;
    while (components.next()) |part| {
        if (oneOf(part, &.{ "test", "tests", "__tests__", "testing", "spec", "specs" })) {
            test_dir = true;
            break;
        }
    }
    const style: Convention = if (ends(stem, "_test")) .underscore_test else if (ends(stem, ".test")) .dot_test else if (ends(stem, ".spec")) .dot_spec else if (ends(stem, "Test") or ends(stem, "Tests")) .test_suffix else if (starts(stem, "Test") or starts(stem, "test_")) .test_prefix else if (test_dir) .directory_only else if (inline_test) .inline_test else return;
    votes.add(.test_naming, style);
    votes.add(.test_placement, if (test_dir) .test_directory else if (style == .inline_test) .inline_source else .colocated);
}

fn collectPaths(a: Allocator, io: Io, dir: Dir, parent: []const u8, paths: *std.ArrayList([]const u8)) anyerror!void {
    var iterator = dir.iterate();
    const count_before = paths.items.len;
    while (try iterator.next(io)) |entry| {
        switch (entry.kind) {
            .directory => {
                if (ignoredDirectory(entry.name)) continue;
                const relative = try path.join(a, &.{ parent, entry.name });
                const child = try dir.openDir(io, entry.name, .{ .iterate = true, .follow_symlinks = false });
                defer child.close(io);
                try collectPaths(a, io, child, relative, paths);
            },
            .file => {
                if (languageOf(entry.name) == null) continue;
                const relative = try path.join(a, &.{ parent, entry.name });
                assert(validPath(relative));
                try paths.append(a, relative);
            },
            else => {},
        }
    }
    assert(paths.items.len >= count_before);
}

fn ignoredDirectory(name: []const u8) bool {
    return starts(name, ".") or oneOf(name, &.{ "node_modules", "vendor", "build", "dist", "zig-out", "target" });
}

fn eql(x: []const u8, y: []const u8) bool {
    return std.mem.eql(u8, x, y);
}

fn starts(value: []const u8, prefix: []const u8) bool {
    return std.mem.startsWith(u8, value, prefix);
}

fn ends(value: []const u8, suffix: []const u8) bool {
    return std.mem.endsWith(u8, value, suffix);
}

fn oneOf(value: []const u8, options: []const []const u8) bool {
    for (options) |option| if (eql(value, option)) return true;
    return false;
}

fn stringLessThan(_: void, x: []const u8, y: []const u8) bool {
    return std.mem.lessThan(u8, x, y);
}

fn validPath(value: []const u8) bool {
    return value.len > 0 and std.mem.indexOfScalar(u8, value, 0) == null;
}

fn validRepo(repo: []const u8) bool {
    return repo.len != 0 and std.unicode.utf8ValidateSlice(repo);
}

fn validData(data: ProfileData) bool {
    if (!validRepo(data.repo)) return false;
    var languages: [enumLen(Language)]bool = @splat(false);
    var rules: [enumLen(Language)][enumLen(Detector)]bool = @splat(@splat(false));
    for (data.languages) |lang| {
        const slot = &languages[@backingInt(lang)];
        if (slot.*) return false;
        slot.* = true;
    }
    for (data.rules) |rule| {
        const lang = @backingInt(rule.language);
        const slot = &rules[lang][@backingInt(rule.detector)];
        if (!languages[lang] or slot.* or !supports(rule.detector, rule.value)) return false;
        if (rule.evidence == 0 or rule.evidence > rule.total) return false;
        if (!std.math.isFinite(rule.confidence) or rule.confidence < 0 or rule.confidence > 1) return false;
        slot.* = true;
    }
    return true;
}

fn canonicalData(a: Allocator, profile: TasteProfile) !ProfileData {
    const data = profile.data();
    if (!validData(data)) return error.InvalidProfile;
    const languages = try a.dupe(Language, data.languages);
    errdefer a.free(languages);
    const rules = try a.dupe(Rule, data.rules);
    std.mem.sort(Language, languages, {}, struct {
        fn less(_: void, x: Language, y: Language) bool {
            return stringLessThan({}, @tagName(x), @tagName(y));
        }
    }.less);
    std.mem.sort(Rule, rules, {}, struct {
        fn less(_: void, x: Rule, y: Rule) bool {
            if (x.language != y.language) return stringLessThan({}, @tagName(x.language), @tagName(y.language));
            return stringLessThan({}, @tagName(x.detector), @tagName(y.detector));
        }
    }.less);
    assert(languages.len == data.languages.len);
    assert(rules.len == data.rules.len);
    return .{ .repo = data.repo, .languages = languages, .rules = rules };
}

/// Exactly one ASCII-only JSON object, without a terminal newline.
pub fn formatJson(a: Allocator, profile: TasteProfile) ![]u8 {
    var scratch = Arena.init(a);
    defer scratch.deinit();
    const data = try canonicalData(scratch.allocator(), profile);
    const result = try std.json.Stringify.valueAlloc(a, data, .{ .escape_unicode = true });
    assert(result[0] == '{');
    assert(result[result.len - 1] == '}');
    return result;
}

pub fn formatText(a: Allocator, profile: TasteProfile) ![]u8 {
    var scratch = Arena.init(a);
    defer scratch.deinit();
    const data = try canonicalData(scratch.allocator(), profile);
    var out: Io.Writer.Allocating = .init(a);
    defer out.deinit();
    const w = &out.writer;
    try w.writeAll("Repository: ");
    try std.json.Stringify.encodeJsonString(data.repo, .{ .escape_unicode = true }, w);
    try w.writeAll("\nLanguages:");
    if (data.languages.len == 0) try w.writeAll(" (none)");
    for (data.languages) |lang| try w.print(" {s}", .{@tagName(lang)});
    try w.writeByte('\n');
    if (data.rules.len == 0) try w.writeAll("No conventions detected.\n");
    for (data.rules) |rule| {
        try w.print("{s} {s}: {s} ({d:.1}%, {d}/{d})\n", .{
            @tagName(rule.language), @tagName(rule.detector), @tagName(rule.value), rule.confidence * 100, rule.evidence, rule.total,
        });
    }
    const result = try out.toOwnedSlice();
    assert(starts(result, "Repository: "));
    assert(result[result.len - 1] == '\n');
    return result;
}

fn readBytes(a: Allocator, io: Io, dir: Dir, sub_path: []const u8, limit: usize) ![]u8 {
    assert(validPath(sub_path));
    const file = try dir.openFile(io, sub_path, .{ .follow_symlinks = false, .allow_directory = false });
    defer file.close(io);
    var reader = file.reader(io, &.{});
    const bytes = reader.interface.allocRemaining(a, .limited(limit + 1)) catch |err| switch (err) {
        error.ReadFailed => return reader.err.?,
        else => |e| return e,
    };
    errdefer a.free(bytes);
    if (bytes.len > limit) return error.StreamTooLong;
    assert(bytes.len <= limit);
    return bytes;
}

/// Return null only for an absent workspace or profile. Malformed files are
/// errors, so callers cannot unknowingly overwrite corrupt data.
pub fn loadProfile(a: Allocator, io: Io, ws_dir: []const u8) !?TasteProfile {
    if (!validPath(ws_dir)) return error.InvalidPath;
    const dir = Dir.cwd().openDir(io, ws_dir, .{}) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer dir.close(io);
    const info = dir.statFile(io, filename, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    if (info.kind != .file) return error.InvalidProfile;
    if (info.size > max_profile_bytes) return error.ProfileTooLarge;
    const bytes = try readBytes(a, io, dir, filename, max_profile_bytes);
    defer a.free(bytes);
    var arena = Arena.init(a);
    errdefer arena.deinit();
    const data = std.json.parseFromSliceLeaky(ProfileData, arena.allocator(), bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return error.InvalidProfile,
    };
    if (!validData(data)) return error.InvalidProfile;
    const sorted = try canonicalData(arena.allocator(), .{ .repo = data.repo, .languages = data.languages, .rules = data.rules });
    assert(validData(sorted));
    return .{ .repo = sorted.repo, .languages = sorted.languages, .rules = sorted.rules, .arena = arena };
}

/// Write an atomic replacement inside an existing workspace directory.
pub fn saveProfile(a: Allocator, io: Io, ws_dir: []const u8, profile: TasteProfile) !void {
    if (!validPath(ws_dir)) return error.InvalidPath;
    const bytes = try formatJson(a, profile);
    defer a.free(bytes);
    if (bytes.len >= max_profile_bytes) return error.ProfileTooLarge;
    assert(bytes[0] == '{');
    assert(bytes[bytes.len - 1] == '}');
    const dir = try Dir.cwd().openDir(io, ws_dir, .{});
    defer dir.close(io);
    const perms: Io.File.Permissions = if (@hasDecl(Io.File.Permissions, "fromMode")) .fromMode(0o600) else .default_file;
    var atomic = try dir.createFileAtomic(io, filename, .{ .replace = true, .permissions = perms });
    defer atomic.deinit(io);
    try atomic.file.writeStreamingAll(io, bytes);
    try atomic.file.writeStreamingAll(io, "\n");
    try atomic.replace(io);
}

/// Remove only taste.json. Repeated resets are harmless.
pub fn resetProfile(io: Io, ws_dir: []const u8) !void {
    if (!validPath(ws_dir)) return error.InvalidPath;
    const dir = Dir.cwd().openDir(io, ws_dir, .{}) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    defer dir.close(io);
    dir.deleteFile(io, filename) catch |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    };
}

pub const EditorCommand = struct {
    argv: []const []const u8,
    arena: Arena,

    pub fn deinit(self: *EditorCommand) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

/// Parse EDITOR into direct process arguments. Quotes group words; there is no
/// expansion or escape syntax. The filename is always one separate argument.
/// As with any direct process invocation, the configured editor must be trusted.
pub fn buildEditorCommand(a: Allocator, editor_env: ?[]const u8, file_path: []const u8) !EditorCommand {
    if (!validPath(file_path) or !std.unicode.utf8ValidateSlice(file_path)) return error.InvalidPath;
    for (file_path) |ch| if (ch < 0x20 or ch == 0x7f) return error.InvalidPath;
    const raw = editor_env orelse "";
    if (raw.len > 8192 or !std.unicode.utf8ValidateSlice(raw)) return error.InvalidEditor;
    for (raw) |ch| {
        if ((ch < 0x20 and ch != '\t') or ch == 0x7f or std.mem.indexOfScalar(u8, ";&|<>$`\\(){}[]*?~!#%^", ch) != null) return error.InvalidEditor;
    }
    const config = std.mem.trim(u8, raw, " \t");
    const command = if (config.len == 0) "vi" else config;
    var arena = Arena.init(a);
    errdefer arena.deinit();
    const storage = arena.allocator();
    var args: std.ArrayList([]const u8) = .empty;
    var word: std.ArrayList(u8) = .empty;
    var quote: ?u8 = null;
    var active = false;
    for (command) |ch| {
        if (quote) |q| {
            if (ch == q) quote = null else try word.append(storage, ch);
            continue;
        }
        switch (ch) {
            '"', '\'' => {
                quote = ch;
                active = true;
            },
            ' ', '\t' => if (active) {
                if (args.items.len == 64) return error.InvalidEditor;
                try args.append(storage, try storage.dupe(u8, word.items));
                word.clearRetainingCapacity();
                active = false;
            },
            else => {
                try word.append(storage, ch);
                active = true;
            },
        }
    }
    if (quote != null or args.items.len == 64) return error.InvalidEditor;
    if (active) try args.append(storage, try storage.dupe(u8, word.items));
    if (args.items.len == 0 or !validExecutable(args.items[0])) return error.InvalidEditor;
    const target = if (file_path[0] == '-' or file_path[0] == '+') try std.fmt.allocPrint(storage, ".{c}{s}", .{ path.sep, file_path }) else try storage.dupe(u8, file_path);
    try args.append(storage, target);
    assert(args.items.len >= 2);
    assert(eql(args.items[args.items.len - 1], target));
    return .{ .argv = args.items, .arena = arena };
}

fn validExecutable(exe: []const u8) bool {
    if (exe.len == 0 or exe[0] == '-' or std.mem.trim(u8, exe, " \t").len == 0) return false;
    const base = path.basename(exe);
    if (base.len == 0 or std.ascii.endsWithIgnoreCase(base, ".cmd") or std.ascii.endsWithIgnoreCase(base, ".bat")) return false;
    const stem = if (std.ascii.endsWithIgnoreCase(base, ".exe")) base[0 .. base.len - 4] else base;
    for ([_][]const u8{ "sh", "bash", "dash", "ash", "zsh", "fish", "ksh", "csh", "tcsh", "cmd", "powershell", "pwsh", "env", "busybox" }) |shell| {
        if (std.ascii.eqlIgnoreCase(stem, shell)) return false;
    }
    return true;
}

const testing = std.testing;
const fixtures: []const SourceFile = &.{
    .{ .path = "src/item_test.go", .source =
    \\package sample
    \\type ItemList struct{}
    \\func buildItem() (int, error) {
    \\~err := getError()
    \\~if err != nil {
    \\~~return 0, err
    \\~}
    \\~return 1, nil
    \\}
    },
    .{ .path = "tests/item.spec.ts", .source =
    \\type ItemList = string[];
    \\function buildItem(): Result<ItemList> {
    \\  return ok([]);
    \\}
    },
    .{ .path = "src/test/java/ItemTest.java", .source =
    \\class ItemTest
    \\{
    \\    void buildItem()
    \\    {
    \\        throw new IllegalStateException();
    \\    }
    \\}
    },
    .{ .path = "test/item_test.dart", .source =
    \\class ItemList {}
    \\ItemList buildItem() {
    \\  throw StateError('unavailable');
    \\}
    },
    .{ .path = "tests/test_item.cpp", .source =
    \\struct ItemList
    \\{
    \\};
    \\std::expected<ItemList, int> build_item()
    \\{
    \\    return ItemList{};
    \\}
    },
    .{ .path = "src/item.zig", .source =
    \\const ItemList = struct {};
    \\fn buildItem() error{Failed}!ItemList {
    \\    return error.Failed;
    \\}
    \\test "item" {
    \\    _ = buildItem() catch {};
    \\}
    },
};

fn fixtureSource(a: Allocator, file: SourceFile) ![]u8 {
    const source = try a.dupe(u8, file.source);
    if (ends(file.path, ".go")) for (source) |*ch| {
        if (ch.* == '~') ch.* = '\t';
    };
    return source;
}

fn expectRule(profile: TasteProfile, lang: Language, detector: Detector, value: Convention) !void {
    const rule = profile.find(lang, detector) orelse {
        std.debug.print("missing {s} {s}\n", .{ @tagName(lang), @tagName(detector) });
        return error.TestExpectedEqual;
    };
    try testing.expectEqual(value, rule.value);
    try testing.expect(rule.evidence > 0);
    try testing.expect(rule.evidence <= rule.total);
    try testing.expectEqual(ratio(rule.evidence, rule.total), rule.confidence);
}

fn testDirPath(tmp: testing.TmpDir, out: []u8) ![]const u8 {
    const n = try tmp.dir.realPath(testing.io, out);
    return out[0..n];
}

test "all detectors identify conventions across the six languages" {
    const a = testing.allocator;
    var scratch = Arena.init(a);
    defer scratch.deinit();
    var files: [fixtures.len]SourceFile = undefined;
    for (&files, fixtures) |*file, fixture| file.* = .{ .path = fixture.path, .source = try fixtureSource(scratch.allocator(), fixture) };
    var profile = try Detector.detectFiles(a, "sample", &files);
    defer profile.deinit();
    try testing.expectEqualSlices(Language, &.{ .cpp, .dart, .go, .java, .typescript, .zig }, profile.languages);
    for (profile.languages) |lang| {
        try expectRule(profile, lang, .indentation, switch (lang) {
            .go => .tabs,
            .typescript, .dart => .two_spaces,
            else => .four_spaces,
        });
        try expectRule(profile, lang, .function_naming, if (lang == .cpp) .snake_case else .camelCase);
        try expectRule(profile, lang, .type_naming, .PascalCase);
        try expectRule(profile, lang, .line_length, .up_to_80);
        try expectRule(profile, lang, .braces, if (lang == .java or lang == .cpp) .next_line else .same_line);
        try expectRule(profile, lang, .error_handling, switch (lang) {
            .cpp => .expected,
            .dart, .java => .exceptions,
            .go => .go_error_return,
            .typescript => .result,
            .zig => .error_union,
        });
        try expectRule(profile, lang, .test_naming, switch (lang) {
            .cpp => .test_prefix,
            .dart, .go => .underscore_test,
            .java => .test_suffix,
            .typescript => .dot_spec,
            .zig => .inline_test,
        });
        try expectRule(profile, lang, .test_placement, switch (lang) {
            .go => .colocated,
            .zig => .inline_source,
            else => .test_directory,
        });
    }
}

test "line width buckets and conflicting evidence are deterministic" {
    const a = testing.allocator;
    const wide = "//" ++ @as([110]u8, @splat('x'));
    const files: []const SourceFile = &.{
        .{ .path = "z.ts", .source = "function snake_case() {}\n" },
        .{ .path = "a.ts", .source = "function camelCase() {}\n" },
        .{ .path = "a.zig", .source = wide },
    };
    var profile = try Detector.detectFiles(a, "sample", files);
    defer profile.deinit();
    try expectRule(profile, .zig, .line_length, .up_to_120);
    const rule = profile.find(.typescript, .function_naming).?;
    try testing.expectEqual(Convention.camelCase, rule.value);
    try testing.expectEqual(@as(usize, 1), rule.evidence);
    try testing.expectEqual(@as(usize, 2), rule.total);
    try testing.expectEqual(@as(f64, 0.5), rule.confidence);
    var reversed = [_]SourceFile{ files[2], files[1], files[0] };
    var other = try Detector.detectFiles(a, "sample", &reversed);
    defer other.deinit();
    const first = try formatJson(a, profile);
    defer a.free(first);
    const second = try formatJson(a, other);
    defer a.free(second);
    try testing.expectEqualStrings(first, second);
    try testing.expectError(error.DuplicateSourcePath, Detector.detectFiles(a, "sample", &.{ files[0], files[0] }));
}

test "directory detection gives byte-identical single-object JSON" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    for (fixtures) |file| {
        try tmp.dir.createDirPath(io, path.dirname(file.path).?);
        const source = try fixtureSource(a, file);
        defer a.free(source);
        try tmp.dir.writeFile(io, .{ .sub_path = file.path, .data = source });
    }
    try tmp.dir.createDirPath(io, ".cache");
    try tmp.dir.writeFile(io, .{ .sub_path = ".cache/noise.zig", .data = "fn shouldNotCount() void {}" });
    var buf: [Dir.max_path_bytes]u8 = undefined;
    const root = try testDirPath(tmp, &buf);
    var first = try Detector.detect(a, io, root);
    defer first.deinit();
    var second = try Detector.detect(a, io, root);
    defer second.deinit();
    const json1 = try formatJson(a, first);
    defer a.free(json1);
    const json2 = try formatJson(a, second);
    defer a.free(json2);
    try testing.expectEqualStrings(json1, json2);
    try testing.expectEqual(@as(usize, 1), first.find(.zig, .function_naming).?.total);
    const parsed = try std.json.parseFromSlice(std.json.Value, a, json1, .{});
    defer parsed.deinit();
    try testing.expect(parsed.value == .object);
    try testing.expectEqual(@as(usize, 3), parsed.value.object.count());
}

test "JSON and text escape terminal controls and JSON is a single object" {
    const a = testing.allocator;
    const profile: TasteProfile = .{ .repo = "repo\x1b[31m\x7f\n\"\u{202e}" };
    const json = try formatJson(a, profile);
    defer a.free(json);
    const parsed = try std.json.parseFromSlice(ProfileData, a, json, .{});
    defer parsed.deinit();
    try testing.expectEqualStrings(profile.repo, parsed.value.repo);
    for (json) |ch| try testing.expect(ch >= 0x20 and ch <= 0x7e);
    const text = try formatText(a, profile);
    defer a.free(text);
    try testing.expect(starts(text, "Repository: "));
    try testing.expect(std.mem.indexOfScalar(u8, text, 0x1b) == null);
    try testing.expectError(error.InvalidProfile, formatJson(a, .{ .repo = "\xff" }));
}

test "profile save load replace and reset round trip" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [Dir.max_path_bytes]u8 = undefined;
    const root = try testDirPath(tmp, &buf);
    try testing.expect((try loadProfile(a, io, root)) == null);
    var profile = try Detector.detectFiles(a, "workspace", fixtures[1..]);
    defer profile.deinit();
    try saveProfile(a, io, root, .{ .repo = "old" });
    try saveProfile(a, io, root, profile);
    var loaded = (try loadProfile(a, io, root)).?;
    defer loaded.deinit();
    const expected = try formatJson(a, profile);
    defer a.free(expected);
    const actual = try formatJson(a, loaded);
    defer a.free(actual);
    try testing.expectEqualStrings(expected, actual);
    try testing.expectEqualSlices(Language, profile.languages, loaded.languages);
    try tmp.dir.writeFile(io, .{ .sub_path = filename, .data = "{}{}" });
    try testing.expectError(error.InvalidProfile, loadProfile(a, io, root));
    try resetProfile(io, root);
    try resetProfile(io, root);
    try testing.expect((try loadProfile(a, io, root)) == null);
}

test "editor argv groups quotes and does not interpret shell syntax" {
    const a = testing.allocator;
    var command = try buildEditorCommand(a, "'/opt/My Editor/code' --wait --name 'my label'", "project with spaces/taste;data.json");
    defer command.deinit();
    try testing.expectEqual(@as(usize, 5), command.argv.len);
    for (command.argv, [_][]const u8{ "/opt/My Editor/code", "--wait", "--name", "my label", "project with spaces/taste;data.json" }) |arg, expected| {
        try testing.expectEqualStrings(expected, arg);
    }
    var fallback = try buildEditorCommand(a, null, "-taste.json");
    defer fallback.deinit();
    try testing.expectEqualStrings("vi", fallback.argv[0]);
    try testing.expectEqualStrings("." ++ path.sep_str ++ "-taste.json", fallback.argv[1]);
    for ([_][]const u8{ "vi; echo bad", "vi | x", "vi 'a&b'", "vi $(id)", "vi `id`", "vi >out", "vi\nwhoami", "vi '\"", "''", "/bin/sh -c id", "env bash -c id", "vi *.txt" }) |invalid| {
        try testing.expectError(error.InvalidEditor, buildEditorCommand(a, invalid, "taste.json"));
    }
    try testing.expectError(error.InvalidPath, buildEditorCommand(a, "vi", "bad\x00path"));
}
