//! A command's `pub const Opts` is an ordinary struct. Option names are its
//! field names with underscores changed to hyphens; `.meta` can attach a
//! `.doc` and `.short` letter to each field:
//!
//!     pub const Opts = struct {
//!         source: []const u8,
//!         max_items: ?u32,
//!         label: []const []const u8 = &.{},
//!         pub const meta = .{ .source = .{ .doc = "Source path", .short = 's' } };
//!     };
//!
//! A field with neither a default nor an optional type must be supplied.
//! Scalars use the last occurrence. The first occurrence of a repeatable
//! flag replaces its default, and subsequent occurrences append in order.
//! Tokens beginning with '-' can be passed as values with `--name=value`
//! (negative integers and the lone '-' can also be separate values).
//!
//! A command spec declares `pub const name`. It may also declare `description`,
//! `Opts`, `examples` (strings), and `positionals` (usage notation).
//! A dispatchable spec declares either `subcommands = .{Child, ...}` or a
//! `run(Invocation(Opts)) !void` handler (`EmptyOpts` when `Opts` is
//! omitted). A root may declare `version`. Use `dispatchWithContext` and `ContextInvocation` to pass application
//! state (such as a `std.Io`) to handlers without a global variable.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const Arena = std.heap.ArenaAllocator;
const assert = std.debug.assert;
const String = []const u8;
const Strings = []const String;
const StringList = std.ArrayList(String);

pub const EmptyOpts = struct {};
pub const OutputFormat = enum { auto, json, text };

pub const GlobalFlags = struct {
    format: OutputFormat = .auto,
    quiet: bool = false,
    workspace_id: ?String = null,
    org: ?String = null,
    project: ?String = null,
    daemon_host: ?String = null,
    daemon_key: ?String = null,
    help: bool = false,
    version: bool = false,

    pub const meta = .{
        .format = .{ .doc = "Output format; auto lets the command choose." },
        .quiet = .{ .doc = "Suppress nonessential output.", .short = 'q' },
        .workspace_id = .{ .doc = "Select a registered workspace by ID or name." },
        .org = .{ .doc = "Override the organization." },
        .project = .{ .doc = "Override the project." },
        .daemon_host = .{ .doc = "Override the daemon host." },
        .daemon_key = .{ .doc = "Override the daemon authentication key." },
        .help = .{ .doc = "Show command help.", .short = 'h' },
        .version = .{ .doc = "Show the program version.", .short = 'v' },
    };
};

pub const Diagnostic = struct {
    pub const Code = enum {
        unknown_flag,
        missing_value,
        invalid_value,
        missing_required_flag,
        unknown_command,
        version_unavailable,
        command_failed,

        fn message(self: Code) String {
            return switch (self) {
                .unknown_flag => "Unknown flag",
                .missing_value => "Flag requires a value",
                .invalid_value => "Invalid flag value",
                .missing_required_flag => "Required flag is missing",
                .unknown_command => "Unknown command",
                .version_unavailable => "No version is declared for this program",
                .command_failed => "Command failed",
            };
        }
    };

    code: Code,
    /// A flag spelling (never its value) or a command name; borrows argv.
    argument: ?String = null,
    cause: ?String = null,

    fn record(first: *?Diagnostic, code: Code, argument: String) void {
        if (first.* == null) first.* = .{ .code = code, .argument = argument };
        assert(first.* != null);
    }
};

pub const ParseError = Allocator.Error || error{ UnknownFlag, MissingValue, InvalidValue, MissingRequiredFlag };

/// The argument strings and scalar defaults are borrowed. `deinit` frees the
/// owned arrays of positionals and repeatable flag values, not the strings.
pub fn Parsed(comptime Opts: type) type {
    return struct {
        opts: Opts,
        positionals: Strings,
        arena: Arena,

        pub fn deinit(self: *@This()) void {
            self.arena.deinit();
            self.* = undefined;
        }
    };
}

const Kind = enum { boolean, integer, enumeration, string, repeatable };

fn Base(comptime T: type) type {
    return if (@typeInfo(T) == .optional) @typeInfo(T).optional.child else T;
}

fn kindOf(comptime T: type) Kind {
    if (T == String) return .string;
    if (T == Strings) return .repeatable;
    return switch (@typeInfo(T)) {
        .bool => .boolean,
        .int => .integer,
        .@"enum" => if (@typeInfo(T).@"enum".field_names.len != 0) .enumeration else @compileError("CLI enum must have at least one named value: " ++ @typeName(T)),
        else => @compileError("Unsupported CLI option type: " ++ @typeName(T)),
    };
}

const Meta = struct { doc: String = "", short: ?u8 = null };
const FlagInfo = struct {
    field: [:0]const u8,
    field_type: type,
    name: String,
    kind: Kind,
    required: bool,
    meta: Meta,
    repeat_index: usize,

    fn negatedName(comptime self: FlagInfo) String {
        return "no-" ++ self.name;
    }

    fn conflicts(comptime a: FlagInfo, comptime b: FlagInfo) bool {
        return equal(a.name, b.name) or
            (a.kind == .boolean and equal(a.negatedName(), b.name)) or
            (b.kind == .boolean and equal(b.negatedName(), a.name)) or
            (a.meta.short != null and a.meta.short == b.meta.short);
    }
};

fn equal(a: String, b: String) bool {
    return std.mem.eql(u8, a, b);
}

fn validName(name: String) bool {
    if (name.len == 0 or !std.ascii.isAlphanumeric(name[0])) return false;
    for (name[1..]) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '-') return false;
    }
    return true;
}

fn getMeta(comptime Opts: type, comptime field: String) Meta {
    if (!@hasDecl(Opts, "meta") or !@hasField(@TypeOf(Opts.meta), field)) return .{};
    const entry = @field(Opts.meta, field);
    var result: Meta = .{};
    inline for (@typeInfo(@TypeOf(entry)).@"struct".field_names) |key| {
        if (!@hasField(Meta, key)) @compileError("Unknown CLI metadata key: " ++ key);
        @field(result, key) = @field(entry, key);
    }
    if (result.short) |short| {
        if (!std.ascii.isAlphabetic(short)) @compileError("CLI short flags must be ASCII letters: " ++ field);
    }
    return result;
}

fn flagsFor(comptime Opts: type) []const FlagInfo {
    comptime {
        @setEvalBranchQuota(100_000);
        if (@typeInfo(Opts) != .@"struct") @compileError("CLI Opts must be a named-field struct");
        const info = @typeInfo(Opts).@"struct";
        if (info.is_tuple) @compileError("CLI Opts must be a named-field struct");
        if (@hasDecl(Opts, "meta")) {
            for (@typeInfo(@TypeOf(Opts.meta)).@"struct".field_names) |field| {
                if (!@hasField(Opts, field)) @compileError("CLI metadata for nonexistent flag: " ++ field);
            }
        }
        var flags: [info.field_names.len]FlagInfo = undefined;
        var repeats: usize = 0;
        for (info.field_names, info.field_types, info.field_attrs, 0..) |field, T, attrs, i| {
            if (attrs.@"comptime") @compileError("CLI options cannot be comptime fields: " ++ field);
            var name: [field.len]u8 = field.*;
            std.mem.replaceScalar(u8, &name, '_', '-');
            if (!validName(&name)) @compileError("Invalid CLI flag name: " ++ field);
            const canonical = name;
            const kind = kindOf(Base(T));
            flags[i] = .{
                .field = field,
                .field_type = T,
                .name = &canonical,
                .kind = kind,
                .required = attrs.default_value_ptr == null and @typeInfo(T) != .optional,
                .meta = getMeta(Opts, field),
                .repeat_index = repeats,
            };
            for (flags[0..i]) |earlier| {
                if (earlier.conflicts(flags[i])) @compileError("Conflicting CLI flags: " ++ earlier.name ++ " and " ++ flags[i].name);
            }
            if (kind == .repeatable) repeats += 1;
        }
        const result = flags;
        return &result;
    }
}

const FlagToken = struct {
    spelling: String,
    long: bool,
    name: String,
    value: ?String,

    /// `--` belongs to the cursor, not the flag matcher. `-` is positional.
    fn parse(arg: String) ?FlagToken {
        if (arg.len < 2 or arg[0] != '-' or equal(arg, "--")) return null;
        const long = arg[1] == '-';
        const end = std.mem.findScalar(u8, arg, '=') orelse arg.len;
        const prefix: usize = if (long) 2 else 1;
        assert(end >= prefix);
        return .{
            .spelling = arg[0..end],
            .long = long,
            .name = arg[prefix..end],
            .value = if (end < arg.len) arg[end + 1 ..] else null,
        };
    }

    fn match(self: FlagToken, comptime flag: FlagInfo) ?enum { positive, negative } {
        if (self.long) {
            if (equal(self.name, flag.name)) return .positive;
            if (flag.kind == .boolean and equal(self.name, flag.negatedName())) return .negative;
        } else if (flag.meta.short) |short| {
            if (self.name.len == 1 and self.name[0] == short) return .positive;
        }
        return null;
    }
};

const Cursor = struct {
    args: Strings,
    index: usize = 0,
    flags_enabled: bool = true,

    const Token = union(enum) { flag: FlagToken, word: String };

    fn take(self: *Cursor) ?Token {
        assert(self.index <= self.args.len);
        while (self.index < self.args.len) {
            const arg = self.args[self.index];
            self.index += 1;
            if (self.flags_enabled) {
                if (equal(arg, "--")) {
                    self.flags_enabled = false;
                    continue;
                }
                if (FlagToken.parse(arg)) |flag| return .{ .flag = flag };
            }
            return .{ .word = arg };
        }
        assert(self.index == self.args.len);
        return null;
    }

    fn takeValue(self: *Cursor, comptime kind: Kind) ?String {
        assert(self.flags_enabled);
        assert(self.index <= self.args.len);
        if (self.index == self.args.len) return null;
        const arg = self.args[self.index];
        if (equal(arg, "--")) return null;
        if (FlagToken.parse(arg) != null and
            !(kind == .integer and std.ascii.isDigit(arg[1]))) return null;
        self.index += 1;
        return arg;
    }
};

fn parseScalar(comptime T: type, value: String) ?T {
    return switch (comptime kindOf(T)) {
        .boolean => if (equal(value, "true")) true else if (equal(value, "false")) false else null,
        .integer => std.fmt.parseInt(T, value, 0) catch null,
        .enumeration => std.meta.stringToEnum(T, value),
        .string => value,
        .repeatable => unreachable,
    };
}

fn State(comptime Opts: type) type {
    const flags = flagsFor(Opts);
    const repeat_count = comptime blk: {
        var n: usize = 0;
        for (flags) |flag| {
            if (flag.kind == .repeatable) n += 1;
        }
        break :blk n;
    };
    return struct {
        const Self = @This();
        opts: Opts,
        seen: [flags.len]bool = @splat(false),
        lists: [repeat_count]StringList = @splat(.empty),

        fn init() Self {
            const info = @typeInfo(Opts).@"struct";
            var result: Self = .{ .opts = undefined };
            inline for (flags, info.field_attrs) |flag, attrs| {
                if (comptime attrs.defaultValue(flag.field_type)) |value| {
                    assert(!flag.required);
                    @field(result.opts, flag.field) = value;
                } else if (comptime @typeInfo(flag.field_type) == .optional) {
                    assert(!flag.required);
                    @field(result.opts, flag.field) = null;
                } else {
                    assert(flag.required);
                }
            }
            return result;
        }

        /// A matched flag is consumed even when its value is invalid. Keep
        /// scanning after usage errors so a later valid --format can apply.
        fn consume(self: *Self, allocator: Allocator, cursor: *Cursor, token: FlagToken, diagnostic: *?Diagnostic) Allocator.Error!bool {
            assert(cursor.flags_enabled);
            inline for (flags, 0..) |flag, i| {
                if (token.match(flag)) |polarity| {
                    const T = Base(flag.field_type);
                    if (comptime flag.kind == .boolean) {
                        const value = if (token.value) |raw|
                            (if (polarity == .positive) parseScalar(T, raw) else null) orelse {
                                Diagnostic.record(diagnostic, .invalid_value, token.spelling);
                                return true;
                            }
                        else
                            polarity == .positive;
                        @field(self.opts, flag.field) = value;
                    } else {
                        assert(polarity == .positive);
                        const raw = token.value orelse cursor.takeValue(flag.kind) orelse {
                            Diagnostic.record(diagnostic, .missing_value, token.spelling);
                            return true;
                        };
                        if (comptime flag.kind == .repeatable) {
                            const list = &self.lists[flag.repeat_index];
                            assert((list.items.len != 0) == self.seen[i]);
                            try list.append(allocator, raw);
                            @field(self.opts, flag.field) = list.items;
                            assert(list.items.len > 0);
                        } else {
                            @field(self.opts, flag.field) = parseScalar(T, raw) orelse {
                                Diagnostic.record(diagnostic, .invalid_value, token.spelling);
                                return true;
                            };
                        }
                    }
                    self.seen[i] = true;
                    return true;
                }
            }
            return false;
        }

        fn checkRequired(self: *const Self, diagnostic: *?Diagnostic) void {
            inline for (flags, self.seen) |flag, seen| {
                if (flag.required and !seen) {
                    Diagnostic.record(diagnostic, .missing_required_flag, "--" ++ flag.name);
                    return;
                }
            }
        }
    };
}

pub fn parseFlags(comptime Opts: type, allocator: Allocator, args: Strings) ParseError!Parsed(Opts) {
    var diagnostic: ?Diagnostic = null;
    return parseFlagsDetailed(Opts, allocator, args, &diagnostic);
}

/// Like `parseFlags`, but sets `diagnostic` on usage errors, or null on entry
/// and on success. Neither parser takes argv[0].
pub fn parseFlagsDetailed(comptime Opts: type, allocator: Allocator, args: Strings, diagnostic: *?Diagnostic) ParseError!Parsed(Opts) {
    diagnostic.* = null;
    var arena = Arena.init(allocator);
    errdefer arena.deinit();
    const scratch = arena.allocator();
    var state = State(Opts).init();
    var cursor: Cursor = .{ .args = args };
    var positionals: StringList = .empty;
    while (cursor.take()) |token| {
        switch (token) {
            .word => |word| try positionals.append(scratch, word),
            .flag => |flag| if (!try state.consume(scratch, &cursor, flag, diagnostic)) {
                Diagnostic.record(diagnostic, .unknown_flag, flag.spelling);
            },
        }
        if (diagnostic.* != null) break;
    }
    state.checkRequired(diagnostic);
    if (diagnostic.*) |d| return switch (d.code) {
        .unknown_flag => error.UnknownFlag,
        .missing_value => error.MissingValue,
        .invalid_value => error.InvalidValue,
        .missing_required_flag => error.MissingRequiredFlag,
        else => unreachable,
    };
    assert(cursor.index == args.len);
    assert(positionals.items.len <= args.len);
    return .{ .opts = state.opts, .positionals = positionals.items, .arena = arena };
}

fn Options(comptime Spec: type) type {
    return if (@hasDecl(Spec, "Opts")) Spec.Opts else EmptyOpts;
}

fn specName(comptime Spec: type) String {
    if (!@hasDecl(Spec, "name") or !validName(Spec.name))
        @compileError("A CLI spec needs a nonempty command name: " ++ @typeName(Spec));
    return Spec.name;
}

fn hasChildren(comptime Spec: type) bool {
    return @hasDecl(Spec, "subcommands") and Spec.subcommands.len != 0;
}

fn valueUsage(comptime flag: FlagInfo) String {
    return switch (flag.kind) {
        .boolean => "",
        .integer => " <integer>",
        .string, .repeatable => " <value>",
        .enumeration => comptime blk: {
            var result: String = " <";
            for (@typeInfo(Base(flag.field_type)).@"enum".field_names, 0..) |name, i| {
                result = result ++ (if (i == 0) "" else "|") ++ name;
            }
            break :blk result ++ ">";
        },
    };
}

fn flagUsage(comptime flag: FlagInfo) String {
    const short = if (flag.meta.short) |s| "-" ++ [1]u8{s} ++ ", " else "";
    const positive = "--" ++ flag.name;
    const spelling = if (flag.kind == .boolean) positive ++ ", --" ++ flag.negatedName() else positive;
    return short ++ spelling ++ valueUsage(flag);
}

fn renderFlags(comptime Opts: type, comptime heading: String, writer: *Writer) Writer.Error!void {
    const flags = comptime flagsFor(Opts);
    if (flags.len == 0) return;
    const width = comptime blk: {
        var width: usize = 0;
        for (flags) |flag| width = @max(width, flagUsage(flag).len);
        break :blk width;
    };
    try writer.print("\n{s}:\n", .{heading});
    inline for (flags) |flag| {
        const usage = comptime flagUsage(flag);
        assert(usage.len <= width);
        try writer.print("  {s}", .{usage});
        const qualifier = comptime if (flag.kind == .repeatable)
            (if (flag.required) "(required, repeatable)" else "(repeatable)")
        else if (flag.required) "(required)" else "";
        if (flag.meta.doc.len != 0 or qualifier.len != 0) {
            try writer.splatByteAll(' ', width - usage.len + 2);
            try writer.writeAll(flag.meta.doc);
            if (flag.meta.doc.len != 0 and qualifier.len != 0) try writer.writeByte(' ');
            try writer.writeAll(qualifier);
        }
        try writer.writeByte('\n');
    }
}

/// Render a spec by itself. Dispatch help additionally includes global flags
/// and the full command path.
pub fn renderHelp(comptime Spec: type, writer: *Writer) Writer.Error!void {
    return renderHelpAt(Spec, comptime specName(Spec), false, writer);
}

fn renderHelpAt(comptime Spec: type, comptime path: String, comptime include_globals: bool, writer: *Writer) Writer.Error!void {
    const flags = comptime flagsFor(Options(Spec));
    assert(path.len >= (comptime specName(Spec)).len);
    try writer.print("Usage: {s}", .{path});
    if (include_globals) try writer.writeAll(" [global flags]");
    inline for (flags) |flag| {
        if (flag.required) {
            try writer.print(" --{s}{s}", .{ flag.name, comptime valueUsage(flag) });
            if (flag.kind == .repeatable) try writer.print(" [--{s} <value> ...]", .{flag.name});
        }
    }
    if (comptime blk: {
        for (flags) |flag| {
            if (!flag.required) break :blk true;
        }
        break :blk false;
    }) try writer.writeAll(" [flags]");
    if (comptime hasChildren(Spec)) try writer.writeAll(" <command>");
    if (@hasDecl(Spec, "positionals")) try writer.print(" {s}", .{Spec.positionals});
    try writer.writeByte('\n');
    if (@hasDecl(Spec, "description")) try writer.print("\n{s}\n", .{Spec.description});
    if (comptime hasChildren(Spec)) {
        try writer.writeAll("\nCommands:\n");
        inline for (Spec.subcommands) |Child| {
            const name = comptime specName(Child);
            const description: String = if (@hasDecl(Child, "description")) Child.description else "";
            if (description.len == 0) {
                try writer.print("  {s}\n", .{name});
            } else {
                try writer.print("  {s}  {s}\n", .{ name, description });
            }
        }
    }
    try renderFlags(Options(Spec), "Flags", writer);
    if (include_globals) try renderFlags(GlobalFlags, "Global flags", writer);
    if (@hasDecl(Spec, "examples") and Spec.examples.len != 0) {
        try writer.writeAll("\nExamples:\n");
        inline for (Spec.examples) |example| try writer.print("  {s}\n", .{example});
    }
}

/// Write the command-options JSON Schema. Keys are the canonical CLI names
/// without '--'. Omitted optional fields need no JSON null; if a field is
/// provided, its value has the same type as a supplied flag. An array
/// represents one or more occurrences of a repeatable flag.
pub fn writeToolSchema(comptime Spec: type, writer: *Writer) Writer.Error!void {
    const flags = comptime flagsFor(Options(Spec));
    var json: std.json.Stringify = .{ .writer = writer };
    try json.beginObject();
    try json.objectField("title");
    try json.write(comptime specName(Spec));
    if (@hasDecl(Spec, "description")) {
        try json.objectField("description");
        try json.write(@as(String, Spec.description));
    }
    try json.objectField("type");
    try json.write("object");
    try json.objectField("properties");
    try json.beginObject();
    inline for (flags) |flag| {
        try json.objectField(flag.name);
        try json.beginObject();
        try json.objectField("type");
        try json.write(switch (flag.kind) {
            .boolean => "boolean",
            .integer => "integer",
            .enumeration, .string => "string",
            .repeatable => "array",
        });
        if (flag.meta.doc.len != 0) {
            try json.objectField("description");
            try json.write(flag.meta.doc);
        }
        const T = Base(flag.field_type);
        switch (comptime flag.kind) {
            .boolean, .string => {},
            .integer => {
                try json.objectField("minimum");
                try json.write(@as(T, std.math.minInt(T)));
                try json.objectField("maximum");
                try json.write(@as(T, std.math.maxInt(T)));
            },
            .enumeration => {
                try json.objectField("enum");
                try json.beginArray();
                inline for (@typeInfo(T).@"enum".field_names) |name| try json.write(@as(String, name));
                try json.endArray();
            },
            .repeatable => {
                try json.objectField("items");
                try json.write(.{ .type = "string" });
                try json.objectField("minItems");
                try json.write(1);
            },
        }
        try json.endObject();
    }
    try json.endObject();
    try json.objectField("required");
    try json.beginArray();
    inline for (flags) |flag| {
        if (flag.required) try json.write(flag.name);
    }
    try json.endArray();
    try json.objectField("additionalProperties");
    try json.write(false);
    try json.endObject();
}

pub const Streams = struct { out: *Writer, err: *Writer };

pub fn Invocation(comptime Opts: type) type {
    return ContextInvocation(Opts, void);
}

pub fn ContextInvocation(comptime Opts: type, comptime Context: type) type {
    return struct {
        allocator: Allocator,
        opts: Opts,
        positionals: Strings,
        global: GlobalFlags,
        streams: Streams,
        command: String,
        context: Context,
    };
}

pub const Exit = enum(u8) { ok = 0, failed = 1, usage = 2 };
pub const DispatchError = Allocator.Error || Writer.Error;

/// Emit one diagnostic to the error stream. Auto falls back to text.
pub fn writeError(writer: *Writer, format: OutputFormat, command: String, diagnostic: Diagnostic) Writer.Error!void {
    assert(command.len != 0);
    if (format == .json) {
        try std.json.Stringify.value(.{ .@"error" = .{
            .code = @tagName(diagnostic.code),
            .message = diagnostic.code.message(),
            .command = command,
            .argument = diagnostic.argument,
            .cause = diagnostic.cause,
        } }, .{ .emit_null_optional_fields = false }, writer);
    } else {
        try writer.print("{s}: {s}", .{ command, diagnostic.code.message() });
        if (diagnostic.argument) |argument| try writer.print(": '{f}'", .{std.zig.fmtString(argument)});
        if (diagnostic.cause) |cause| try writer.print(" ({s})", .{cause});
    }
    try writer.writeByte('\n');
}

fn validateTreeNode(comptime Spec: type) void {
    comptime {
        @setEvalBranchQuota(100_000);
        const flags = flagsFor(Options(Spec));
        if (hasChildren(Spec)) {
            if (@hasDecl(Spec, "run") or flags.len != 0 or @hasDecl(Spec, "positionals"))
                @compileError("Command groups only select a subcommand and accept global flags: " ++ specName(Spec));
            for (Spec.subcommands, 0..) |Child, i| {
                const name = specName(Child);
                for (Spec.subcommands, 0..) |Earlier, j| {
                    if (j == i) break;
                    if (equal(name, specName(Earlier))) @compileError("Duplicate subcommand: " ++ name);
                }
            }
        } else {
            if (!@hasDecl(Spec, "run")) @compileError("CLI leaf has no run handler: " ++ specName(Spec));
            for (flags) |flag| {
                for (flagsFor(GlobalFlags)) |global| {
                    if (flag.conflicts(global)) @compileError("CLI option conflicts with a global flag: " ++ flag.name);
                }
            }
        }
    }
}

const Dispatch = struct {
    allocator: Allocator,
    scratch: Allocator,
    streams: Streams,
    cursor: Cursor,
    globals: State(GlobalFlags) = State(GlobalFlags).init(),
    diagnostic: ?Diagnostic = null,

    fn fail(self: *const Dispatch, path: String, diagnostic: Diagnostic) Writer.Error!Exit {
        try writeError(self.streams.err, self.globals.opts.format, path, diagnostic);
        return if (diagnostic.code == .command_failed) .failed else .usage;
    }

    fn showVersion(self: *const Dispatch, path: String, comptime version: ?String) Writer.Error!Exit {
        if (version) |value| {
            try self.streams.out.print("{s}\n", .{value});
            return .ok;
        }
        return self.fail(path, .{ .code = .version_unavailable });
    }

    fn run(self: *Dispatch, comptime Spec: type, comptime path: String, comptime version: ?String, context: anytype) DispatchError!Exit {
        comptime validateTreeNode(Spec);
        const Opts = Options(Spec);
        var options = State(Opts).init();
        var positionals: StringList = .empty;
        while (self.cursor.take()) |token| {
            switch (token) {
                .flag => |flag| {
                    if (try self.globals.consume(self.scratch, &self.cursor, flag, &self.diagnostic)) continue;
                    if (try options.consume(self.scratch, &self.cursor, flag, &self.diagnostic)) continue;
                    Diagnostic.record(&self.diagnostic, .unknown_flag, flag.spelling);
                },
                .word => |word| if (comptime hasChildren(Spec)) {
                    inline for (Spec.subcommands) |Child| {
                        const name = comptime specName(Child);
                        if (equal(word, name)) return self.run(Child, path ++ " " ++ name, version, context);
                    }
                    Diagnostic.record(&self.diagnostic, .unknown_command, word);
                    // Without a known child, only recognize global flags in
                    // the remaining argv; never dispatch along a different path.
                    while (self.cursor.take()) |tail| {
                        if (tail == .flag) _ = try self.globals.consume(self.scratch, &self.cursor, tail.flag, &self.diagnostic);
                    }
                } else {
                    try positionals.append(self.scratch, word);
                },
            }
        }
        assert(self.cursor.index == self.cursor.args.len);
        assert(positionals.items.len <= self.cursor.args.len);
        if (self.diagnostic) |d| return self.fail(path, d);
        if (self.globals.opts.version) return self.showVersion(path, version);
        if (self.globals.opts.help or comptime hasChildren(Spec)) {
            try renderHelpAt(Spec, path, true, self.streams.out);
            return .ok;
        }
        if (comptime !hasChildren(Spec)) {
            options.checkRequired(&self.diagnostic);
            if (self.diagnostic) |d| return self.fail(path, d);
            const result: anyerror!void = Spec.run(ContextInvocation(Opts, @TypeOf(context)){
                .allocator = self.allocator,
                .opts = options.opts,
                .positionals = positionals.items,
                .global = self.globals.opts,
                .streams = self.streams,
                .command = path,
                .context = context,
            });
            result catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.WriteFailed => return error.WriteFailed,
                else => return self.fail(path, .{ .code = .command_failed, .cause = @errorName(err) }),
            };
            return .ok;
        }
        unreachable;
    }
};

/// Dispatch argv without argv[0]. Global flags can appear at any depth, in any
/// order, before `--`. Global/leaf spelling conflicts are compile errors. The
/// invocation's borrowed argument lists stay valid through the handler call.
/// Usage and handler errors are emitted and mapped to an exit status; writer
/// and allocation failures propagate. Writers are not flushed by this API.
pub fn dispatch(comptime Root: type, allocator: Allocator, args: Strings, streams: Streams) DispatchError!Exit {
    return dispatchWithContext(Root, allocator, args, streams, {});
}

/// Like `dispatch`, but passes a typed context to each potential handler.
/// The exact context type is shared by all leaves in this command tree.
pub fn dispatchWithContext(comptime Root: type, allocator: Allocator, args: Strings, streams: Streams, context: anytype) DispatchError!Exit {
    const name = comptime specName(Root);
    const version: ?String = if (@hasDecl(Root, "version")) Root.version else null;
    var arena = Arena.init(allocator);
    defer arena.deinit();
    var state: Dispatch = .{
        .allocator = allocator,
        .scratch = arena.allocator(),
        .streams = streams,
        .cursor = .{ .args = args },
    };
    const status = try state.run(Root, name, version, context);
    assert(status != .ok or state.diagnostic == null);
    return status;
}

const testing = std.testing;
const TestOptions = struct {
    build_id: u32,
    display: enum { concise, full } = .concise,
    include_logs: bool = true,
    limit: ?i8,
    output: String = "default",
    filter: Strings = &.{"default-filter"},
    label: ?Strings,
    optional_switch: ?bool,
    optional_enum: ?enum { result, status } = .status,

    pub const meta = .{
        .build_id = .{ .short = 'b', .doc = "Build ID, e.g. 123." },
        .include_logs = .{ .doc = "Include \"logs\" in the result.\nMay be large." },
        .filter = .{ .short = 'f' },
        .output = .{ .short = 'o' },
    };
};

const TestTimeline = struct {
    pub const name = "timeline";
    pub const description = "Read the build timeline.";
    pub const Opts = TestOptions;
    pub const positionals = "[job ...]";
    pub const examples = .{ "jarvinn ops ci azdo timeline --build-id 123", "jarvinn ops ci azdo timeline -b 1 build" };

    pub fn run(call: Invocation(Opts)) !void {
        if (call.opts.build_id == 0) return error.NoBuild;
        try std.json.Stringify.value(.{
            .command = call.command,
            .build = call.opts.build_id,
            .globals = call.global,
            .positionals = call.positionals,
        }, .{}, call.streams.out);
    }
};

const TestOtherCommand = struct {
    pub const name = "echo";
    pub fn run(call: Invocation(EmptyOpts)) Writer.Error!void {
        for (call.positionals) |word| try call.streams.out.print("{s}\n", .{word});
    }
};

const TestAzdo = struct {
    pub const name = "azdo";
    pub const subcommands = .{ TestTimeline, TestOtherCommand };
};

const TestCi = struct {
    pub const name = "ci";
    pub const subcommands = .{TestAzdo};
};

const TestOps = struct {
    pub const name = "ops";
    pub const subcommands = .{TestCi};
};

const TestRoot = struct {
    pub const name = "jarvinn";
    pub const version = "1.2.3";
    pub const subcommands = .{TestOps};
};

fn expectStrings(expected: Strings, actual: Strings) !void {
    try testing.expectEqual(expected.len, actual.len);
    for (expected, actual) |a, b| try testing.expectEqualStrings(a, b);
}

fn expectContains(haystack: String, needle: String) !void {
    try testing.expect(std.mem.find(u8, haystack, needle) != null);
}

fn expectDiagnostic(comptime Opts: type, args: Strings, expected: ParseError, code: Diagnostic.Code, spelling: String) !void {
    var result: ?Diagnostic = null;
    try testing.expectError(expected, parseFlagsDetailed(Opts, testing.allocator, args, &result));
    const diagnostic = result orelse return error.ExpectedDiagnostic;
    try testing.expectEqual(code, diagnostic.code);
    try testing.expectEqualStrings(spelling, diagnostic.argument orelse return error.ExpectedArgument);
}

test "reflect typed fields, short and long spellings, negative values and ordered repeats" {
    var parsed = try parseFlags(TestOptions, testing.allocator, &.{
        "before",         "--build-id=10",     "-b",                      "42",                     "--display", "full",
        "--include-logs", "--no-include-logs", "--limit",                 "-128",                   "-o",        "-",
        "-f",             "one",               "--filter=two=three",      "--filter",               "",          "--label=-name",
        "--label",        "another",           "--optional-switch=false", "--optional-enum=result", "--",        "--no-include-logs",
        "-b",             "--",                "",
    });
    defer parsed.deinit();
    try testing.expectEqual(42, parsed.opts.build_id);
    try testing.expectEqual(.full, parsed.opts.display);
    try testing.expect(!parsed.opts.include_logs);
    try testing.expectEqual(-128, parsed.opts.limit.?);
    try testing.expectEqualStrings("-", parsed.opts.output);
    try expectStrings(&.{ "one", "two=three", "" }, parsed.opts.filter);
    try expectStrings(&.{ "-name", "another" }, parsed.opts.label.?);
    try testing.expectEqual(false, parsed.opts.optional_switch.?);
    try testing.expectEqual(.result, parsed.opts.optional_enum.?);
    try expectStrings(&.{ "before", "--no-include-logs", "-b", "--", "" }, parsed.positionals);
}

test "retain defaults and implicit nulls, and accept optional boolean negation" {
    var parsed = try parseFlags(TestOptions, testing.allocator, &.{ "--build-id", "0xff" });
    defer parsed.deinit();
    try testing.expectEqual(255, parsed.opts.build_id);
    try testing.expectEqual(.concise, parsed.opts.display);
    try testing.expectEqual(true, parsed.opts.include_logs);
    try testing.expectEqual(null, parsed.opts.limit);
    try testing.expectEqualStrings("default", parsed.opts.output);
    try expectStrings(&.{"default-filter"}, parsed.opts.filter);
    try testing.expectEqual(null, parsed.opts.label);
    try testing.expectEqual(null, parsed.opts.optional_switch);
    try testing.expectEqual(.status, parsed.opts.optional_enum.?);
    try testing.expectEqual(0, parsed.positionals.len);

    var negated = try parseFlags(TestOptions, testing.allocator, &.{ "-b=1", "--no-optional-switch", "--output=" });
    defer negated.deinit();
    try testing.expectEqual(false, negated.opts.optional_switch.?);
    try testing.expectEqualStrings("", negated.opts.output);
}

test "usage failures identify what failed without echoing flag values" {
    try expectDiagnostic(TestOptions, &.{}, error.MissingRequiredFlag, .missing_required_flag, "--build-id");
    try expectDiagnostic(TestOptions, &.{ "one", "--unknown=secret" }, error.UnknownFlag, .unknown_flag, "--unknown");
    try expectDiagnostic(TestOptions, &.{"-bf"}, error.UnknownFlag, .unknown_flag, "-bf");
    try expectDiagnostic(TestOptions, &.{"--=secret"}, error.UnknownFlag, .unknown_flag, "--");
    try expectDiagnostic(TestOptions, &.{"--build-id"}, error.MissingValue, .missing_value, "--build-id");
    try expectDiagnostic(TestOptions, &.{ "-b", "--" }, error.MissingValue, .missing_value, "-b");
    try expectDiagnostic(TestOptions, &.{ "--display", "--include-logs" }, error.MissingValue, .missing_value, "--display");
    try expectDiagnostic(TestOptions, &.{"--display=invalid"}, error.InvalidValue, .invalid_value, "--display");
    try expectDiagnostic(TestOptions, &.{"--limit=128"}, error.InvalidValue, .invalid_value, "--limit");
    try expectDiagnostic(TestOptions, &.{ "--limit", "-129" }, error.InvalidValue, .invalid_value, "--limit");
    try expectDiagnostic(TestOptions, &.{ "--build-id", "-1" }, error.InvalidValue, .invalid_value, "--build-id");
    try expectDiagnostic(TestOptions, &.{"--build-id="}, error.InvalidValue, .invalid_value, "--build-id");
    try expectDiagnostic(TestOptions, &.{"--include-logs=maybe"}, error.InvalidValue, .invalid_value, "--include-logs");
    try expectDiagnostic(TestOptions, &.{"--no-include-logs=false"}, error.InvalidValue, .invalid_value, "--no-include-logs");
    try expectDiagnostic(TestOptions, &.{"--no-output"}, error.UnknownFlag, .unknown_flag, "--no-output");
}

test "required booleans accept explicit false and required repeatables accept an empty string" {
    const Opts = struct { check: bool, path: Strings };
    try expectDiagnostic(Opts, &.{"--path=a"}, error.MissingRequiredFlag, .missing_required_flag, "--check");
    try expectDiagnostic(Opts, &.{"--no-check"}, error.MissingRequiredFlag, .missing_required_flag, "--path");
    var parsed = try parseFlags(Opts, testing.allocator, &.{ "--no-check", "--path=" });
    defer parsed.deinit();
    try testing.expectEqual(false, parsed.opts.check);
    try expectStrings(&.{""}, parsed.opts.path);
}

fn parseAllocations(allocator: Allocator) !void {
    var parsed = try parseFlags(TestOptions, allocator, &.{ "x", "y", "-b", "3", "-f", "a", "-f", "b", "--label=x" });
    defer parsed.deinit();
    try expectStrings(&.{ "a", "b" }, parsed.opts.filter);
    try expectStrings(&.{ "x", "y" }, parsed.positionals);
    try expectStrings(&.{"x"}, parsed.opts.label.?);
}

test "parse frees scratch allocations on success, usage error and allocation failure" {
    try testing.checkAllAllocationFailures(testing.allocator, parseAllocations, .{});
    try expectDiagnostic(TestOptions, &.{ "x", "--filter", "x", "--bad" }, error.UnknownFlag, .unknown_flag, "--bad");
}

test "help shows command options, types, descriptions, examples and required flags" {
    var out = Writer.Allocating.init(testing.allocator);
    defer out.deinit();
    try renderHelp(TestTimeline, &out.writer);
    const help = out.written();
    try testing.expectStringStartsWith(help, "Usage: timeline --build-id <integer> [flags] [job ...]\n");
    try expectContains(help, "Read the build timeline.\n");
    try expectContains(help, "-b, --build-id <integer>");
    try expectContains(help, "Build ID, e.g. 123. (required)");
    try expectContains(help, "--display <concise|full>");
    try expectContains(help, "--include-logs, --no-include-logs");
    try expectContains(help, "-f, --filter <value>");
    try expectContains(help, "(repeatable)");
    try expectContains(help, "Examples:\n  jarvinn ops ci azdo timeline --build-id 123\n");
    try expectContains(help, "  jarvinn ops ci azdo timeline -b 1 build\n");
}

test "JSON schema matches parser options and required flags" {
    var out = Writer.Allocating.init(testing.allocator);
    defer out.deinit();
    try writeToolSchema(TestTimeline, &out.writer);
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, out.written(), .{});
    defer parsed.deinit();
    const schema = parsed.value.object;
    try testing.expectEqualStrings("timeline", schema.get("title").?.string);
    try testing.expectEqualStrings("Read the build timeline.", schema.get("description").?.string);
    try testing.expectEqualStrings("object", schema.get("type").?.string);
    try testing.expectEqual(false, schema.get("additionalProperties").?.bool);
    const required = schema.get("required").?.array.items;
    try testing.expectEqual(1, required.len);
    try testing.expectEqualStrings("build-id", required[0].string);
    const properties = schema.get("properties").?.object;
    try testing.expectEqual(9, properties.count());
    try testing.expectEqual(null, properties.get("build_id"));
    try testing.expectEqual(null, properties.get("no-include-logs"));
    const id = properties.get("build-id").?.object;
    try testing.expectEqualStrings("integer", id.get("type").?.string);
    try testing.expectEqualStrings("Build ID, e.g. 123.", id.get("description").?.string);
    try testing.expectEqual(0, id.get("minimum").?.integer);
    try testing.expectEqual(4294967295, id.get("maximum").?.integer);
    const limit = properties.get("limit").?.object;
    try testing.expectEqual(-128, limit.get("minimum").?.integer);
    try testing.expectEqual(127, limit.get("maximum").?.integer);
    const display = properties.get("display").?.object;
    try testing.expectEqualStrings("string", display.get("type").?.string);
    const choices = display.get("enum").?.array.items;
    try testing.expectEqual(2, choices.len);
    try testing.expectEqualStrings("concise", choices[0].string);
    try testing.expectEqualStrings("full", choices[1].string);
    const logs = properties.get("include-logs").?.object;
    try testing.expectEqualStrings("boolean", logs.get("type").?.string);
    try testing.expectEqualStrings("Include \"logs\" in the result.\nMay be large.", logs.get("description").?.string);
    try testing.expectEqualStrings("string", properties.get("output").?.object.get("type").?.string);
    const filter = properties.get("filter").?.object;
    try testing.expectEqualStrings("array", filter.get("type").?.string);
    try testing.expectEqualStrings("string", filter.get("items").?.object.get("type").?.string);
    try testing.expectEqual(1, filter.get("minItems").?.integer);
}

test "nested dispatch intersperses global flags and preserves argv after terminator" {
    var out = Writer.Allocating.init(testing.allocator);
    defer out.deinit();
    var err = Writer.Allocating.init(testing.allocator);
    defer err.deinit();
    const status = try dispatch(TestRoot, testing.allocator, &.{
        "--format", "text", "ops",     "--org=example",           "-q",           "ci",       "--workspace-id", "mobile", "azdo",   "--project", "team", "timeline",
        "-b",       "10",   "compile", "--daemon-host=localhost", "--daemon-key", "test-key", "--format=json",  "--",     "--help", "-v",
    }, .{ .out = &out.writer, .err = &err.writer });
    try testing.expectEqual(.ok, status);
    try testing.expectEqualStrings("", err.written());
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, out.written(), .{});
    defer parsed.deinit();
    const result = parsed.value.object;
    try testing.expectEqualStrings("jarvinn ops ci azdo timeline", result.get("command").?.string);
    try testing.expectEqual(10, result.get("build").?.integer);
    const globals = result.get("globals").?.object;
    inline for (.{ "format", "workspace_id", "org", "project", "daemon_host", "daemon_key" }, .{ "json", "mobile", "example", "team", "localhost", "test-key" }) |key, value| {
        try testing.expectEqualStrings(value, globals.get(key).?.string);
    }
    try testing.expectEqual(true, globals.get("quiet").?.bool);
    try testing.expectEqual(false, globals.get("help").?.bool);
    try testing.expectEqual(false, globals.get("version").?.bool);
    const positionals = result.get("positionals").?.array.items;
    try testing.expectEqual(3, positionals.len);
    for (positionals, [_]String{ "compile", "--help", "-v" }) |position, expected| {
        try testing.expectEqualStrings(expected, position.string);
    }
}

const TestIO = struct {
    out: Writer.Allocating = Writer.Allocating.init(testing.allocator),
    err: Writer.Allocating = Writer.Allocating.init(testing.allocator),

    fn deinit(io: *TestIO) void {
        io.out.deinit();
        io.err.deinit();
    }

    fn invoke(io: *TestIO, comptime Root: type, args: Strings) !Exit {
        io.out.clearRetainingCapacity();
        io.err.clearRetainingCapacity();
        return dispatch(Root, testing.allocator, args, .{ .out = &io.out.writer, .err = &io.err.writer });
    }
};

test "dispatch serves group and leaf help, version, and flag termination between groups" {
    var io: TestIO = .{};
    defer io.deinit();
    try testing.expectEqual(.ok, try io.invoke(TestRoot, &.{}));
    try testing.expectStringStartsWith(io.out.written(), "Usage: jarvinn [global flags] <command>\n");
    try expectContains(io.out.written(), "Commands:\n  ops\n");
    try testing.expectEqual(.ok, try io.invoke(TestRoot, &.{ "-h", "ops", "ci", "azdo", "timeline" }));
    try testing.expectStringStartsWith(io.out.written(), "Usage: jarvinn ops ci azdo timeline");
    try expectContains(io.out.written(), "-q, --quiet, --no-quiet");
    try expectContains(io.out.written(), "--format <auto|json|text>");
    try testing.expectEqual(.ok, try io.invoke(TestRoot, &.{ "ops", "ci", "azdo", "timeline", "-v" }));
    try testing.expectEqualStrings("1.2.3\n", io.out.written());
    try testing.expectEqual(.ok, try io.invoke(TestRoot, &.{ "ops", "ci", "azdo", "--", "echo", "-h", "--format=json" }));
    try testing.expectEqualStrings("-h\n--format=json\n", io.out.written());
    try testing.expectEqualStrings("", io.err.written());
}

test "dispatch emits structured JSON and text errors, honors late format, and never invokes invalid commands" {
    var io: TestIO = .{};
    defer io.deinit();
    try testing.expectEqual(.usage, try io.invoke(TestRoot, &.{ "ops", "ci", "azdo", "timeline", "--mystery=secret", "--format", "json" }));
    try testing.expectEqualStrings("", io.out.written());
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, io.err.written(), .{});
    defer parsed.deinit();
    const diagnostic = parsed.value.object.get("error").?.object;
    try testing.expectEqualStrings("unknown_flag", diagnostic.get("code").?.string);
    try testing.expectEqualStrings("Unknown flag", diagnostic.get("message").?.string);
    try testing.expectEqualStrings("--mystery", diagnostic.get("argument").?.string);
    try testing.expectEqualStrings("jarvinn ops ci azdo timeline", diagnostic.get("command").?.string);
    try testing.expectEqual(null, diagnostic.get("cause"));
    try testing.expectEqual(null, std.mem.find(u8, io.err.written(), "secret"));

    try testing.expectEqual(.usage, try io.invoke(TestRoot, &.{ "ops", "typo", "--format=json" }));
    try expectContains(io.err.written(), "\"code\":\"unknown_command\"");
    try expectContains(io.err.written(), "\"argument\":\"typo\"");
    try testing.expectEqual(.usage, try io.invoke(TestRoot, &.{ "ops", "ci", "azdo", "timeline", "--format=text", "-q" }));
    try testing.expectEqualStrings("jarvinn ops ci azdo timeline: Required flag is missing: '--build-id'\n", io.err.written());
    try testing.expectEqual(.usage, try io.invoke(TestOtherCommand, &.{"--version"}));
    try expectContains(io.err.written(), "No version is declared");
    try testing.expectEqual(.failed, try io.invoke(TestRoot, &.{ "ops", "ci", "azdo", "timeline", "-b", "0", "--format=json" }));
    try expectContains(io.err.written(), "\"code\":\"command_failed\"");
    try expectContains(io.err.written(), "\"cause\":\"NoBuild\"");
}

test "typed context reaches the selected handler" {
    const Count = struct {
        pub const name = "count";
        pub fn run(call: ContextInvocation(EmptyOpts, *usize)) void {
            call.context.* += call.positionals.len;
        }
    };
    const Root = struct {
        pub const name = "app";
        pub const subcommands = .{Count};
    };
    var writer: Writer = .failing;
    var count: usize = 0;
    const status = try dispatchWithContext(Root, testing.allocator, &.{ "count", "one", "two" }, .{ .out = &writer, .err = &writer }, &count);
    try testing.expectEqual(.ok, status);
    try testing.expectEqual(2, count);
}

test "writer failures propagate from help, schema and diagnostic emission" {
    var writer: Writer = .failing;
    try testing.expectError(error.WriteFailed, renderHelp(TestTimeline, &writer));
    try testing.expectError(error.WriteFailed, writeToolSchema(TestTimeline, &writer));
    try testing.expectError(error.WriteFailed, dispatch(TestRoot, testing.allocator, &.{"--bad"}, .{ .out = &writer, .err = &writer }));
    try testing.expectError(error.WriteFailed, dispatch(TestOtherCommand, testing.allocator, &.{"word"}, .{ .out = &writer, .err = &writer }));
}
