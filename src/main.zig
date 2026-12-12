const std = @import("std");
const builtin = @import("builtin");
const app = @import("app");
const term = @import("term");
const cli = app.cli;
const Io = std.Io;
const Dir = Io.Dir;
const path = std.fs.path;
const Allocator = std.mem.Allocator;
const Arena = std.heap.ArenaAllocator;
const String = []const u8;
const Strings = []const String;
const Json = std.json.Value;
const eql = std.mem.eql;
const assert = std.debug.assert;
const private_dir: Io.File.Permissions = if (@hasDecl(Io.File.Permissions, "fromMode")) .fromMode(0o700) else .default_dir;
const private_file: Io.File.Permissions = if (@hasDecl(Io.File.Permissions, "fromMode")) .fromMode(0o600) else .default_file;

const Context = struct {
    io: Io,
    env: *const std.process.Environ.Map,
    cwd_override: ?String = null,
    failed: ?*bool = null,
};

pub fn main(init: std.process.Init) !u8 {
    var out_buf: [8192]u8 = undefined;
    var err_buf: [4096]u8 = undefined;
    var out = Io.File.stdout().writer(init.io, &out_buf);
    var err = Io.File.stderr().writer(init.io, &err_buf);
    var it = try init.minimal.args.iterateAllocator(init.gpa);
    defer it.deinit();
    _ = it.next();
    var args: std.ArrayList(String) = .empty;
    defer args.deinit(init.gpa);
    while (it.next()) |arg| try args.append(init.gpa, arg);
    const result = dispatch(init.gpa, args.items, .{ .out = &out.interface, .err = &err.interface }, .{ .io = init.io, .env = init.environ_map });
    try out.interface.flush();
    try err.interface.flush();
    return @backingInt(try result);
}

fn dispatch(a: Allocator, args: Strings, streams: cli.Streams, context: Context) cli.DispatchError!cli.Exit {
    @setEvalBranchQuota(1_000_000);
    var failed = false;
    var runtime = context;
    runtime.failed = &failed;
    const result = try cli.dispatchWithContext(Root, a, args, streams, runtime);
    return if (failed and result == .ok) .failed else result;
}

fn MergedMeta(comptime L: type, comptime R: type) type {
    const left = @typeInfo(L).@"struct";
    const right = @typeInfo(R).@"struct";
    return @Struct(.auto, null, left.field_names ++ right.field_names, left.field_types ++ right.field_types, left.field_attrs ++ right.field_attrs);
}

fn mergeMeta(comptime left: anytype, comptime right: anytype) MergedMeta(@TypeOf(left), @TypeOf(right)) {
    var result: MergedMeta(@TypeOf(left), @TypeOf(right)) = undefined;
    inline for (@typeInfo(@TypeOf(left)).@"struct".field_names) |field| @field(result, field) = @field(left, field);
    inline for (@typeInfo(@TypeOf(right)).@"struct".field_names) |field| @field(result, field) = @field(right, field);
    return result;
}

fn Group(comptime label: String, comptime doc: String, comptime children: anytype) type {
    return struct {
        pub const name = label;
        pub const description = doc;
        pub const subcommands = children;
    };
}

fn Leaf(comptime label: String, comptime doc: String, comptime Options: type, comptime usage: String, comptime max_args: usize, comptime handler: anytype) type {
    const Invoke = struct {
        fn run(call: cli.ContextInvocation(Options, Context)) !void {
            if (call.positionals.len > max_args) return error.TooManyArguments;
            var arena = Arena.init(call.allocator);
            defer arena.deinit();
            var s: Session = .{
                .gpa = call.allocator,
                .arena = &arena,
                .a = arena.allocator(),
                .context = call.context,
                .io = call.context.io,
                .global = call.global,
                .streams = call.streams,
                .args = call.positionals,
            };
            try handler(&s, call.opts);
        }
    };
    return if (usage.len == 0) struct {
        pub const name = label;
        pub const description = doc;
        pub const Opts = Options;
        pub const run = Invoke.run;
    } else struct {
        pub const name = label;
        pub const description = doc;
        pub const Opts = Options;
        pub const positionals = usage;
        pub const run = Invoke.run;
    };
}

const Session = struct {
    gpa: Allocator,
    arena: *Arena,
    a: Allocator,
    context: Context,
    io: Io,
    global: cli.GlobalFlags,
    streams: cli.Streams,
    args: Strings,

    fn env(s: *const Session, name: String) ?String {
        return present(s.context.env.get(name));
    }

    fn cwd(s: *const Session) !String {
        return s.context.cwd_override orelse try std.process.currentPathAlloc(s.io, s.a);
    }

    fn absolute(s: *const Session, value: String) !String {
        return if (path.isAbsolute(value)) value else try path.join(s.a, &.{ try s.cwd(), value });
    }

    fn home(s: *const Session) !String {
        const value = s.env("HOME") orelse s.env("USERPROFILE") orelse return error.HomeNotConfigured;
        if (!path.isAbsolute(value)) return error.InvalidHome;
        return value;
    }

    fn workspace(s: *const Session) !?app.config.WorkspaceSelection {
        const dir = try Dir.openDirAbsolute(s.io, try s.home(), .{});
        defer dir.close(s.io);
        const store: app.config.Store = .{ .io = s.io, .home = dir };
        const explicit = present(s.global.workspace_id);
        const from_env = s.env(app.config.workspace_environment_variable);
        const where = if (explicit == null and from_env == null) try s.cwd() else null;
        return store.resolveWorkspace(s.arena, explicit, from_env, where);
    }

    fn needWorkspace(s: *const Session) !app.config.WorkspaceMeta {
        return if (try s.workspace()) |sel| sel.workspace else error.NoWorkspace;
    }

    fn dataDir(s: *const Session, id: String) !String {
        return path.join(s.a, &.{ try s.home(), ".jarvinn", id });
    }

    fn openWorkspaceDb(s: *const Session, ws: app.config.WorkspaceMeta) !app.sqlite.Db {
        const parent = try s.dataDir(ws.id);
        _ = try Dir.cwd().createDirPathStatus(s.io, parent, private_dir);
        return openDb(try path.joinZ(s.a, &.{ parent, "jarvinn.sqlite3" }));
    }

    fn repo(s: *const Session, name: ?String) !app.config.RepoEntry {
        return s.selectRepo(try s.workspace(), name);
    }

    fn selectRepo(s: *const Session, selected: ?app.config.WorkspaceSelection, name: ?String) !app.config.RepoEntry {
        if (selected) |sel| {
            const ws = sel.workspace;
            if (present(name)) |wanted| {
                for (ws.repos) |item| if (eql(u8, item.name, wanted)) return item;
                return error.RepositoryNotFound;
            }
            const where = try s.cwd();
            var match: ?app.config.RepoEntry = null;
            for (ws.repos) |item| {
                if (containsPath(item.path, where) and (match == null or item.path.len > match.?.path.len)) match = item;
            }
            if (match) |item| return item;
            if (ws.repos.len == 1) return ws.repos[0];
            if (ws.repos.len != 0) return error.AmbiguousRepository;
            if (ws.root_dir.len != 0) return .{ .name = path.basename(ws.root_dir), .path = ws.root_dir };
        }
        if (present(name) != null) return error.NoWorkspace;
        const where = try s.cwd();
        const process = s.gitProcess();
        const dir = process.runner().findRepoRoot(s.a, where) catch |err| switch (err) {
            error.CommandFailed, error.FileNotFound => where,
            else => return err,
        };
        return .{ .name = path.basename(dir), .path = dir };
    }

    fn gitProcess(s: *const Session) app.git.ProcessRunner {
        return .{ .io = s.io, .environ_map = s.context.env };
    }

    fn json(s: *const Session, value: anytype) !void {
        try writeJson(s.streams.out, value, .{});
    }

    fn data(s: *const Session, value: anytype) !void {
        if (s.global.format == .json) return s.json(value);
        try writeJson(s.streams.out, value, .{ .whitespace = .indent_2 });
    }

    fn message(s: *const Session, value: anytype, comptime fmt: String, args: anytype) !void {
        if (s.global.format == .json) return s.json(value);
        if (!s.global.quiet) try s.streams.out.print(fmt ++ "\n", args);
    }

    fn rendered(s: *const Session, value: anytype, comptime asText: anytype) !void {
        if (s.global.format == .json) return s.json(value);
        try s.streams.out.writeAll(try asText(s.a, value));
    }

    fn failure(s: *const Session, detail: anytype) !void {
        s.context.failed.?.* = true;
        try writeJson(s.streams.err, .{ .@"error" = detail }, .{ .whitespace = if (s.global.format == .json) .minified else .indent_2 });
    }

    fn arg(s: *const Session, flag: ?String, index: usize) ?String {
        return present(flag) orelse if (index < s.args.len) present(s.args[index]) else null;
    }

    fn needArg(s: *const Session, flag: ?String, index: usize) !String {
        return s.arg(flag, index) orelse error.MissingArgument;
    }
};

fn present(value: ?String) ?String {
    const v = value orelse return null;
    return if (v.len == 0) null else v;
}

fn containsPath(parent: String, child: String) bool {
    if (eql(u8, parent, child)) return true;
    if (parent.len == 0 or child.len <= parent.len or !std.mem.startsWith(u8, child, parent)) return false;
    return parent[parent.len - 1] == path.sep or child[parent.len] == path.sep;
}

fn writeJson(writer: *Io.Writer, value: anytype, options: std.json.Stringify.Options) !void {
    try std.json.Stringify.value(value, options, writer);
    try writer.writeByte('\n');
}

fn jsonField(value: Json, name: String) ?Json {
    return if (value == .object) value.object.get(name) else null;
}

fn openDb(filename: [:0]const u8) !app.sqlite.Db {
    var db = try app.sqlite.Db.open(filename);
    errdefer db.close();
    try db.initSchema();
    return db;
}

fn readInput(s: *const Session, source: String, limit: usize) ![]u8 {
    const stdin = eql(u8, source, "-");
    const file = if (stdin) Io.File.stdin() else try Dir.cwd().openFile(s.io, try s.absolute(source), .{});
    defer if (!stdin) file.close(s.io);
    const bytes = try s.a.alloc(u8, limit + 1);
    errdefer std.crypto.secureZero(u8, bytes);
    var buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    var reader = file.readerStreaming(s.io, &buf);
    const n = reader.interface.readSliceShort(bytes) catch |err| return reader.err orelse err;
    if (n > limit) return error.InputTooLarge;
    return bytes[0..n];
}

fn runChild(s: *const Session, argv: Strings, cwd: ?String) !void {
    var child = try std.process.spawn(s.io, .{
        .argv = argv,
        .cwd = if (cwd) |dir| .{ .path = dir } else .inherit,
        .environ_map = s.context.env,
    });
    defer child.kill(s.io);
    if (!(try child.wait(s.io)).success()) return error.ProcessFailed;
}

const InitOpts = struct {
    name: ?String,
    id: ?String,
    root: ?String,
    provider: ?app.providers.ProviderKind,
    pub const meta = .{
        .name = .{ .doc = "Workspace display name (defaults to the root directory name)." },
        .id = .{ .doc = "Registration ID; generated if omitted." },
        .root = .{ .doc = "Existing workspace directory; defaults to the current directory." },
        .provider = .{ .doc = "Ticket and pull request provider." },
    };
};

fn initWorkspace(s: *Session, o: InitOpts) !void {
    const root = if (s.arg(o.root, 1)) |dir| try s.absolute(dir) else try s.cwd();
    const home = try Dir.openDirAbsolute(s.io, try s.home(), .{});
    defer home.close(s.io);
    const store: app.config.Store = .{ .io = s.io, .home = home };
    const ws = try store.initWorkspace(s.arena, .{
        .id = o.id orelse s.global.workspace_id orelse "",
        .name = s.arg(o.name, 0) orelse path.basename(root),
        .provider = if (o.provider) |kind| @tagName(kind) else "",
        .org_url = s.global.org orelse "",
        .project = s.global.project orelse "",
        .root_dir = root,
    });
    try s.message(ws, "Initialized workspace {s} ({s}) at {s}", .{ ws.name, ws.id, ws.root_dir });
}

fn workspaceList(s: *Session, _: cli.EmptyOpts) !void {
    const home = try Dir.openDirAbsolute(s.io, try s.home(), .{});
    defer home.close(s.io);
    const store: app.config.Store = .{ .io = s.io, .home = home };
    const items = try store.listWorkspaces(s.arena);
    if (s.global.format == .json) return s.json(items);
    if (items.len == 0 and !s.global.quiet) try s.streams.out.writeAll("No registered workspaces.\n");
    for (items) |ws| try s.streams.out.print("{s}\t{s}\t{s}\n", .{ ws.id, ws.name, ws.root_dir });
}

const MoveOpts = struct {
    root: ?String,
    pub const meta = .{ .root = .{ .doc = "New existing workspace directory." } };
};

fn workspaceMove(s: *Session, o: MoveOpts) !void {
    const root = if (s.arg(o.root, 0)) |dir| try s.absolute(dir) else try s.cwd();
    const ws = try s.needWorkspace();
    const home = try Dir.openDirAbsolute(s.io, try s.home(), .{});
    defer home.close(s.io);
    const store: app.config.Store = .{ .io = s.io, .home = home };
    try store.moveWorkspace(ws.id, root);
    try s.message(.{ .id = ws.id, .root_dir = root }, "Moved workspace {s} to {s}", .{ ws.id, root });
}

fn reposList(s: *Session, _: cli.EmptyOpts) !void {
    const ws = try s.needWorkspace();
    if (s.global.format == .json) return s.json(ws.repos);
    if (ws.repos.len == 0 and !s.global.quiet) try s.streams.out.writeAll("No registered repositories.\n");
    for (ws.repos) |repo| try s.streams.out.print("{s}\t{s}\t{s}\n", .{ repo.name, repo.path, repo.default_branch });
}

const RepoAddOpts = struct {
    name: ?String,
    path: ?String,
    language: String = "",
    default_branch: String = "",
    pub const meta = .{
        .name = .{ .doc = "Repository name (defaults to the directory name)." },
        .path = .{ .doc = "Existing repository directory; defaults to the current directory." },
        .language = .{ .doc = "Primary language hint." },
        .default_branch = .{ .doc = "Default target branch for pull requests." },
    };
};
const NameOpts = struct {
    name: ?String,
    pub const meta = .{ .name = .{ .doc = "Name of the registered item." } };
};

fn reposAdd(s: *Session, o: RepoAddOpts) !void {
    const root = if (s.arg(o.path, 1)) |dir| try s.absolute(dir) else try s.cwd();
    const ws = try s.needWorkspace();
    const home = try Dir.openDirAbsolute(s.io, try s.home(), .{});
    defer home.close(s.io);
    const store: app.config.Store = .{ .io = s.io, .home = home };
    const entry: app.config.RepoEntry = .{
        .name = s.arg(o.name, 0) orelse path.basename(root),
        .path = root,
        .language = o.language,
        .default_branch = o.default_branch,
    };
    try store.addRepo(ws.id, entry);
    try s.message(entry, "Registered repository {s} at {s}", .{ entry.name, entry.path });
}

fn reposRemove(s: *Session, o: NameOpts) !void {
    const name = try s.needArg(o.name, 0);
    const ws = try s.needWorkspace();
    const home = try Dir.openDirAbsolute(s.io, try s.home(), .{});
    defer home.close(s.io);
    const store: app.config.Store = .{ .io = s.io, .home = home };
    try store.removeRepo(ws.id, name);
    try s.message(.{ .removed = name }, "Removed repository {s}", .{name});
}

const ConfigOpts = struct {
    key: ?String,
    directory: ?String,
    pub const meta = .{
        .key = .{ .doc = "Show one flattened key (or all terminology keys when omitted)." },
        .directory = .{ .doc = "Directory from which to locate .jarvinnrc." },
    };
};

const base_terms = [_]app.config.ConfigEntry{
    .{ .key = "terminology.import.short_label", .value = "import" },
    .{ .key = "terminology.import.description", .value = "Module dependency" },
    .{ .key = "terminology.import.verb", .value = "imports" },
    .{ .key = "terminology.call.short_label", .value = "call" },
    .{ .key = "terminology.call.description", .value = "Function invocation" },
    .{ .key = "terminology.call.verb", .value = "calls" },
    .{ .key = "terminology.inheritance.short_label", .value = "inheritance" },
    .{ .key = "terminology.inheritance.description", .value = "Type inheritance" },
    .{ .key = "terminology.inheritance.verb", .value = "extends" },
};

fn configShow(s: *Session, o: ConfigOpts) !void {
    const dir = if (present(o.directory)) |value| try s.absolute(value) else try s.cwd();
    var resolver = app.config.ConfigResolver.init(s.arena);
    try resolver.addLayer(.default, &base_terms);
    const detected = try detectFramework(s, dir);
    if (detected) |framework| try resolver.addLayer(.framework, switch (framework) {
        .flutter => &.{.{ .key = "terminology.inheritance.description", .value = "Widget or Dart type inheritance" }},
        .zig => &.{.{ .key = "terminology.import.description", .value = "Zig package or source-file import" }},
    });
    _ = try resolver.loadDotfile(s.io, dir);
    const key = s.arg(o.key, 0);
    const entries = if (key != null and !eql(u8, key.?, "terminology")) &[_]app.config.ResolvedEntry{
        .{ .key = key.?, .resolved = resolver.resolve(key.?) },
    } else try resolver.all();
    if (s.global.format == .json) return s.json(.{ .framework = detected, .entries = entries });
    for (entries) |entry| try s.streams.out.print("{s} = {s} {s}\n", .{ entry.key, entry.resolved.value, entry.resolved.source.annotation() });
}

const Framework = enum { flutter, zig };
fn detectFramework(s: *const Session, dir: String) !?Framework {
    var here = dir;
    while (true) {
        const manifest = Dir.cwd().readFileAlloc(s.io, try path.join(s.a, &.{ here, "pubspec.yaml" }), s.a, .limited(256 * 1024)) catch |err| switch (err) {
            error.FileNotFound, error.StreamTooLong => null,
            else => |e| return e,
        };
        if (manifest) |bytes| if (std.mem.find(u8, bytes, "sdk: flutter") != null) return .flutter;
        if (try isFile(s.io, try path.join(s.a, &.{ here, "build.zig" }))) return .zig;
        here = path.dirname(here) orelse return null;
    }
}

fn isFile(io: Io, filename: String) !bool {
    const stat = Dir.cwd().statFile(io, filename, .{}) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => |e| return e,
    };
    return stat.kind == .file;
}

const AuthBackend = enum { auto, keychain, env };
const Stores = struct {
    env: app.cred.EnvStore,
    keychain: app.cred.KeychainStore = .{},

    fn init(a: Allocator) Stores {
        return .{ .env = .init(a) };
    }

    fn store(self: *Stores, backend: AuthBackend) !app.cred.CredentialStore {
        return switch (backend) {
            .env => self.env.asStore(),
            .keychain => if (builtin.os.tag == .macos) self.keychain.asStore() else error.UnsupportedPlatform,
            .auto => unreachable,
        };
    }

    fn get(self: *Stores, a: Allocator, backend: AuthBackend, account: String) !app.cred.SecretString {
        if (backend != .auto) return (try self.store(backend)).get(a, account);
        return self.env.asStore().get(a, account) catch |err| switch (err) {
            error.NotFound, error.UnsupportedPlatform => if (builtin.os.tag == .macos) self.keychain.asStore().get(a, account) else error.NotFound,
            else => err,
        };
    }
};

const AuthListOpts = struct {
    backend: AuthBackend = .auto,
    pub const meta = .{ .backend = .{ .doc = "List Keychain, inherited environment or both." } };
};
const AuthSetOpts = struct {
    account: ?String,
    input: String = "-",
    pub const meta = .{
        .account = .{ .doc = "Credential account to store in Keychain." },
        .input = .{ .doc = "Read the secret from this file, or '-' for stdin; never pass it in argv." },
    };
};
const AccountOpts = struct {
    account: ?String,
    pub const meta = .{ .account = .{ .doc = "Credential account in Keychain." } };
};
const AuthCheckOpts = struct {
    account: ?String,
    origin: String,
    url: String,
    backend: AuthBackend = .auto,
    pub const meta = .{
        .account = .{ .doc = "Credential account to check." },
        .origin = .{ .doc = "Trusted origin to which this credential may be sent." },
        .url = .{ .doc = "Request URL to validate; no request is sent." },
        .backend = .{ .doc = "Credential store to consult." },
    };
};

const AccountStatus = struct { account: String, backend: AuthBackend, value: String = app.cred.redaction_marker };

fn authList(s: *Session, o: AuthListOpts) !void {
    var stores = Stores.init(s.gpa);
    var result: std.ArrayList(AccountStatus) = .empty;
    for ([_]AuthBackend{ .keychain, .env }) |backend| {
        if (o.backend != .auto and o.backend != backend) continue;
        const store = stores.store(backend) catch |err| switch (err) {
            error.UnsupportedPlatform => if (o.backend == .auto) continue else return err,
        };
        const accounts = store.listAccounts(s.a) catch |err| switch (err) {
            error.UnsupportedPlatform => if (o.backend == .auto) continue else return err,
            else => return err,
        };
        for (accounts) |account| try result.append(s.a, .{ .account = account, .backend = backend });
    }
    if (s.global.format == .json) return s.json(result.items);
    if (result.items.len == 0 and !s.global.quiet) try s.streams.out.writeAll("No credentials configured.\n");
    for (result.items) |account| try s.streams.out.print("{s}\t{s}\t{s}\n", .{ account.account, @tagName(account.backend), account.value });
}

fn authSet(s: *Session, o: AuthSetOpts) !void {
    const account = try s.needArg(o.account, 0);
    var stores = Stores.init(s.gpa);
    const store = try stores.store(.keychain);
    if (eql(u8, o.input, "-") and try Io.File.stdin().isTty(s.io)) return error.SecretInputMustBePipedOrFile;
    const bytes = try readInput(s, o.input, 64 * 1024);
    defer std.crypto.secureZero(u8, bytes);
    try store.set(account, std.mem.trimEnd(u8, bytes, "\r\n"));
    try s.message(.{ .account = account, .stored = true }, "Stored credential {s} in Keychain", .{account});
}

fn authRemove(s: *Session, o: AccountOpts) !void {
    const account = try s.needArg(o.account, 0);
    var stores = Stores.init(s.gpa);
    try (try stores.store(.keychain)).delete(account);
    try s.message(.{ .account = account, .removed = true }, "Removed credential {s} from Keychain", .{account});
}

fn authCheck(s: *Session, o: AuthCheckOpts) !void {
    try app.cred.validateCredentialOrigin(o.origin, o.url);
    const account = try s.needArg(o.account, 0);
    var stores = Stores.init(s.gpa);
    var token = try stores.get(s.gpa, o.backend, account);
    defer token.deinit();
    const masked = try app.cred.maskToken(s.a, token.reveal());
    try s.message(.{ .account = account, .origin_valid = true, .credential = masked }, "Credential {s}: {s} (origin matches)", .{ account, masked });
}

const CodeIndexOpts = struct {
    repo: ?String,
    full: bool = false,
    no_daemon: bool = false,
    pub const meta = .{
        .repo = .{ .doc = "Repository name; inferred if unambiguous." },
        .full = .{ .doc = "Rebuild all index data instead of updating incrementally." },
        .no_daemon = .{ .doc = "Index locally even if a daemon endpoint is configured." },
    };
};
const SearchOpts = struct {
    repo: ?String,
    query: ?String,
    no_daemon: bool = false,
    no_db: bool = false,
    exact: bool = false,
    path_filter: String = "",
    file_pattern: String = "",
    type: String = "",
    limit: usize = 30,
    pub const meta = .{
        .repo = .{ .doc = "Repository name." },
        .query = .{ .doc = "Literal search term." },
        .no_daemon = .{ .doc = "Run the query in this process." },
        .no_db = .{ .doc = "Search the worktree without using the index." },
        .exact = .{ .doc = "Match identifier boundaries." },
        .path_filter = .{ .doc = "Restrict matches to paths containing this text." },
        .file_pattern = .{ .doc = "Restrict matches to this filename pattern." },
        .type = .{ .doc = "Restrict matches to a file type (for example zig or cpp)." },
        .limit = .{ .doc = "Maximum number of matching files." },
    };
};
const ReadOpts = struct {
    repo: ?String,
    path: ?String,
    lines: ?String,
    full: bool = false,
    no_daemon: bool = false,
    pub const meta = .{
        .repo = .{ .doc = "Repository name." },
        .path = .{ .doc = "File path relative to the repository." },
        .lines = .{ .doc = "One line or an inclusive range, such as 10-25." },
        .full = .{ .doc = "Read the full file instead of capping the default range." },
        .no_daemon = .{ .doc = "Read directly from the local repository." },
    };
};
const FindOpts = struct {
    repo: ?String,
    pattern: ?String,
    limit: usize = 30,
    no_db: bool = false,
    no_daemon: bool = false,
    pub const meta = .{
        .repo = .{ .doc = "Repository name." },
        .pattern = .{ .doc = "Filename or glob to match." },
        .limit = .{ .doc = "Maximum number of matching paths." },
        .no_db = .{ .doc = "Scan the local worktree, bypassing both index and daemon." },
        .no_daemon = .{ .doc = "Run the query in this process." },
    };
};
const CallerOpts = struct {
    repo: ?String,
    symbol: ?String,
    limit: usize = 30,
    no_daemon: bool = false,
    pub const meta = .{
        .repo = .{ .doc = "Repository name." },
        .symbol = .{ .doc = "Indexed symbol whose callers should be returned." },
        .limit = .{ .doc = "Maximum number of callers." },
        .no_daemon = .{ .doc = "Query the local index." },
    };
};
const ImportOpts = struct {
    repo: ?String,
    path: ?String,
    no_daemon: bool = false,
    pub const meta = .{
        .repo = .{ .doc = "Repository name." },
        .path = .{ .doc = "Indexed path relative to the repository." },
        .no_daemon = .{ .doc = "Query the local index." },
    };
};

const RepoIndex = struct {
    root: String,
    segments: String,
    filename: [:0]const u8,

    fn locate(s: *const Session, repo: app.config.RepoEntry) !RepoIndex {
        const dir = try Dir.openDirAbsolute(s.io, repo.path, .{});
        defer dir.close(s.io);
        var root_buf: [Dir.max_path_bytes]u8 = undefined;
        const root = try s.a.dupe(u8, root_buf[0..try dir.realPath(s.io, &root_buf)]);
        const segments = try path.join(s.a, &.{ root, ".codeidx" });
        // Match daemon.Backend's persistent repository layout so indexing and
        // subsequent queries can switch process boundaries without a rebuild.
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(root, &digest, .{});
        const filename = try path.joinZ(s.a, &.{ segments, "repo-" ++ std.fmt.bytesToHex(digest, .lower) ++ ".sqlite3" });
        return .{ .root = root, .segments = segments, .filename = filename };
    }

    fn existing(self: RepoIndex, s: *const Session) !?app.sqlite.Db {
        if (!try isFile(s.io, self.filename)) return null;
        return try openDb(self.filename);
    }
};

fn codeFormat(s: *const Session) app.codequery.Format {
    return if (s.global.format == .json) .json else .text;
}

fn writeQuery(s: *const Session, result: anytype) !void {
    const format = codeFormat(s);
    try result.write(s.streams.out, format);
    if (format == .json) try s.streams.out.writeByte('\n');
}

fn codeIndex(s: *Session, o: CodeIndexOpts) !void {
    const name = s.arg(o.repo, 0);
    if (try daemonClient(s, o.no_daemon)) |client| return remote(s, client, .refresh, .{ .repo = name, .full = o.full });
    const location = try RepoIndex.locate(s, try s.repo(name));
    _ = try Dir.cwd().createDirPathStatus(s.io, location.segments, private_dir);
    var db = try openDb(location.filename);
    defer db.close();
    const git = s.gitProcess();
    const stats = try app.codeidx.indexRepo(s.gpa, s.io, &db, location.segments, location.root, .{ .full = o.full, .git_runner = git.runner() });
    try indexOutput(s, stats);
}

fn indexOutput(s: *const Session, stats: app.codeidx.IndexStats) !void {
    try s.message(stats, "Indexed {d}/{d} files ({d} skipped, {d} deleted; {d} chunks)", .{
        stats.indexed_files, stats.total_files, stats.skipped_files, stats.deleted_files, stats.chunks_written,
    });
}

fn codeSearch(s: *Session, o: SearchOpts) !void {
    const query = try s.needArg(o.query, 0);
    if (try daemonClient(s, o.no_daemon)) |client| return remote(s, client, .search, .{
        .repo = o.repo,
        .query = query,
        .no_db = o.no_db,
        .exact = o.exact,
        .path_filter = o.path_filter,
        .file_pattern = o.file_pattern,
        .file_type = o.type,
        .limit = o.limit,
    });
    const location = try RepoIndex.locate(s, try s.repo(o.repo));
    var db = if (o.no_db) null else try location.existing(s);
    defer if (db) |*conn| conn.close();
    const git = s.gitProcess();
    var result = try app.codequery.search(s.gpa, s.io, .{
        .repo_path = location.root,
        .seg_dir = location.segments,
        .db = if (db) |*conn| conn else null,
        .git_runner = git.runner(),
    }, .{
        .query = query,
        .no_db = o.no_db,
        .exact = o.exact,
        .path_filter = o.path_filter,
        .file_pattern = o.file_pattern,
        .file_type = o.type,
        .limit = o.limit,
    });
    defer result.deinit();
    try writeQuery(s, result);
}

fn codeRead(s: *Session, o: ReadOpts) !void {
    const file = try s.needArg(o.path, 0);
    if (try daemonClient(s, o.no_daemon)) |client| return remote(s, client, .read_file, .{ .repo = o.repo, .path = file, .lines = o.lines, .full = o.full });
    const repo = try s.repo(o.repo);
    var result = try app.codequery.readFile(s.gpa, s.io, repo.path, file, .{ .lines = o.lines, .full = o.full });
    defer result.deinit();
    try writeQuery(s, result);
}

fn codeFind(s: *Session, o: FindOpts) !void {
    const pattern = try s.needArg(o.pattern, 0);
    if (try daemonClient(s, o.no_daemon or o.no_db)) |client| return remote(s, client, .find_file, .{ .repo = o.repo, .pattern = pattern, .limit = o.limit });
    const location = try RepoIndex.locate(s, try s.repo(o.repo));
    var db = if (o.no_db) null else try location.existing(s);
    defer if (db) |*conn| conn.close();
    const git = s.gitProcess();
    var result = try app.codequery.findFilesWithContext(s.gpa, s.io, .{
        .repo_path = location.root,
        .seg_dir = location.segments,
        .db = if (db) |*conn| conn else null,
        .git_runner = git.runner(),
    }, pattern, o.limit);
    defer result.deinit();
    try writeQuery(s, result);
}

fn codeCallers(s: *Session, o: CallerOpts) !void {
    const symbol = try s.needArg(o.symbol, 0);
    if (try daemonClient(s, o.no_daemon)) |client| return remote(s, client, .callers, .{ .repo = o.repo, .symbol = symbol, .limit = o.limit });
    const location = try RepoIndex.locate(s, try s.repo(o.repo));
    var db = (try location.existing(s)) orelse return error.RepositoryNotIndexed;
    defer db.close();
    var result = try app.codequery.findCallers(s.gpa, &db, symbol, o.limit);
    defer result.deinit();
    try writeQuery(s, result);
}

fn codeImports(s: *Session, o: ImportOpts) !void {
    const file = try s.needArg(o.path, 0);
    if (try daemonClient(s, o.no_daemon)) |client| return remote(s, client, .imports, .{ .repo = o.repo, .path = file });
    const location = try RepoIndex.locate(s, try s.repo(o.repo));
    var db = (try location.existing(s)) orelse return error.RepositoryNotIndexed;
    defer db.close();
    var result = try app.codequery.findImportsInRepo(s.gpa, &db, location.root, file);
    defer result.deinit();
    try writeQuery(s, result);
}

const daemon_default_port: u16 = 7890;
const Rpc = enum { status, refresh, load_repo, unload_repo, logs, stop, search, read_file, find_file, callers, imports };

fn daemonAddress(s: *const Session) ?String {
    return present(s.global.daemon_host) orelse s.env("JARVINN_DAEMON_HOST") orelse s.env("JARVINN_TCP_ADDR");
}

fn daemonKey(s: *const Session) ?String {
    return s.global.daemon_key orelse s.env("JARVINN_DAEMON_KEY") orelse s.env("JARVINN_TCP_TOKEN");
}

fn daemonPort(addr: String) !u16 {
    if (eql(u8, addr, "localhost") or eql(u8, addr, "127.0.0.1")) return daemon_default_port;
    const port_text = if (std.mem.findScalar(u8, addr, ':')) |colon| p: {
        const host = addr[0..colon];
        if (host.len != 0 and !eql(u8, host, "localhost") and !eql(u8, host, "127.0.0.1")) return error.DaemonRequiresLoopback;
        break :p addr[colon + 1 ..];
    } else addr;
    if (port_text.len == 0) return error.InvalidDaemonPort;
    for (port_text) |c| if (!std.ascii.isDigit(c)) return error.InvalidDaemonPort;
    return std.fmt.parseInt(u16, port_text, 10) catch error.InvalidDaemonPort;
}

fn daemonClient(s: *const Session, disabled: bool) !?app.daemon.Client {
    if (disabled) return null;
    const addr = daemonAddress(s) orelse return null;
    const port = try daemonPort(addr);
    if (port == 0) return error.InvalidDaemonPort;
    return app.daemon.Client.init(port, daemonKey(s));
}

fn defaultDaemon(s: *const Session) !app.daemon.Client {
    return (try daemonClient(s, false)) orelse app.daemon.Client.init(daemon_default_port, daemonKey(s));
}

fn rpcResult(reply: Json) !Json {
    if (jsonField(reply, "error")) |rpc_error| {
        const code = jsonField(rpc_error, "code") orelse return error.InvalidDaemonResponse;
        if (code != .integer) return error.InvalidDaemonResponse;
        return switch (code.integer) {
            -32001 => error.DaemonAuthenticationRequired,
            -32002 => error.DaemonResponseTooLarge,
            -32003 => error.RepositoryNotLoaded,
            -32004 => error.RepositoryAlreadyLoaded,
            -32005 => error.TooManyRepositories,
            -32006 => error.DaemonStopping,
            -32602 => error.InvalidDaemonParameters,
            else => error.DaemonRequestFailed,
        };
    }
    return jsonField(reply, "result") orelse error.InvalidDaemonResponse;
}

fn decode(s: *const Session, comptime T: type, value: Json) !T {
    return std.json.parseFromValueLeaky(T, s.a, value, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return error.InvalidDaemonResponse,
    };
}

fn remote(s: *Session, client: app.daemon.Client, comptime method: Rpc, params: anytype) !void {
    comptime {
        const info = @typeInfo(@TypeOf(params));
        if (info == .@"struct" and info.@"struct".is_tuple) {
            @compileError("JSON-RPC params must be a named struct or null, not a tuple");
        }
    }
    const reply = try client.call(s.gpa, s.io, @tagName(method), params);
    defer reply.deinit();
    const value = try rpcResult(reply.value);
    if (s.global.format == .json) return s.json(value);
    const q = app.codequery;
    switch (method) {
        .refresh => try indexOutput(s, try decode(s, app.codeidx.IndexStats, value)),
        .search => {
            const wire = try decode(s, struct { file_groups: []const q.FileGroup }, value);
            for (wire.file_groups) |group| if (group.lines.len != group.line_texts.len) return error.InvalidDaemonResponse;
            try writeQuery(s, q.SearchResult{ .arena = .init(s.gpa), .file_groups = wire.file_groups });
        },
        .read_file => {
            const wire = try decode(s, struct { path: String, lines: Strings, start_line: usize, end_line: usize, total_lines: usize, truncated: bool }, value);
            if (wire.end_line > wire.total_lines or wire.start_line > wire.end_line or (wire.lines.len != 0 and wire.lines.len - 1 != wire.end_line - wire.start_line)) return error.InvalidDaemonResponse;
            try writeQuery(s, q.ReadResult{
                .arena = .init(s.gpa),
                .path = wire.path,
                .lines = wire.lines,
                .start_line = wire.start_line,
                .end_line = wire.end_line,
                .total_lines = wire.total_lines,
                .truncated = wire.truncated,
            });
        },
        .find_file => {
            const wire = try decode(s, struct { files: Strings, total: usize, truncated: bool }, value);
            if (wire.files.len > wire.total) return error.InvalidDaemonResponse;
            try writeQuery(s, q.FindResult{ .arena = .init(s.gpa), .files = wire.files, .total = wire.total, .truncated = wire.truncated });
        },
        .callers => {
            const wire = try decode(s, struct { symbol: String, callers: []const q.Caller }, value);
            if (wire.symbol.len == 0) return error.InvalidDaemonResponse;
            try writeQuery(s, q.CallersResult{ .arena = .init(s.gpa), .symbol = wire.symbol, .callers = wire.callers });
        },
        .imports => {
            const wire = try decode(s, struct { path: String, imports: []const q.Import, importedBy: []const q.Import }, value);
            if (wire.path.len == 0) return error.InvalidDaemonResponse;
            try writeQuery(s, q.ImportsResult{ .arena = .init(s.gpa), .path = wire.path, .imports = wire.imports, .imported_by = wire.importedBy });
        },
        .load_repo, .unload_repo, .stop => if (!s.global.quiet) try s.data(value),
        .status, .logs => try s.data(value),
    }
}

const DaemonStartOpts = struct {
    port: ?u16,
    empty: bool = false,
    pub const meta = .{
        .port = .{ .doc = "Loopback TCP port; defaults to the configured endpoint or 7890. Zero selects an available port." },
        .empty = .{ .doc = "Do not load the current workspace's repositories on startup." },
    };
};
const DaemonLoadOpts = struct {
    repo: ?String,
    path: ?String,
    seg_dir: ?String,
    pub const meta = .{
        .repo = .{ .doc = "Name under which to load the repository." },
        .path = .{ .doc = "Repository directory; inferred from the workspace if omitted." },
        .seg_dir = .{ .doc = "Override the repository's .codeidx artifact directory." },
    };
};
const DaemonLogsOpts = struct {
    limit: usize = 128,
    pub const meta = .{ .limit = .{ .doc = "Maximum number of recent daemon requests to show." } };
};
const DaemonRefreshOpts = struct {
    repo: ?String,
    full: bool = false,
    pub const meta = .{
        .repo = .{ .doc = "Loaded repository name." },
        .full = .{ .doc = "Rebuild the repository index in full." },
    };
};

fn daemonStart(s: *Session, o: DaemonStartOpts) !void {
    const port = o.port orelse if (daemonAddress(s)) |addr| try daemonPort(addr) else daemon_default_port;
    var backend = app.daemon.Backend.init(s.gpa);
    defer backend.deinit();
    if (!o.empty) {
        if (try s.workspace()) |sel| {
            for (sel.workspace.repos) |repo| try backend.loadRepo(s.io, repo.name, repo.path, null);
            if (sel.workspace.repos.len == 0 and sel.workspace.root_dir.len != 0) {
                try backend.loadRepo(s.io, path.basename(sel.workspace.root_dir), sel.workspace.root_dir, null);
            }
        }
    }
    var server = try app.daemon.Server.listen(s.io, port, daemonKey(s));
    defer server.deinit(s.io);
    try s.message(.{ .running = true, .host = "127.0.0.1", .port = server.port() }, "Listening on 127.0.0.1:{d}", .{server.port()});
    try s.streams.out.flush();
    try server.run(s.gpa, s.io, &backend);
}

fn daemonStatus(s: *Session, _: cli.EmptyOpts) !void {
    const client = try defaultDaemon(s);
    return remote(s, client, .status, null) catch |err| switch (err) {
        error.ConnectionRefused => s.message(.{ .running = false, .port = client.port }, "Daemon is not running on port {d}", .{client.port}),
        else => err,
    };
}

fn daemonRefresh(s: *Session, o: DaemonRefreshOpts) !void {
    try remote(s, try defaultDaemon(s), .refresh, .{ .repo = s.arg(o.repo, 0), .full = o.full });
}

fn daemonLoad(s: *Session, o: DaemonLoadOpts) !void {
    const name = try s.needArg(o.repo, 0);
    const root = if (s.arg(o.path, 1)) |dir| try s.absolute(dir) else (try s.repo(name)).path;
    try remote(s, try defaultDaemon(s), .load_repo, .{ .repo = name, .repo_path = root, .seg_dir = o.seg_dir });
}

fn daemonUnload(s: *Session, o: NameOpts) !void {
    try remote(s, try defaultDaemon(s), .unload_repo, .{ .repo = try s.needArg(o.name, 0) });
}

fn daemonLogs(s: *Session, o: DaemonLogsOpts) !void {
    try remote(s, try defaultDaemon(s), .logs, .{ .limit = o.limit });
}

fn daemonStop(s: *Session, _: cli.EmptyOpts) !void {
    try remote(s, try defaultDaemon(s), .stop, null);
}

const ProviderKind = app.providers.ProviderKind;
const ProviderSettings = struct {
    kind: ProviderKind,
    origin: String,
    scope: app.providers.Scope,

    fn init(s: *const Session, workspace: ?app.config.WorkspaceMeta, kind: ?ProviderKind, repository: ?String) !ProviderSettings {
        const name = s.env("JARVINN_PROVIDER") orelse if (workspace) |ws| ws.provider else "";
        const provider = kind orelse if (name.len == 0) .azdo else std.meta.stringToEnum(ProviderKind, name) orelse return error.UnknownProvider;
        var org = present(s.global.org) orelse s.env("JARVINN_ORG") orelse if (workspace) |ws| ws.org_url else "";
        const project = present(s.global.project) orelse s.env("JARVINN_PROJECT") orelse if (workspace) |ws| ws.project else "";
        const repo = present(repository) orelse s.env("JARVINN_REPOSITORY");
        if (provider == .azdo and org.len != 0 and std.mem.find(u8, org, "://") == null) {
            for (org) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return error.InvalidOrganization;
            org = try std.fmt.allocPrint(s.a, "https://dev.azure.com/{s}", .{org});
        }
        if (org.len == 0) org = switch (provider) {
            .github => "https://api.github.com",
            .gitlab => "https://gitlab.com",
            .azdo, .jira => return error.OrganizationRequired,
        };
        _ = try app.cred.normalizeOrigin(org);
        if (std.mem.findAny(u8, org, "?#") != null) return error.InvalidOrganization;
        org = std.mem.trimEnd(u8, org, "/");
        const scope: app.providers.Scope = switch (provider) {
            .azdo => .{ .azdo = .{ .project = project, .repository = repo orelse "" } },
            .github => gh: {
                var owner = project;
                var repository_name = repo orelse "";
                if (std.mem.findScalar(u8, project, '/')) |i| {
                    owner = project[0..i];
                    repository_name = repo orelse project[i + 1 ..];
                }
                const public_root = "https://github.com";
                if (eql(u8, org, public_root) or std.mem.startsWith(u8, org, public_root ++ "/")) {
                    if (owner.len == 0 and org.len > public_root.len) owner = org[public_root.len + 1 ..];
                    org = "https://api.github.com";
                }
                break :gh .{ .github = .{ .owner = owner, .repository = repository_name } };
            },
            .gitlab => .{ .gitlab = .{ .project = repo orelse project } },
            .jira => .jira,
        };
        return .{ .kind = provider, .origin = org, .scope = scope };
    }

    fn trustedOrigin(self: ProviderSettings, s: *const Session) ?String {
        const names = providerEnv(self.kind);
        return s.env(names.binding) orelse names.origin;
    }

    fn loadSecret(self: ProviderSettings, s: *const Session, stores: *Stores) !app.cred.SecretString {
        assert(self.origin.len != 0);
        const names = providerEnv(self.kind);
        const trusted = self.trustedOrigin(s) orelse return .{};
        // Never forward a provider's usual account or environment token to a
        // host chosen by argv alone, even if it matches the request's base URL.
        app.cred.validateCredentialOrigin(trusted, self.origin) catch |err| switch (err) {
            error.OriginMismatch, error.InsecureOrigin => return .{},
            else => return err,
        };
        if (self.kind == .azdo) {
            if (try azdoOrgEnvName(s.a, self.origin)) |org_env| {
                if (s.env(org_env)) |value| {
                    assert(value.len != 0);
                    return app.cred.SecretString.init(s.gpa, value);
                }
            }
        }
        if (s.env(names.token)) |value| return app.cred.SecretString.init(s.gpa, value);
        const by_origin = stores.get(s.gpa, .auto, self.origin) catch |err| switch (err) {
            error.NotFound => null,
            else => return err,
        };
        if (by_origin) |found| return found;
        return stores.get(s.gpa, .auto, @tagName(self.kind)) catch |err| switch (err) {
            error.NotFound => .{},
            else => err,
        };
    }

    fn http(self: ProviderSettings, s: *const Session, transport: app.providers.Transport, secret: *const app.cred.SecretString) app.providers.ProviderHttp {
        const auth: app.providers.Auth = if (secret.reveal().len == 0) .anonymous else if (self.kind == .jira and s.env("JIRA_EMAIL") != null)
            .{ .jira_basic = .{ .username = s.env("JIRA_EMAIL").?, .token = secret } }
        else
            .{ .token = secret };
        return .{ .kind = self.kind, .configured_origin = self.origin, .transport = transport, .auth = auth };
    }

    fn makeProvider(self: ProviderSettings, s: *const Session, client: *std.http.Client, secret: *const app.cred.SecretString) app.providers.Provider {
        return .{ .http_client = self.http(s, .fromHttpClient(client), secret), .scope = self.scope };
    }
};

fn azdoOrgEnvName(a: Allocator, org_url: String) !?String {
    assert(org_url.len != 0);
    const prefix = "https://dev.azure.com/";
    if (org_url.len <= prefix.len) return null;
    if (!std.ascii.eqlIgnoreCase(org_url[0..prefix.len], prefix)) return null;
    const rest = org_url[prefix.len..];
    const slash = std.mem.findScalar(u8, rest, '/') orelse rest.len;
    const slug = rest[0..slash];
    if (slug.len == 0) return null;
    const env_prefix = "AZURE_DEVOPS_EXT_PAT_";
    const out = try a.alloc(u8, env_prefix.len + slug.len);
    @memcpy(out[0..env_prefix.len], env_prefix);
    for (slug, env_prefix.len..) |c, i| {
        out[i] = if (std.ascii.isAlphanumeric(c)) std.ascii.toUpper(c) else '_';
    }
    assert(out.len == env_prefix.len + slug.len);
    return out;
}

fn providerEnv(kind: ProviderKind) struct { token: String, origin: ?String, binding: String } {
    return switch (kind) {
        .azdo => .{ .token = "AZURE_DEVOPS_EXT_PAT", .origin = "https://dev.azure.com", .binding = "JARVINN_AZDO_CREDENTIAL_ORIGIN" },
        .github => .{ .token = "GITHUB_TOKEN", .origin = "https://api.github.com", .binding = "JARVINN_GITHUB_CREDENTIAL_ORIGIN" },
        .gitlab => .{ .token = "GITLAB_TOKEN", .origin = "https://gitlab.com", .binding = "JARVINN_GITLAB_CREDENTIAL_ORIGIN" },
        .jira => .{ .token = "JIRA_API_TOKEN", .origin = null, .binding = "JARVINN_JIRA_CREDENTIAL_ORIGIN" },
    };
}

fn optionalWorkspace(s: *const Session) !?app.config.WorkspaceMeta {
    return if (try s.workspace()) |sel| sel.workspace else null;
}

fn httpClient(s: *const Session) std.http.Client {
    return .{ .allocator = s.gpa, .io = s.io };
}

fn outputRedacted(s: *const Session, value: anytype, secret: *const app.cred.SecretString) !void {
    const secrets = &.{secret.reveal()};
    const text = if (s.global.format == .json) try app.ops_ci.formatJson(s.a, value, secrets) else try app.ops_ci.formatText(s.a, value, secrets);
    try outputLine(s.streams.out, text);
}

fn outputLine(writer: *Io.Writer, text: String) !void {
    try writer.writeAll(text);
    if (text.len == 0 or text[text.len - 1] != '\n') try writer.writeByte('\n');
}

const TicketOp = enum { sync, list, search, info, history, related, stats, export_md, discover };
const TicketScopeOpts = struct {
    provider: ?ProviderKind,
    repository: ?String,
    pub const meta = .{
        .provider = .{ .doc = "Ticket provider; defaults to the workspace setting." },
        .repository = .{ .doc = "Remote repository or project scope (for GitHub/GitLab)." },
    };
};
const TicketSyncOpts = struct {
    provider: ?ProviderKind,
    repository: ?String,
    full: bool = false,
    page_size: u16 = 100,
    max_pages: u16 = 10,
    detail_pages: u16 = 10,
    pub const meta = mergeMeta(TicketScopeOpts.meta, .{
        .full = .{ .doc = "Publish a full snapshot rather than incremental updates." },
        .page_size = .{ .doc = "Provider page size (1–100)." },
        .max_pages = .{ .doc = "Bound on listing pages." },
        .detail_pages = .{ .doc = "Bound on detail pages per ticket." },
    });
};
const TicketDiscoverOpts = struct {
    provider: ?ProviderKind,
    repository: ?String,
    page_size: u16 = 100,
    max_pages: u16 = 10,
    pub const meta = mergeMeta(TicketScopeOpts.meta, .{
        .page_size = .{ .doc = "Provider page size (1–100)." },
        .max_pages = .{ .doc = "Bound on discovery pages." },
    });
};
const TicketFilterOpts = struct {
    provider: ?ProviderKind,
    repository: ?String,
    state: ?String,
    assignee: ?String,
    area_path: ?String,
    type: ?String,
    limit: ?u32,
    query: ?String,
    pub const meta = mergeMeta(TicketScopeOpts.meta, .{
        .state = .{ .doc = "Only include tickets in this state." },
        .assignee = .{ .doc = "Only include tickets for this assignee." },
        .area_path = .{ .doc = "Only include tickets in this area." },
        .type = .{ .doc = "Only include tickets of this type." },
        .limit = .{ .doc = "Maximum number of matching tickets." },
        .query = .{ .doc = "Search expression for the local ticket index (search only)." },
    });
};
const TicketIdOpts = struct {
    provider: ?ProviderKind,
    repository: ?String,
    id: ?String,
    until: ?String,
    pub const meta = mergeMeta(TicketScopeOpts.meta, .{
        .id = .{ .doc = "Provider ticket ID." },
        .until = .{ .doc = "Reconstruct a snapshot at this ISO-8601 timestamp (history only)." },
    });
};

fn ticketHandler(comptime op: TicketOp) fn (*Session, ticketOpts(op)) anyerror!void {
    return struct {
        fn run(s: *Session, o: ticketOpts(op)) !void {
            const t = app.tickets;
            const ws = if (op == .discover) try optionalWorkspace(s) else try s.needWorkspace();
            const settings = try ProviderSettings.init(s, ws, o.provider, o.repository);
            var http = httpClient(s);
            defer http.deinit();
            var stores = Stores.init(s.gpa);
            var token = if (op == .sync or op == .discover) try settings.loadSecret(s, &stores) else app.cred.SecretString{};
            defer token.deinit();
            const provider = settings.makeProvider(s, &http, &token);
            if (op == .discover) {
                var result = provider.discoverProjects(s.gpa, .{ .page_size = o.page_size, .max_pages = o.max_pages });
                defer result.deinit();
                return switch (result) {
                    .success => |ok| outputRedacted(s, ok.value, &token),
                    .failure => |bad| s.failure(bad),
                };
            }
            var db = try s.openWorkspaceDb(ws);
            defer db.close();
            try t.initSchema(&db);
            const ns = try t.providerNamespace(s.a, provider);
            switch (op) {
                .sync => {
                    var diagnostic: ?app.net.RequestDiagnostic = null;
                    const result = t.syncTickets(s.gpa, &db, provider, .{
                        .full = o.full,
                        .pages = .{ .page_size = o.page_size, .max_pages = o.max_pages },
                        .detail_pages = .{ .page_size = o.page_size, .max_pages = o.detail_pages },
                        .diagnostic = &diagnostic,
                    }) catch |err| {
                        if (diagnostic) |detail| return s.failure(detail);
                        return err;
                    };
                    try s.rendered(result, t.formatSyncText);
                },
                .list, .search, .export_md => {
                    const filters: t.Filters = .{ .state = o.state, .assignee = o.assignee, .area_path = o.area_path, .kind = o.type, .limit = o.limit };
                    if (op != .search and o.query != null) return error.QueryRequiresSearch;
                    if (op == .export_md) {
                        const markdown = try t.exportMarkdown(s.a, &db, ns, filters);
                        if (s.global.format == .json) return s.json(.{ .markdown = markdown });
                        return s.streams.out.writeAll(markdown);
                    }
                    var result = if (op == .search)
                        try t.searchTickets(s.gpa, &db, ns, try s.needArg(o.query, 0), filters)
                    else
                        try t.listTickets(s.gpa, &db, ns, filters);
                    defer result.deinit();
                    try s.rendered(result.value, t.formatTicketsText);
                },
                .info, .history, .related => {
                    const id = try s.needArg(o.id, 0);
                    if (op != .history and o.until != null) return error.SnapshotRequiresHistory;
                    if (op == .info) {
                        var result = try t.getTicketInfo(s.gpa, &db, ns, id);
                        defer result.deinit();
                        try s.rendered(result.value, t.formatTicketInfoText);
                    } else if (op == .history) {
                        var result = try t.getTicketHistory(s.gpa, &db, ns, id, o.until);
                        defer result.deinit();
                        try s.rendered(result.value, t.formatHistoryText);
                    } else {
                        var result = try t.getRelatedTickets(s.gpa, &db, ns, id);
                        defer result.deinit();
                        try s.rendered(result.value, t.formatRelatedText);
                    }
                },
                .stats => {
                    var result = try t.getStats(s.gpa, &db, ns);
                    defer result.deinit();
                    try s.rendered(result.value, t.formatStatsText);
                },
                .discover => unreachable,
            }
        }
    }.run;
}

fn ticketOpts(comptime op: TicketOp) type {
    return switch (op) {
        .sync => TicketSyncOpts,
        .discover => TicketDiscoverOpts,
        .list, .search, .export_md => TicketFilterOpts,
        .info, .history, .related => TicketIdOpts,
        .stats => TicketScopeOpts,
    };
}

const Ci = app.ops_ci;
const CiOp = enum { list, view, timeline, jobs, logs, silence, compare, rerun, cancel, dispatch_build };
const CiListOpts = struct {
    limit: u16 = 30,
    pub const meta = .{ .limit = .{ .doc = "Maximum number of Azure DevOps runs." } };
};
const CiReadOpts = struct {
    build_id: ?u64,
    history_requests: u8 = 24,
    pub const meta = .{
        .build_id = .{ .doc = "Azure DevOps build ID." },
        .history_requests = .{ .doc = "Maximum number of additional timeline documents to fetch." },
    };
};
const CiLogOpts = struct {
    build_id: ?u64,
    history_requests: u8 = 24,
    step: Strings = &.{},
    job: ?usize,
    max_lines: usize = 10_000,
    max_requests: usize = 128,
    pub const meta = mergeMeta(CiReadOpts.meta, .{
        .step = .{ .doc = "Zero-based timeline step record index; repeat to select multiple steps." },
        .job = .{ .doc = "Only include steps belonging to this zero-based job record index." },
        .max_lines = .{ .doc = "Maximum number of lines retrieved per log." },
        .max_requests = .{ .doc = "Maximum number of individual log requests." },
    });
};
const CiCompareOpts = struct {
    build_id: ?u64,
    right_build_id: ?u64,
    left_job: usize,
    right_job: usize,
    history_requests: u8 = 24,
    pub const meta = mergeMeta(CiReadOpts.meta, .{
        .right_build_id = .{ .doc = "Other build ID; defaults to the first build for same-build comparisons." },
        .left_job = .{ .doc = "Zero-based job record index in the first timeline." },
        .right_job = .{ .doc = "Zero-based job record index in the second timeline." },
    });
};
const CiWriteOpts = struct {
    build_id: ?u64,
    yes: bool = false,
    pub const meta = .{
        .build_id = .{ .doc = "Azure DevOps build ID." },
        .yes = .{ .doc = "Explicitly confirm an Azure DevOps write." },
    };
};
const CiDispatchOpts = struct {
    definition_id: u64,
    ref: String,
    input: Strings = &.{},
    yes: bool = false,
    pub const meta = .{
        .definition_id = .{ .doc = "Azure DevOps build definition ID." },
        .ref = .{ .doc = "Source branch or ref to build." },
        .input = .{ .doc = "Build input in NAME=VALUE form; can be repeated." },
        .yes = .{ .doc = "Explicitly confirm queueing a new build." },
    };
};

fn ciOpts(comptime op: CiOp) type {
    return switch (op) {
        .list => CiListOpts,
        .view, .timeline, .jobs => CiReadOpts,
        .logs, .silence => CiLogOpts,
        .compare => CiCompareOpts,
        .rerun, .cancel => CiWriteOpts,
        .dispatch_build => CiDispatchOpts,
    };
}

fn positiveId(comptime T: type, text: String) !T {
    if (text.len == 0) return error.InvalidId;
    for (text) |c| if (!std.ascii.isDigit(c)) return error.InvalidId;
    const n = std.fmt.parseInt(T, text, 10) catch return error.InvalidId;
    if (n <= 0) return error.InvalidId;
    return n;
}

fn buildId(s: *const Session, flag: ?u64) !u64 {
    if (flag) |id| return if (id > 0) id else error.InvalidId;
    return positiveId(u64, try s.needArg(null, 0));
}

fn ciOutput(s: *const Session, result_value: anytype) !void {
    var result = result_value;
    defer result.deinit();
    if (result == .failure) return s.failure(result.failure);
    const text = if (s.global.format == .json) try result.json(s.a, &.{}) else try result.text(s.a, &.{});
    try outputLine(s.streams.out, text);
}

fn selectSteps(s: *const Session, timeline: Ci.Timeline, o: CiLogOpts) ![]const usize {
    if (o.job) |job| {
        if (job >= timeline.records.len or timeline.records[job].kind != .job) return error.InvalidJobIndex;
    }
    var selected: std.ArrayList(usize) = .empty;
    if (o.step.len == 0) {
        for (timeline.records, 0..) |record, i| {
            if (record.isStep() and (o.job == null or record.job_record == o.job)) try selected.append(s.a, i);
        }
    } else for (o.step) |step| {
        for (step) |c| if (!std.ascii.isDigit(c)) return error.InvalidStepIndex;
        const i = std.fmt.parseInt(usize, step, 10) catch return error.InvalidStepIndex;
        if (i >= timeline.records.len or !timeline.records[i].isStep() or (o.job != null and timeline.records[i].job_record != o.job)) return error.InvalidStepIndex;
        if (std.mem.findScalar(usize, selected.items, i) == null) try selected.append(s.a, i);
    }
    return selected.items;
}

fn ciHandler(comptime op: CiOp) fn (*Session, ciOpts(op)) anyerror!void {
    return struct {
        fn run(s: *Session, o: ciOpts(op)) !void {
            if (op == .rerun or op == .cancel or op == .dispatch_build) {
                if (!o.yes) return error.ConfirmationRequired;
            }
            const settings = try ProviderSettings.init(s, try optionalWorkspace(s), .azdo, null);
            if (settings.scope.azdo.project.len == 0) return error.ProjectRequired;
            var stores = Stores.init(s.gpa);
            var token = try settings.loadSecret(s, &stores);
            defer token.deinit();
            var http = httpClient(s);
            defer http.deinit();
            const client: Ci.Client = .{ .http_client = settings.http(s, .fromHttpClient(&http), &token), .project = settings.scope.azdo.project };
            const a = s.gpa;
            if (op == .list) return ciOutput(s, client.listRuns(a, o.limit));
            if (op == .dispatch_build) {
                var inputs: std.ArrayList(Ci.Input) = .empty;
                for (o.input) |input| {
                    const i = std.mem.findScalar(u8, input, '=') orelse return error.InvalidBuildInput;
                    if (i == 0) return error.InvalidBuildInput;
                    try inputs.append(s.a, .{ .name = input[0..i], .value = input[i + 1 ..] });
                }
                return ciOutput(s, client.dispatchBuild(a, .{ .definition_id = o.definition_id, .ref = o.ref, .inputs = inputs.items }, o.yes));
            }
            const id = try buildId(s, o.build_id);
            if (op == .rerun) return ciOutput(s, client.rerunBuild(a, id, o.yes));
            if (op == .cancel) return ciOutput(s, client.cancelBuild(a, id, o.yes));
            if (op == .view) return ciOutput(s, client.getRunView(a, id, .{ .max_history_requests = o.history_requests }));
            var view = client.getRunView(a, id, .{ .max_history_requests = o.history_requests });
            defer view.deinit();
            if (view == .failure) return s.failure(view.failure);
            const timeline = view.success.value.timeline;
            switch (op) {
                .timeline => try outputRedacted(s, timeline, &token),
                .jobs => {
                    const Job = struct { record_index: usize, record: Ci.TimelineRecord };
                    var jobs: std.ArrayList(Job) = .empty;
                    for (timeline.records, 0..) |record, i| if (record.kind == .job) {
                        try jobs.append(s.a, .{ .record_index = i, .record = record });
                    };
                    try outputRedacted(s, .{ .jobs = jobs.items, .completeness = timeline.completeness, .gaps = timeline.gaps }, &token);
                },
                .logs, .silence => {
                    const selected = try selectSteps(s, timeline, o);
                    const limits: Ci.LogLimits = .{ .max_lines_per_log = o.max_lines, .max_requests = o.max_requests };
                    if (op == .logs) return ciOutput(s, client.fetchStepLogs(a, timeline, id, selected, limits));
                    var logs = client.fetchStepLogs(a, timeline, id, selected, limits);
                    defer logs.deinit();
                    if (logs == .failure) return s.failure(logs.failure);
                    var report = try Ci.analyzeSilence(a, timeline, selected, logs.success.value, .{
                        .observed_at_ns = std.math.cast(i64, Io.Clock.real.now(s.io).toNanoseconds()),
                    });
                    defer report.deinit();
                    try outputRedacted(s, report.value, &token);
                },
                .compare => {
                    const right_id = o.right_build_id orelse id;
                    var second = if (right_id != id) client.getRunView(a, right_id, .{ .max_history_requests = o.history_requests }) else null;
                    defer if (second) |*view_right| view_right.deinit();
                    const right = if (second) |view_right| switch (view_right) {
                        .failure => |bad| return s.failure(bad),
                        .success => |ok| ok.value.timeline,
                    } else timeline;
                    var result = try Ci.compareJobAttempts(a, .{ .timeline = timeline, .job_record = o.left_job }, .{ .timeline = right, .job_record = o.right_job });
                    defer result.deinit();
                    try outputRedacted(s, result.value, &token);
                },
                else => unreachable,
            }
        }
    }.run;
}

const Az = app.ops_azdo;
const AzOp = enum { list, upload, replace, authorize, delete, set_secret, resolve };
const guard_meta = .{
    .yes = .{ .doc = "Explicitly confirm the Azure DevOps mutation." },
    .dry_run = .{ .doc = "Read and validate the plan without mutating Azure DevOps." },
};
const AzUploadOpts = struct {
    name: String,
    file: String,
    yes: bool = false,
    dry_run: bool = false,
    pub const meta = mergeMeta(guard_meta, .{
        .name = .{ .doc = "Exact secure-file name." },
        .file = .{ .doc = "Local file containing the bytes to upload, or '-' for stdin." },
    });
};
const AzReplaceOpts = struct {
    id: String,
    name: String,
    file: String,
    yes: bool = false,
    dry_run: bool = false,
    pub const meta = mergeMeta(guard_meta, .{
        .id = .{ .doc = "Existing secure-file GUID." },
        .name = .{ .doc = "Different, unoccupied name under which to stage the replacement." },
        .file = .{ .doc = "Local replacement file, or '-' for stdin." },
    });
};
const AzAuthorizeOpts = struct {
    id: String,
    pipeline_id: u31,
    yes: bool = false,
    dry_run: bool = false,
    pub const meta = mergeMeta(guard_meta, .{
        .id = .{ .doc = "Exact secure-file GUID to authorize." },
        .pipeline_id = .{ .doc = "Pipeline ID to grant access to this file." },
    });
};
const AzDeleteOpts = struct {
    id: String,
    yes: bool = false,
    dry_run: bool = false,
    pub const meta = mergeMeta(guard_meta, .{ .id = .{ .doc = "Exact secure-file GUID to delete." } });
};
const AzVariableOpts = struct {
    group_id: ?u31,
    group: ?String,
    variable: String,
    input: String = "-",
    yes: bool = false,
    dry_run: bool = false,
    pub const meta = mergeMeta(guard_meta, .{
        .group_id = .{ .doc = "Exact variable-group ID; mutually exclusive with --group." },
        .group = .{ .doc = "Exact variable-group name; mutually exclusive with --group-id." },
        .variable = .{ .doc = "Name of the secret variable to update." },
        .input = .{ .doc = "Secret input file, or '-' for stdin; do not pass secret text in argv." },
    });
};
const AzResolveOpts = struct {
    pipeline_id: ?u31,
    name: ?String,
    folder: ?String,
    pub const meta = .{
        .pipeline_id = .{ .doc = "Exact pipeline ID." },
        .name = .{ .doc = "Exact pipeline name." },
        .folder = .{ .doc = "Azure DevOps pipeline folder to disambiguate a name." },
    };
};
const SigningOpts = struct {
    pkcs12: String,
    mobileprovision: Strings,
    pub const meta = .{
        .pkcs12 = .{ .doc = "Path to the PKCS#12 container to validate." },
        .mobileprovision = .{ .doc = "Provisioning profile path; repeat for each profile." },
    };
};

fn azOpts(comptime op: AzOp) type {
    return switch (op) {
        .list => cli.EmptyOpts,
        .upload => AzUploadOpts,
        .replace => AzReplaceOpts,
        .authorize => AzAuthorizeOpts,
        .delete => AzDeleteOpts,
        .set_secret => AzVariableOpts,
        .resolve => AzResolveOpts,
    };
}

fn azOutput(s: *const Session, value: anytype, token: *const app.cred.SecretString) !void {
    var result = value;
    defer result.deinit();
    switch (result) {
        .failure => |bad| try s.failure(bad),
        .success => |ok| try outputRedacted(s, ok.value, token),
    }
}

fn azHandler(comptime op: AzOp) fn (*Session, azOpts(op)) anyerror!void {
    return struct {
        fn run(s: *Session, o: azOpts(op)) !void {
            const mutating = op != .list and op != .resolve;
            const guard: Az.WriteGuard = if (mutating) .{ .dry_run = o.dry_run, .confirmed = o.yes } else .{};
            if (mutating and !guard.dry_run and !guard.confirmed) return error.ConfirmationRequired;
            const settings = try ProviderSettings.init(s, try optionalWorkspace(s), .azdo, null);
            if (settings.scope.azdo.project.len == 0) return error.ProjectRequired;
            var stores = Stores.init(s.gpa);
            var token = try settings.loadSecret(s, &stores);
            defer token.deinit();
            var http = httpClient(s);
            defer http.deinit();
            var adapter: Az.HttpTransport = .{ .client = &http };
            defer adapter.deinit();
            const transport = adapter.transport();
            const client: Az.Client = .{ .org_url = settings.origin, .project = settings.scope.azdo.project, .transport = transport, .auth = settings.http(s, transport, &token).auth };
            const a = s.gpa;
            switch (op) {
                .list => try azOutput(s, client.listSecureFiles(a), &token),
                .upload, .replace => {
                    const bytes = try readInput(s, o.file, Az.max_secure_file_bytes);
                    defer std.crypto.secureZero(u8, bytes);
                    if (op == .upload) return azOutput(s, client.uploadSecureFile(a, o.name, bytes, guard), &token);
                    try azOutput(s, client.replaceSecureFile(a, .{ .old_file_id = o.id, .new_name = o.name, .bytes = bytes, .guard = guard }), &token);
                },
                .authorize => try azOutput(s, client.authorizeSecureFile(a, o.id, o.pipeline_id, guard), &token),
                .delete => try azOutput(s, client.deleteSecureFile(a, o.id, guard), &token),
                .set_secret => {
                    const group: Az.GroupSelector = if (o.group_id) |id| g: {
                        if (o.group != null) return error.AmbiguousGroupSelector;
                        break :g .{ .id = id };
                    } else .{ .name = present(o.group) orelse return error.GroupRequired };
                    if (eql(u8, o.input, "-") and try Io.File.stdin().isTty(s.io)) return error.SecretInputMustBePipedOrFile;
                    const bytes = try readInput(s, o.input, Az.max_secret_bytes);
                    defer std.crypto.secureZero(u8, bytes);
                    var secret = try app.cred.SecretBuffer.init(a, std.mem.trimEnd(u8, bytes, "\r\n"));
                    defer secret.deinit();
                    try azOutput(s, client.updateVariableGroupSecret(a, .{ .group = group, .variable_name = o.variable, .guard = guard }, &secret), &token);
                },
                .resolve => try azOutput(s, client.resolvePipeline(a, .{ .pipeline_id = o.pipeline_id, .name = o.name, .folder = o.folder }), &token),
            }
        }
    }.run;
}

fn signingPreflight(s: *Session, o: SigningOpts) !void {
    if (o.mobileprovision.len > Az.max_profiles) return error.TooManyProfiles;
    if (eql(u8, o.pkcs12, "-")) return error.FilePathRequired;
    for (o.mobileprovision) |filename| if (eql(u8, filename, "-")) return error.FilePathRequired;
    const p12 = try readInput(s, o.pkcs12, Az.max_p12_bytes);
    defer std.crypto.secureZero(u8, p12);
    var inputs: std.ArrayList([]u8) = .empty;
    defer for (inputs.items) |bytes| std.crypto.secureZero(u8, bytes);
    var remaining: usize = Az.max_total_profile_bytes;
    for (o.mobileprovision) |filename| {
        const bytes = try readInput(s, filename, @min(remaining, Az.max_profile_bytes));
        errdefer std.crypto.secureZero(u8, bytes);
        remaining -= bytes.len;
        try inputs.append(s.a, bytes);
    }
    var result = try Az.preflightSigningAssets(s.gpa, .{ .pkcs12 = p12, .mobileprovisions = inputs.items });
    defer result.deinit();
    try s.data(.{ .pkcs12_valid = true, .profiles = result.profiles });
}

const Pr = app.pr;
const PrOp = enum { branch, checkout, commit, push, create, open, list, info, tracked, link, forget, prune, generate_title };
const PrBranchOpts = struct {
    repo: ?String,
    issue_id: ?String,
    title: ?String,
    pub const meta = .{
        .repo = .{ .doc = "Workspace repository to work in." },
        .issue_id = .{ .doc = "Issue ID included in the branch name." },
        .title = .{ .doc = "Issue title used to form the branch name." },
    };
};
const PrCheckoutOpts = struct {
    repo: ?String,
    branch: ?String,
    pub const meta = .{
        .repo = .{ .doc = "Workspace repository to work in." },
        .branch = .{ .doc = "Exact existing local branch name." },
    };
};
const PrCommitOpts = struct {
    repo: ?String,
    message: ?String,
    stage_all: bool = false,
    pub const meta = .{
        .repo = .{ .doc = "Workspace repository to work in." },
        .message = .{ .doc = "Commit message." },
        .stage_all = .{ .doc = "Explicitly stage all worktree changes before committing." },
    };
};
const PrPushOpts = struct {
    repo: ?String,
    branch: ?String,
    target: ?String,
    pub const meta = mergeMeta(PrCheckoutOpts.meta, .{ .target = .{ .doc = "Target branch to check for commits ahead before pushing." } });
};
const PrScopeOpts = struct {
    provider: ?ProviderKind,
    repo: ?String,
    repository: ?String,
    pub const meta = .{
        .provider = .{ .doc = "PR provider; defaults to the workspace setting." },
        .repo = .{ .doc = "Local repository registration name." },
        .repository = .{ .doc = "Remote repository name or ID, if different from the local registration." },
    };
};
const PrCreateOpts = struct {
    provider: ?ProviderKind,
    repo: ?String,
    repository: ?String,
    issue_id: ?String,
    branch: ?String,
    target: ?String,
    title: ?String,
    description: String = "",
    pub const meta = mergeMeta(PrScopeOpts.meta, .{
        .issue_id = .{ .doc = "Ticket ID to track with the new pull request." },
        .branch = .{ .doc = "Published source branch; defaults to the current branch." },
        .target = .{ .doc = "Target branch; defaults to repository configuration or main." },
        .title = .{ .doc = "Pull request title; generated from a cached ticket if omitted." },
        .description = .{ .doc = "Pull request description." },
    });
};
const PrListOpts = struct {
    provider: ?ProviderKind,
    repo: ?String,
    repository: ?String,
    page_size: u16 = 100,
    max_pages: u16 = 10,
    pub const meta = mergeMeta(PrScopeOpts.meta, .{
        .page_size = .{ .doc = "Maximum pull requests per page." },
        .max_pages = .{ .doc = "Maximum number of provider pages to request." },
    });
};
const PrIdOpts = struct {
    provider: ?ProviderKind,
    repo: ?String,
    repository: ?String,
    id: ?i64,
    pub const meta = mergeMeta(PrScopeOpts.meta, .{ .id = .{ .doc = "Provider pull request ID." } });
};
const PrLinkOpts = struct {
    provider: ?ProviderKind,
    repo: ?String,
    repository: ?String,
    id: ?i64,
    issue_id: ?String,
    pub const meta = mergeMeta(PrIdOpts.meta, .{ .issue_id = .{ .doc = "Ticket ID to associate with this pull request." } });
};
const PrTitleOpts = struct {
    issue_id: ?String,
    title: ?String,
    type: ?String,
    pub const meta = .{
        .issue_id = .{ .doc = "Issue ID included in the title." },
        .title = .{ .doc = "Issue title, read from the local ticket cache if omitted." },
        .type = .{ .doc = "Issue type, if not read from the local ticket cache." },
    };
};

fn prOpts(comptime op: PrOp) type {
    return switch (op) {
        .branch => PrBranchOpts,
        .checkout => PrCheckoutOpts,
        .commit => PrCommitOpts,
        .push => PrPushOpts,
        .create => PrCreateOpts,
        .list => PrListOpts,
        .open, .info, .forget => PrIdOpts,
        .tracked, .prune => PrScopeOpts,
        .link => PrLinkOpts,
        .generate_title => PrTitleOpts,
    };
}

const TicketSummary = struct { title: String, description: String, kind: String };
fn cachedTicket(s: *const Session, id: String) !TicketSummary {
    const ws = try s.needWorkspace();
    const repo: ?app.config.RepoEntry = if (ws.repos.len == 1) ws.repos[0] else null;
    const settings = try ProviderSettings.init(s, ws, null, if (repo) |item| item.name else null);
    var http = httpClient(s);
    defer http.deinit();
    const token: app.cred.SecretString = .{};
    const provider = settings.makeProvider(s, &http, &token);
    const ns = try app.tickets.providerNamespace(s.a, provider);
    var db = try s.openWorkspaceDb(ws);
    defer db.close();
    try app.tickets.initSchema(&db);
    var result = try app.tickets.getTicketInfo(s.gpa, &db, ns, id);
    defer result.deinit();
    const item = result.value.ticket;
    return .{ .title = try s.a.dupe(u8, item.title), .description = try s.a.dupe(u8, item.description), .kind = try s.a.dupe(u8, item.kind) };
}

fn worktreeBranch(s: *const Session, worktree: Pr.Git, value: ?String) !String {
    return present(value) orelse (try worktree.runner.currentBranch(s.a, worktree.cwd)) orelse error.DetachedHead;
}

fn targetBranch(repo: app.config.RepoEntry, selected: ?String) String {
    return present(selected) orelse present(repo.default_branch) orelse "main";
}

fn openBrowser(s: *const Session, url: String) !void {
    if ((try app.cred.normalizeOrigin(url)).scheme != .https) return error.InsecurePullRequestUrl;
    if (std.mem.findAny(u8, url, "\r\n\x00") != null) return error.InvalidPullRequestUrl;
    const argv: Strings = switch (builtin.os.tag) {
        .macos => &.{ "/usr/bin/open", "--", url },
        else => &.{ "xdg-open", url },
    };
    try runChild(s, argv, null);
}

fn prHandler(comptime op: PrOp) fn (*Session, prOpts(op)) anyerror!void {
    return struct {
        fn run(s: *Session, o: prOpts(op)) !void {
            if (op == .generate_title) {
                const issue = try s.needArg(o.issue_id, 0);
                const title = s.arg(o.title, 1);
                const cached = if (title == null) try cachedTicket(s, issue) else null;
                const generated = try Pr.generatePrTitle(s.a, issue, title orelse cached.?.title, o.type orelse if (cached) |c| c.kind else "");
                if (s.global.format == .json) return s.json(.{ .title = generated });
                return outputLine(s.streams.out, generated);
            }
            const git = s.gitProcess();
            if (op == .branch or op == .checkout or op == .commit or op == .push) {
                const repo = try s.repo(o.repo);
                const worktree: Pr.Git = .{ .runner = git.runner(), .cwd = repo.path };
                switch (op) {
                    .branch => {
                        const id = try s.needArg(o.issue_id, 0);
                        const title = s.arg(o.title, 1) orelse (try cachedTicket(s, id)).title;
                        const name = try worktree.createIssueBranch(s.a, id, title);
                        return s.message(.{ .branch = name }, "Created branch {s}", .{name});
                    },
                    .checkout => {
                        const name = try s.needArg(o.branch, 0);
                        try worktree.checkoutIssueBranch(s.a, name);
                        return s.message(.{ .branch = name }, "Checked out {s}", .{name});
                    },
                    .commit => {
                        const message = try s.needArg(o.message, 0);
                        try worktree.commitChanges(s.a, message, if (o.stage_all) .stage_all else .staged);
                        return s.message(.{ .committed = true }, "Created commit", .{});
                    },
                    .push => {
                        const branch = try worktreeBranch(s, worktree, s.arg(o.branch, 0));
                        try worktree.pushBranch(s.a, branch, targetBranch(repo, o.target));
                        return s.message(.{ .branch = branch, .pushed = true }, "Pushed {s} to origin", .{branch});
                    },
                    else => unreachable,
                }
            }
            const ws = try s.workspace();
            const repo: ?app.config.RepoEntry = if (op == .create or o.repo != null or (o.repository == null and ws != null)) try s.selectRepo(ws, o.repo) else null;
            const settings = try ProviderSettings.init(s, if (ws) |sel| sel.workspace else null, o.provider, o.repository orelse if (repo) |local| local.name else null);
            if (settings.kind == .jira) return error.PullRequestsRequireGitProvider;
            var http = httpClient(s);
            defer http.deinit();
            var stores = Stores.init(s.gpa);
            var token = if (op == .tracked or op == .prune or op == .forget) app.cred.SecretString{} else try settings.loadSecret(s, &stores);
            defer token.deinit();
            const provider = settings.makeProvider(s, &http, &token);
            if (op == .list) {
                var result = Pr.listPrs(s.gpa, provider, .{ .page_size = o.page_size, .max_pages = o.max_pages });
                defer result.deinit();
                return switch (result) {
                    .failure => |bad| s.failure(bad),
                    .success => |ok| if (s.global.format == .json)
                        outputRedacted(s, ok.value, &token)
                    else
                        outputLine(s.streams.out, try app.cred.redactSecrets(s.a, try Pr.formatPrText(s.a, ok.value.items), &.{token.reveal()})),
                };
            }
            const id = if (op == .open or op == .info or op == .link or op == .forget)
                (o.id orelse try positiveId(i64, try s.needArg(null, 0)))
            else
                0;
            if ((op == .open or op == .info or op == .link or op == .forget) and id <= 0) return error.InvalidId;
            if (op == .open or op == .info) {
                var result = try Pr.getPrInfo(s.gpa, provider, id);
                defer result.deinit();
                if (result == .failure) return s.failure(result.failure);
                const item = result.success.value;
                if (op == .open) {
                    // Never give an external app a URL containing a reflected token.
                    if (token.reveal().len != 0 and std.mem.find(u8, item.url, token.reveal()) != null) return error.InvalidPullRequestUrl;
                    try openBrowser(s, item.url);
                }
                return outputRedacted(s, item, &token);
            }
            var db = try s.openWorkspaceDb(if (ws) |sel| sel.workspace else return error.NoWorkspace);
            defer db.close();
            const identity = try Pr.canonicalRepository(s.a, provider);
            switch (op) {
                .create => {
                    const issue = try s.needArg(o.issue_id, 0);
                    const local = repo.?;
                    const worktree: Pr.Git = .{ .runner = git.runner(), .cwd = local.path };
                    const branch = try worktreeBranch(s, worktree, o.branch);
                    const title = present(o.title) orelse title: {
                        const ticket = try cachedTicket(s, issue);
                        break :title try Pr.generatePrTitle(s.a, issue, ticket.title, ticket.kind);
                    };
                    var result = try Pr.openPr(&db, s.gpa, worktree, provider, .{
                        .issue_id = issue,
                        .pr = .{ .title = title, .description = o.description, .source_branch = branch, .target_branch = targetBranch(local, o.target) },
                    });
                    defer result.deinit();
                    if (result.remote == .failure) return s.failure(result.remote.failure);
                    try outputRedacted(s, .{
                        .pull_request = result.remote.success.value,
                        .tracked = result.tracking_error == null,
                        .tracking_error = if (result.tracking_error) |err| @errorName(err) else null,
                    }, &token);
                    if (result.tracking_error != null) return error.PullRequestCreatedButNotTracked;
                },
                .tracked => {
                    var result = try Pr.listTracked(&db, s.gpa, identity);
                    defer result.deinit();
                    try s.rendered(result.value, Pr.formatTrackedText);
                },
                .link => {
                    const issue = try s.needArg(o.issue_id, 1);
                    var result = try Pr.getPrInfo(s.gpa, provider, id);
                    defer result.deinit();
                    if (result == .failure) return s.failure(result.failure);
                    const item = result.success.value;
                    const tracked: Pr.TrackedPr = .{
                        .provider = identity.provider,
                        .repo = identity.repo,
                        .pr_id = id,
                        .issue_id = issue,
                        .branch = item.source_branch,
                        .url = item.url,
                        .status = item.state,
                        .created_at = item.created_at,
                    };
                    try Pr.linkPr(&db, tracked);
                    try outputRedacted(s, tracked, &token);
                },
                .forget => {
                    const removed = try Pr.forgetPr(&db, identity, id);
                    try s.message(.{ .id = id, .removed = removed }, "PR {d}: {s}", .{ id, if (removed) "forgotten" else "not tracked" });
                },
                .prune => {
                    const count = try Pr.pruneClosed(&db, identity);
                    try s.message(.{ .pruned = count }, "Pruned {d} closed pull requests", .{count});
                },
                else => unreachable,
            }
        }
    }.run;
}

const Llm = app.llm;
const LlmOpts = struct {
    provider: ?String,
    model: ?String,
    base_url: ?String,
    ticket_id: ?String,
    title: ?String,
    body: String = "",
    snippet: Strings = &.{},
    max_tokens: u32 = 1024,
    pub const meta = .{
        .provider = .{ .doc = "anthropic, gemini, openai, or ollama." },
        .model = .{ .doc = "Override the provider's default model." },
        .base_url = .{ .doc = "Override the base URL; credentials require a separately trusted origin." },
        .ticket_id = .{ .doc = "Use a locally cached ticket as input." },
        .title = .{ .doc = "Supply a ticket title directly rather than looking up a cached ticket." },
        .body = .{ .doc = "Ticket body when using a direct title." },
        .snippet = .{ .doc = "Additional source text to include; repeat for each snippet." },
        .max_tokens = .{ .doc = "Maximum output tokens requested from the provider." },
    };
};

fn llmProviders(s: *Session, _: cli.EmptyOpts) !void {
    const providers = Llm.listProviders();
    if (s.global.format == .json) return s.json(providers);
    for (providers) |info| try s.streams.out.print("{s}\t{s}\t{s} ({s})\n", .{ info.name, info.default_model, info.default_base_url, info.env_var });
}

fn llmDiagnose(s: *Session, o: LlmOpts) !void {
    const name = present(o.provider) orelse s.env("JARVINN_LLM_PROVIDER") orelse "ollama";
    const info = for (Llm.listProviders()) |item| {
        if (eql(u8, name, item.name) or eql(u8, name, @tagName(item.kind))) break item;
    } else return error.UnknownLlmProvider;
    const title = present(o.title);
    const id = s.arg(o.ticket_id, 0);
    if ((id != null and title != null) or (id != null and o.body.len != 0)) return error.AmbiguousDiagnosisInput;
    const ticket = if (id) |key| try cachedTicket(s, key) else TicketSummary{ .title = title orelse return error.MissingArgument, .description = o.body, .kind = "" };
    const prompt = try Llm.buildDiagnosisPrompt(s.a, ticket.title, ticket.description, o.snippet);
    const prefix = try std.ascii.allocUpperString(s.a, info.name);
    const base = present(o.base_url) orelse s.env(try std.fmt.allocPrint(s.a, "JARVINN_{s}_BASE_URL", .{prefix})) orelse if (info.kind == .ollama) s.env(info.env_var) else null;
    const binding = s.env(try std.fmt.allocPrint(s.a, "JARVINN_{s}_CREDENTIAL_ORIGIN", .{prefix})) orelse info.default_base_url;
    var token: app.cred.SecretBuffer = .{};
    defer token.deinit();
    var stores = Stores.init(s.gpa);
    if (info.kind != .ollama) {
        try app.cred.validateCredentialOrigin(binding, base orelse info.default_base_url);
        token = if (s.env(info.env_var)) |value| try app.cred.SecretBuffer.init(s.gpa, value) else stores.get(s.gpa, .auto, try std.fmt.allocPrint(s.a, "llm:{s}", .{info.name})) catch |err| switch (err) {
            error.NotFound => return error.MissingCredential,
            else => return err,
        };
    }
    var http = httpClient(s);
    defer http.deinit();
    const client: Llm.Client = .{
        .provider = info.kind,
        .base_url = base,
        .transport = .http(&http),
        .credential = if (token.reveal().len == 0) null else .{ .secret = .{ .secret = &token, .origin = binding } },
    };
    var diagnostic: app.net.RequestDiagnostic = undefined;
    var result = client.complete(s.gpa, .{ .model = o.model, .user_prompt = prompt, .max_tokens = o.max_tokens }, &diagnostic) catch return s.failure(diagnostic);
    defer result.deinit(s.gpa);
    if (s.global.format == .json) return s.json(result);
    try outputLine(s.streams.out, result.text);
}

const TasteOpts = struct {
    repo: ?String,
    pub const meta = .{ .repo = .{ .doc = "Repository to use when detecting a profile." } };
};

fn tasteShow(s: *Session, o: TasteOpts) !void {
    const ws = try s.workspace();
    const saved = if (ws) |sel| try app.taste.loadProfile(s.gpa, s.io, try s.dataDir(sel.workspace.id)) else null;
    var profile = saved orelse try app.taste.Detector.detect(s.gpa, s.io, (try s.selectRepo(ws, o.repo)).path);
    defer profile.deinit();
    const text = if (s.global.format == .json) try app.taste.formatJson(s.a, profile) else try app.taste.formatText(s.a, profile);
    try outputLine(s.streams.out, text);
}

fn tasteReset(s: *Session, _: cli.EmptyOpts) !void {
    const ws = try s.needWorkspace();
    try app.taste.resetProfile(s.io, try s.dataDir(ws.id));
    try s.message(.{ .reset = true }, "Removed saved taste profile", .{});
}

fn tasteEdit(s: *Session, o: TasteOpts) !void {
    const ws = try s.workspace() orelse return error.NoWorkspace;
    const dir = try s.dataDir(ws.workspace.id);
    var profile = try app.taste.loadProfile(s.gpa, s.io, dir) orelse initial: {
        var detected = try app.taste.Detector.detect(s.gpa, s.io, (try s.selectRepo(ws, o.repo)).path);
        errdefer detected.deinit();
        _ = try Dir.cwd().createDirPathStatus(s.io, dir, private_dir);
        try app.taste.saveProfile(s.gpa, s.io, dir, detected);
        break :initial detected;
    };
    defer profile.deinit();
    const filename = try path.join(s.a, &.{ dir, "taste.json" });
    var editor = try app.taste.buildEditorCommand(s.gpa, s.env("VISUAL") orelse s.env("EDITOR"), filename);
    defer editor.deinit();
    try runChild(s, editor.argv, try s.cwd());
    var edited = (try app.taste.loadProfile(s.gpa, s.io, dir)) orelse return error.ProfileRemoved;
    defer edited.deinit();
    try s.message(.{ .path = filename, .edited = true }, "Edited {s}", .{filename});
}

const DstOp = enum { run, reproduce, shrink, flaky };
const DstRunOpts = struct {
    suite: app.dst.Suite = .all,
    seeds: usize = 1,
    ops: usize = 24,
    repetitions: usize = 2,
    pub const meta = .{
        .suite = .{ .doc = "Simulation suite to exercise." },
        .seeds = .{ .doc = "Number of deterministic seeds to run." },
        .ops = .{ .doc = "Operations per simulation scenario." },
        .repetitions = .{ .doc = "Number of replays compared for each seed and suite." },
    };
};
const DstReplayOpts = struct {
    suite: app.dst.Suite = .all,
    seed: ?u64,
    ops: usize = 24,
    repetitions: usize = 2,
    pub const meta = .{
        .suite = DstRunOpts.meta.suite,
        .seed = .{ .doc = "Exact seed to replay." },
        .ops = DstRunOpts.meta.ops,
        .repetitions = DstRunOpts.meta.repetitions,
    };
};

const dst_report = "latest.json";
fn dstDir(s: *const Session) !String {
    return path.join(s.a, &.{ try s.home(), ".jarvinn", "dst" });
}

fn dstOpts(comptime op: DstOp) type {
    return if (op == .run or op == .flaky) DstRunOpts else DstReplayOpts;
}

fn dstHandler(comptime op: DstOp) fn (*Session, dstOpts(op)) anyerror!void {
    return struct {
        fn run(s: *Session, o: dstOpts(op)) !void {
            const seed = if (op == .reproduce or op == .shrink) o.seed orelse
                (std.fmt.parseInt(u64, try s.needArg(null, 0), 0) catch return error.InvalidSeed) else null;
            var report = try app.dst.runSuite(s.gpa, s.io, .{
                .suite = o.suite,
                .seeds = if (op == .run or op == .flaky) o.seeds else 1,
                .seed = seed,
                .ops = o.ops,
                .shrink = op == .shrink,
                .repetitions = if (op == .flaky) @max(5, o.repetitions) else o.repetitions,
            });
            defer report.deinit();
            const json = try app.dst.formatJson(s.a, report);
            const dir_path = try dstDir(s);
            _ = try Dir.cwd().createDirPathStatus(s.io, dir_path, private_dir);
            const dir = try Dir.openDirAbsolute(s.io, dir_path, .{});
            defer dir.close(s.io);
            var atomic = try dir.createFileAtomic(s.io, dst_report, .{ .replace = true, .permissions = private_file });
            defer atomic.deinit(s.io);
            try atomic.file.writeStreamingAll(s.io, json);
            try atomic.replace(s.io);
            try outputLine(s.streams.out, if (s.global.format == .json) json else try app.dst.formatText(s.a, report));
            if (report.failures.len != 0) s.context.failed.?.* = true;
        }
    }.run;
}

fn dstStatus(s: *Session, _: cli.EmptyOpts) !void {
    const filename = try path.join(s.a, &.{ try dstDir(s), dst_report });
    const bytes = Dir.cwd().readFileAlloc(s.io, filename, s.a, .unlimited) catch |err| switch (err) {
        error.FileNotFound => return s.message(.{ .recorded = false }, "No recorded deterministic simulation runs", .{}),
        else => |e| return e,
    };
    const report = try std.json.parseFromSliceLeaky(Json, s.a, bytes, .{});
    try s.data(report);
}

const StatusRepo = struct { name: String, path: String, available: bool, indexed: bool };
const ToolStatus = struct { git: bool, sqlite: bool, tree_sitter: bool };
fn toolStatus(s: *const Session) ToolStatus {
    return .{ .git = checkGit(s) catch false, .sqlite = checkSqlite() catch false, .tree_sitter = checkParser() catch false };
}
fn checkGit(s: *const Session) !bool {
    const process = s.gitProcess();
    const result = try process.runner().run(s.gpa, try s.cwd(), &.{"--version"});
    defer result.deinit(s.gpa);
    return result.term.success() and std.mem.startsWith(u8, result.stdout, "git version ");
}
fn checkSqlite() !bool {
    var db = try app.sqlite.Db.openMemory();
    defer db.close();
    try db.initSchema();
    return true;
}
fn checkParser() !bool {
    var parser = try app.ts.Parser.init(.go);
    defer parser.deinit();
    var tree = (try parser.parse("package status")) orelse return false;
    defer tree.deinit();
    return true;
}

fn health(comptime doctor: bool) fn (*Session, cli.EmptyOpts) anyerror!void {
    return struct {
        fn run(s: *Session, _: cli.EmptyOpts) !void {
            const selection = try s.workspace();
            var repos: std.ArrayList(StatusRepo) = .empty;
            if (selection) |sel| for (sel.workspace.repos) |repo| {
                const location = RepoIndex.locate(s, repo) catch |err| switch (err) {
                    error.FileNotFound, error.NotDir, error.AccessDenied => null,
                    else => |e| return e,
                };
                try repos.append(s.a, .{
                    .name = repo.name,
                    .path = repo.path,
                    .available = location != null,
                    .indexed = if (location) |index| try isFile(s.io, index.filename) else false,
                });
            };
            var stores = Stores.init(s.gpa);
            const CredentialStatus = struct { backend: AuthBackend, accounts: ?usize, issue: ?String = null };
            var credentials: [2]CredentialStatus = undefined;
            for ([_]AuthBackend{ .keychain, .env }, &credentials) |backend, *entry| {
                entry.* = .{ .backend = backend, .accounts = null };
                const store = stores.store(backend) catch |err| {
                    entry.issue = @errorName(err);
                    continue;
                };
                const accounts = store.listAccounts(s.a) catch |err| {
                    entry.issue = @errorName(err);
                    continue;
                };
                entry.accounts = accounts.len;
            }
            const tools = toolStatus(s);
            const broken_repo = for (repos.items) |repo| {
                if (!repo.available) break true;
            } else false;
            const healthy = tools.git and tools.sqlite and tools.tree_sitter and !broken_repo;
            if (s.global.format == .json) {
                try s.json(.{ .healthy = healthy, .workspace = selection, .repositories = repos.items, .credentials = credentials, .tools = tools, .tty = term.query().is_tty });
            } else {
                const out = s.streams.out;
                if (selection) |sel| try out.print("Workspace: {s} ({s}, {s})\n", .{ sel.workspace.name, sel.workspace.id, @tagName(sel.source) }) else try out.writeAll("Workspace: none selected\n");
                for (repos.items) |repo| try out.print("  {s}: {s}\n", .{ repo.name, if (!repo.available) "missing" else if (repo.indexed) "indexed" else "not indexed" });
                for (credentials) |entry| {
                    if (entry.accounts) |n| try out.print("Credentials ({s}): {d} account(s)\n", .{ @tagName(entry.backend), n }) else try out.print("Credentials ({s}): {s}\n", .{ @tagName(entry.backend), entry.issue.? });
                }
                try out.print("Tools: git={s}, SQLite={s}, Tree-sitter={s}\n", .{ healthText(tools.git), healthText(tools.sqlite), healthText(tools.tree_sitter) });
            }
            if (doctor and !healthy) s.context.failed.?.* = true;
        }
    }.run;
}

fn healthText(available: bool) String {
    return if (available) "ok" else "unavailable";
}

const Root = struct {
    pub const name = "jarvinn";
    pub const description = "Workspace, code index, ticket, and delivery workflow tooling.";
    pub const version = "jarvinn 0.2.0 (zig)";
    pub const subcommands = .{
        Leaf("init", "Register a workspace rooted at an existing directory.", InitOpts, "[name] [root]", 2, initWorkspace),
        Group("workspace", "Manage workspace registrations.", .{
            Leaf("list", "List registered workspaces.", cli.EmptyOpts, "", 0, workspaceList),
            Leaf("move", "Reassociate a workspace with a new root directory.", MoveOpts, "[root]", 1, workspaceMove),
        }),
        Group("repos", "Manage repositories in the selected workspace.", .{
            Leaf("list", "List registered repositories.", cli.EmptyOpts, "", 0, reposList),
            Leaf("add", "Register a repository directory in the workspace.", RepoAddOpts, "[name] [path]", 2, reposAdd),
            Leaf("remove", "Remove a repository registration without deleting its files.", NameOpts, "[name]", 1, reposRemove),
        }),
        Group("config", "Inspect workspace configuration.", .{
            Leaf("show", "Show resolved .jarvinnrc configuration with per-value provenance.", ConfigOpts, "[key]", 1, configShow),
        }),
        Group("auth", "Inspect inherited credentials and manage persistent Keychain accounts.", .{
            Leaf("list", "List credential accounts without exposing their values.", AuthListOpts, "", 0, authList),
            Leaf("set", "Store a credential in Keychain, reading it from stdin or a file.", AuthSetOpts, "[account]", 1, authSet),
            Leaf("remove", "Delete a persistent Keychain credential.", AccountOpts, "[account]", 1, authRemove),
            Leaf("check", "Validate credential origin and confirm the account exists.", AuthCheckOpts, "[account]", 1, authCheck),
        }),
        Group("code", "Index, read, and search repository source code.", .{
            Leaf("index", "Build or incrementally refresh a repository index.", CodeIndexOpts, "[repo]", 1, codeIndex),
            Leaf("search", "Search indexed source text or scan the worktree.", SearchOpts, "[query]", 1, codeSearch),
            Leaf("read-file", "Read a repository-relative file or a range of lines.", ReadOpts, "[path]", 1, codeRead),
            Leaf("find-file", "Find repository paths by filename or glob.", FindOpts, "[pattern]", 1, codeFind),
            Leaf("callers", "Find indexed call sites for a symbol.", CallerOpts, "[symbol]", 1, codeCallers),
            Leaf("imports", "Read indexed imports and reverse imports for a file.", ImportOpts, "[path]", 1, codeImports),
        }),
        Group("daemon", "Operate the loopback repository index daemon.", .{
            Leaf("start", "Run the daemon on loopback in the foreground until stopped.", DaemonStartOpts, "", 0, daemonStart),
            Leaf("status", "Check the daemon and list loaded repositories.", cli.EmptyOpts, "", 0, daemonStatus),
            Leaf("refresh", "Refresh the index for a loaded repository.", DaemonRefreshOpts, "[repo]", 1, daemonRefresh),
            Leaf("load-repo", "Load a repository and its persistent index into the daemon.", DaemonLoadOpts, "[repo] [path]", 2, daemonLoad),
            Leaf("unload-repo", "Close a repository index in the daemon.", NameOpts, "[name]", 1, daemonUnload),
            Leaf("logs", "Show recent daemon request outcomes.", DaemonLogsOpts, "", 0, daemonLogs),
            Leaf("stop", "Request a clean daemon shutdown.", cli.EmptyOpts, "", 0, daemonStop),
        }),
        Group("tickets", "Synchronize and inspect work items and their history.", .{
            ticketLeaf("sync", "Synchronize tickets and their details from the provider.", .sync, "", 0),
            ticketLeaf("list", "List cached tickets matching the filters.", .list, "", 0),
            ticketLeaf("search", "Search the workspace ticket index.", .search, "[query]", 1),
            ticketLeaf("info", "Read a ticket, its comments, relations, and recent revisions.", .info, "[id]", 1),
            ticketLeaf("history", "Read cached revisions or reconstruct a point-in-time snapshot.", .history, "[id]", 1),
            ticketLeaf("related", "Read outgoing and incoming ticket relations.", .related, "[id]", 1),
            ticketLeaf("stats", "Summarize the published contents of the ticket cache.", .stats, "", 0),
            ticketLeaf("export", "Export filtered cached tickets as Markdown.", .export_md, "", 0),
            ticketLeaf("discover", "Discover accessible projects or repositories through the provider.", .discover, "", 0),
        }),
        Group("ops", "Operate delivery and CI resources.", .{
            Group("ci", "Inspect and operate CI runs and provider resources.", .{
                Group("azdo", "Azure DevOps CI and project resources.", .{
                    ciLeaf("list", "List recent Azure DevOps build runs.", .list, "", 0),
                    ciLeaf("view", "Read the build summary and associated timelines.", .view, "[build-id]", 1),
                    ciLeaf("timeline", "Read the record timeline, attempts, and history gaps.", .timeline, "[build-id]", 1),
                    ciLeaf("jobs", "List timeline jobs and their record indices.", .jobs, "[build-id]", 1),
                    ciLeaf("logs", "Fetch bounded logs for selected timeline steps.", .logs, "[build-id]", 1),
                    ciLeaf("silence", "Analyze observed time gaps in timeline step logs.", .silence, "[build-id]", 1),
                    ciLeaf("compare", "Compare two job attempts by aligning their timeline steps.", .compare, "[build-id]", 1),
                    ciLeaf("rerun", "Queue a rerun of an Azure DevOps build; requires --yes.", .rerun, "[build-id]", 1),
                    ciLeaf("cancel", "Request cancellation of a build; requires --yes.", .cancel, "[build-id]", 1),
                    ciLeaf("dispatch", "Queue a build definition with optional inputs; requires --yes.", .dispatch_build, "", 0),
                    Group("secure-file", "Inspect and manage Azure DevOps secure files.", .{
                        azLeaf("list", "List the project's secure files.", .list),
                        azLeaf("upload", "Upload a new uniquely named secure file.", .upload),
                        azLeaf("replace", "Stage a replacement and verify authorization before deleting the old file.", .replace),
                        azLeaf("authorize", "Grant an exact pipeline access to a secure file and verify the grant.", .authorize),
                        azLeaf("delete", "Permanently delete an existing secure file by GUID and verify its absence.", .delete),
                    }),
                    Group("variable-group", "Manage Azure DevOps variable-group secrets.", .{
                        azLeaf("set-secret", "Update a secret variable without passing its value in argv.", .set_secret),
                    }),
                    Group("pipeline", "Find Azure DevOps pipeline definitions.", .{
                        azLeaf("resolve", "Resolve an exact pipeline ID or unambiguous name and folder.", .resolve),
                    }),
                    Group("signing", "Validate signing assets locally.", .{
                        Leaf("preflight", "Check PKCS#12 and provisioning profile structure without uploading assets.", SigningOpts, "", 0, signingPreflight),
                    }),
                }),
            }),
        }),
        Group("pr", "Work with issue branches, pull requests, and local tracking.", .{
            prLeaf("branch", "Create and switch to a new issue branch.", .branch, "[issue-id] [title]", 2),
            prLeaf("checkout", "Switch to an existing local branch.", .checkout, "[branch]", 1),
            prLeaf("commit", "Commit staged changes, or explicitly stage all changes first.", .commit, "[message]", 1),
            prLeaf("push", "Push the selected branch to origin after checking it is ahead of target.", .push, "[branch]", 1),
            prLeaf("create", "Create and track a PR for an already published branch.", .create, "[issue-id]", 1),
            prLeaf("open", "Fetch an existing pull request and open it in a browser.", .open, "[id]", 1),
            prLeaf("list", "List pull requests from the configured provider.", .list, "", 0),
            prLeaf("info", "Fetch details for an exact pull request ID.", .info, "[id]", 1),
            prLeaf("tracked", "List pull requests tracked locally for this repository.", .tracked, "", 0),
            prLeaf("link", "Link an existing pull request receipt to an issue in the local tracker.", .link, "[id] [issue-id]", 2),
            prLeaf("forget", "Forget a local PR tracking record without changing the remote PR.", .forget, "[id]", 1),
            prLeaf("prune", "Prune closed pull requests from the local tracker.", .prune, "", 0),
            prLeaf("generate-title", "Generate a conventional pull request title from issue metadata.", .generate_title, "[issue-id] [title]", 2),
        }),
        Group("llm", "Inspect and use supported language model providers.", .{
            Leaf("providers", "List supported language model providers and their defaults.", cli.EmptyOpts, "", 0, llmProviders),
            Leaf("diagnose", "Ask a language model to diagnose a ticket with optional source context.", LlmOpts, "[ticket-id]", 1, llmDiagnose),
        }),
        Group("taste", "Inspect and manage learned code conventions.", .{
            Leaf("show", "Show a saved profile or detect conventions in repository source.", TasteOpts, "", 0, tasteShow),
            Leaf("reset", "Remove the saved workspace taste profile.", cli.EmptyOpts, "", 0, tasteReset),
            Leaf("edit", "Edit and validate the workspace taste profile using your editor.", TasteOpts, "", 0, tasteEdit),
        }),
        Group("dst", "Run reproducible offline integration simulations.", .{
            dstLeaf("run", "Run deterministic simulation suites over a seed range.", .run, "", 0),
            dstLeaf("reproduce", "Replay a specific simulation seed.", .reproduce, "[seed]", 1),
            dstLeaf("shrink", "Replay a failing seed and minimize the operation sequence.", .shrink, "[seed]", 1),
            dstLeaf("flaky", "Compare repeated deterministic runs and report trace or verdict drift.", .flaky, "", 0),
            Leaf("status", "Show the most recently recorded simulation run.", cli.EmptyOpts, "", 0, dstStatus),
        }),
        Leaf("status", "Show selected workspace, repositories, credentials, and tool availability.", cli.EmptyOpts, "", 0, health(false)),
        Leaf("doctor", "Check tool initialization and report inaccessible repositories.", cli.EmptyOpts, "", 0, health(true)),
        Leaf("tools-schema", "Export the parameter schema for every callable command as JSON.", cli.EmptyOpts, "", 0, toolsSchema),
    };
};

fn ticketLeaf(comptime name: String, comptime doc: String, comptime op: TicketOp, comptime usage: String, comptime max_args: usize) type {
    return Leaf(name, doc, ticketOpts(op), usage, max_args, ticketHandler(op));
}
fn ciLeaf(comptime name: String, comptime doc: String, comptime op: CiOp, comptime usage: String, comptime max_args: usize) type {
    return Leaf(name, doc, ciOpts(op), usage, max_args, ciHandler(op));
}
fn azLeaf(comptime name: String, comptime doc: String, comptime op: AzOp) type {
    return Leaf(name, doc, azOpts(op), "", 0, azHandler(op));
}
fn prLeaf(comptime name: String, comptime doc: String, comptime op: PrOp, comptime usage: String, comptime max_args: usize) type {
    return Leaf(name, doc, prOpts(op), usage, max_args, prHandler(op));
}
fn dstLeaf(comptime name: String, comptime doc: String, comptime op: DstOp, comptime usage: String, comptime max_args: usize) type {
    return Leaf(name, doc, dstOpts(op), usage, max_args, dstHandler(op));
}

fn writeTools(comptime Spec: type, comptime command_path: String, json: *std.json.Stringify) !void {
    if (@hasDecl(Spec, "subcommands")) {
        inline for (Spec.subcommands) |Child| {
            try writeTools(Child, command_path ++ " " ++ Child.name, json);
        }
    } else {
        try json.beginObject();
        try json.objectField("command");
        try json.write(command_path);
        try json.objectField("description");
        try json.write(@as(String, Spec.description));
        if (@hasDecl(Spec, "positionals")) {
            try json.objectField("positionals");
            try json.write(@as(String, Spec.positionals));
        }
        try json.objectField("parameters");
        try json.beginWriteRaw();
        try cli.writeToolSchema(Spec, json.writer);
        json.endWriteRaw();
        try json.endObject();
    }
}

fn toolsSchema(s: *Session, _: cli.EmptyOpts) !void {
    @setEvalBranchQuota(1_000_000);
    var json: std.json.Stringify = .{ .writer = s.streams.out };
    try json.beginArray();
    try writeTools(Root, Root.name, &json);
    try json.endArray();
    try s.streams.out.writeByte('\n');
}

const testing = std.testing;
const TestCli = struct {
    out: Io.Writer.Allocating = .init(testing.allocator),
    err: Io.Writer.Allocating = .init(testing.allocator),
    env: std.process.Environ.Map = .init(testing.allocator),
    cwd: ?String = null,

    fn deinit(self: *TestCli) void {
        self.out.deinit();
        self.err.deinit();
        self.env.deinit();
    }

    fn call(self: *TestCli, args: Strings, expected: cli.Exit) !void {
        self.out.clearRetainingCapacity();
        self.err.clearRetainingCapacity();
        const result = try dispatch(testing.allocator, args, .{ .out = &self.out.writer, .err = &self.err.writer }, .{
            .io = testing.io,
            .env = &self.env,
            .cwd_override = self.cwd,
        });
        if (result != expected) std.debug.print("{any}: {s}\n", .{ args, self.err.written() });
        try testing.expectEqual(expected, result);
        if (expected == .ok) try testing.expectEqualStrings("", self.err.written());
    }

    fn json(self: *TestCli, a: Allocator, args: Strings) !Json {
        try self.call(args, .ok);
        return std.json.parseFromSliceLeaky(Json, a, self.out.written(), .{ .allocate = .alloc_always });
    }
};

fn assertContains(haystack: String, needle: String) !void {
    try testing.expect(std.mem.find(u8, haystack, needle) != null);
}

fn expectJsonString(value: Json, name: String, expected: String) !void {
    const field = jsonField(value, name) orelse return error.MissingJsonField;
    try testing.expectEqual(std.meta.Tag(Json).string, std.meta.activeTag(field));
    try testing.expectEqualStrings(expected, field.string);
}

test "version, root help and leaf help use interspersed global flags" {
    var cli_test: TestCli = .{};
    defer cli_test.deinit();
    try cli_test.call(&.{"--version"}, .ok);
    try testing.expectEqualStrings("jarvinn 0.2.0 (zig)\n", cli_test.out.written());
    try cli_test.call(&.{ "--format", "text", "ops", "ci", "azdo", "dispatch", "-v" }, .ok);
    try testing.expectEqualStrings("jarvinn 0.2.0 (zig)\n", cli_test.out.written());
    try cli_test.call(&.{"--help"}, .ok);
    try testing.expectStringStartsWith(cli_test.out.written(), "Usage: jarvinn [global flags] <command>\n");
    try assertContains(cli_test.out.written(), "tools-schema  Export the parameter schema");
    try cli_test.call(&.{ "code", "-h", "search", "--workspace-id", "irrelevant", "--org=example", "--project=demo", "--daemon-host=localhost:1234", "--daemon-key=secret", "-q" }, .ok);
    try testing.expectStringStartsWith(cli_test.out.written(), "Usage: jarvinn code search");
    try assertContains(cli_test.out.written(), "--path-filter");
    try assertContains(cli_test.out.written(), "--format <auto|json|text>");
    try testing.expect(std.mem.find(u8, cli_test.out.written(), "secret") == null);
}

const expected_routes = [_]String{
    "init",                         "workspace list",                "workspace move",                 "repos list",                      "repos add",                         "repos remove",                   "config show",
    "auth list",                    "auth set",                      "auth remove",                    "auth check",                      "code index",                        "code search",                    "code read-file",
    "code find-file",               "code callers",                  "code imports",                   "daemon start",                    "daemon status",                     "daemon refresh",                 "daemon load-repo",
    "daemon unload-repo",           "daemon logs",                   "daemon stop",                    "tickets sync",                    "tickets list",                      "tickets search",                 "tickets info",
    "tickets history",              "tickets related",               "tickets stats",                  "tickets export",                  "tickets discover",                  "ops ci azdo list",               "ops ci azdo view",
    "ops ci azdo timeline",         "ops ci azdo jobs",              "ops ci azdo logs",               "ops ci azdo silence",             "ops ci azdo compare",               "ops ci azdo rerun",              "ops ci azdo cancel",
    "ops ci azdo dispatch",         "ops ci azdo secure-file list",  "ops ci azdo secure-file upload", "ops ci azdo secure-file replace", "ops ci azdo secure-file authorize", "ops ci azdo secure-file delete", "ops ci azdo variable-group set-secret",
    "ops ci azdo pipeline resolve", "ops ci azdo signing preflight", "pr branch",                      "pr checkout",                     "pr commit",                         "pr push",                        "pr create",
    "pr open",                      "pr list",                       "pr info",                        "pr tracked",                      "pr link",                           "pr forget",                      "pr prune",
    "pr generate-title",            "llm providers",                 "llm diagnose",                   "taste show",                      "taste reset",                       "taste edit",                     "dst run",
    "dst reproduce",                "dst shrink",                    "dst flaky",                      "dst status",                      "status",                            "doctor",                         "tools-schema",
};

fn checkTools(comptime Spec: type, comptime prefix: String, schemas: []const Json, index: *usize) !void {
    if (@hasDecl(Spec, "subcommands")) {
        inline for (Spec.subcommands) |Child| try checkTools(Child, prefix ++ " " ++ Child.name, schemas, index);
        return;
    }
    comptime {
        if (Spec.description.len == 0) @compileError("Missing CLI description for " ++ prefix);
        const typed_handler: *const fn (cli.ContextInvocation(Spec.Opts, Context)) anyerror!void = &Spec.run;
        _ = typed_handler;
    }
    try testing.expect(index.* < schemas.len);
    const schema = schemas[index.*];
    try expectJsonString(schema, "command", prefix);
    try expectJsonString(schema, "description", Spec.description);
    try testing.expectEqualStrings(expected_routes[index.*], prefix[Root.name.len + 1 ..]);
    const parameters = schema.object.get("parameters").?;
    try expectJsonString(parameters, "type", "object");
    try expectJsonString(parameters, "title", Spec.name);
    try testing.expectEqual(false, parameters.object.get("additionalProperties").?.bool);
    const props = parameters.object.get("properties").?.object;
    const fields = @typeInfo(Spec.Opts).@"struct";
    try testing.expectEqual(fields.field_names.len, props.count());
    const required = parameters.object.get("required").?.array.items;
    var n: usize = 0;
    inline for (fields.field_names, fields.field_types, fields.field_attrs) |name, T, attrs| {
        const canonical = comptime blk: {
            var bytes = name.*;
            std.mem.replaceScalar(u8, &bytes, '_', '-');
            const result = bytes;
            break :blk &result;
        };
        const property = props.get(canonical) orelse return error.MissingParameterSchema;
        const Base = if (@typeInfo(T) == .optional) @typeInfo(T).optional.child else T;
        try expectJsonString(property, "type", if (Base == Strings) "array" else if (Base == bool) "boolean" else if (@typeInfo(Base) == .int) "integer" else "string");
        if (Base == Strings) try expectJsonString(property.object.get("items").?, "type", "string");
        if (@typeInfo(Base) == .@"enum") try testing.expectEqual(@typeInfo(Base).@"enum".field_names.len, property.object.get("enum").?.array.items.len);
        if (attrs.default_value_ptr == null and @typeInfo(T) != .optional) {
            try testing.expect(n < required.len);
            try testing.expectEqualStrings(canonical, required[n].string);
            n += 1;
        }
    }
    try testing.expectEqual(n, required.len);
    index.* += 1;
}

test "tools-schema enumerates every registered callable path with reflected flag schemas" {
    @setEvalBranchQuota(1_000_000);
    var cli_test: TestCli = .{};
    defer cli_test.deinit();
    var arena = Arena.init(testing.allocator);
    defer arena.deinit();
    const result = try cli_test.json(arena.allocator(), &.{"tools-schema"});
    try testing.expectEqual(std.meta.Tag(Json).array, std.meta.activeTag(result));
    try testing.expectEqual(expected_routes.len, result.array.items.len);
    var index: usize = 0;
    try checkTools(Root, Root.name, result.array.items, &index);
    try testing.expectEqual(expected_routes.len, index);
}

test "workspace CLI indexes and queries real source, detects taste, and runs seeded simulations" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = Arena.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    var dir_buf: [Dir.max_path_bytes]u8 = undefined;
    const root = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    try tmp.dir.createDirPath(io, "home");
    try tmp.dir.createDirPath(io, "workspace/repo");
    const workspace = try path.join(a, &.{ root, "workspace" });
    const repo = try path.join(a, &.{ workspace, "repo" });
    {
        const git_proc: app.git.ProcessRunner = .{ .io = io };
        const init_res = try git_proc.runner().run(a, repo, &.{ "init", "--quiet", "--initial-branch=main" });
        a.free(init_res.stdout);
        a.free(init_res.stderr);
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "workspace/repo/sample.go", .data = "package sample\n\nfunc targetSymbol() int { return 7 }\nfunc caller() int { return targetSymbol() }\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "workspace/repo/ignore.go", .data = "package sample\nfunc targetSymbolSuffix() {}\n" });
    var app_test: TestCli = .{};
    defer app_test.deinit();
    try app_test.env.put("HOME", try path.join(a, &.{ root, "home" }));
    app_test.cwd = workspace;

    const init = try app_test.json(a, &.{ "--format=json", "init", "sandbox", "--workspace-id=sandbox", "--provider=azdo", "--org=example", "--project=demo" });
    try expectJsonString(init, "id", "sandbox");
    try expectJsonString(init, "root_dir", workspace);
    try expectJsonString(init, "org_url", "example");
    const added = try app_test.json(a, &.{ "repos", "add", "sample", "--path", repo, "--format", "json" });
    try expectJsonString(added, "name", "sample");
    try expectJsonString(added, "path", repo);
    const listed = try app_test.json(a, &.{ "repos", "-q", "list", "--format=json", "--workspace-id", "sandbox" });
    try testing.expectEqual(1, listed.array.items.len);
    try expectJsonString(listed.array.items[0], "name", "sample");

    const indexed = try app_test.json(a, &.{ "code", "index", "--repo=sample", "--full", "--no-daemon", "--format=json" });
    try testing.expectEqual(2, indexed.object.get("indexed_files").?.integer);
    try testing.expect(indexed.object.get("rebuilt_full").?.bool);
    const found = try app_test.json(a, &.{ "code", "search", "targetSymbol", "--repo", "sample", "--exact", "--type=go", "--file-pattern=*.go", "--limit=2", "--format=json" });
    const groups = found.object.get("file_groups").?.array.items;
    try testing.expectEqual(1, groups.len);
    try expectJsonString(groups[0], "file", "sample.go");
    try testing.expectEqual(2, groups[0].object.get("lines").?.array.items.len);
    const file = try app_test.json(a, &.{ "code", "read-file", "sample.go", "--lines", "3-4", "--format=json" });
    try expectJsonString(file, "path", "sample.go");
    try testing.expectEqual(3, file.object.get("start_line").?.integer);
    try testing.expectEqualStrings("func caller() int { return targetSymbol() }", file.object.get("lines").?.array.items[1].string);
    const filenames = try app_test.json(a, &.{ "code", "find-file", "*.go", "--limit=1", "--format=json" });
    try testing.expectEqual(2, filenames.object.get("total").?.integer);
    try testing.expect(filenames.object.get("truncated").?.bool);
    try testing.expectEqualStrings("ignore.go", filenames.object.get("files").?.array.items[0].string);
    const callers = try app_test.json(a, &.{ "code", "callers", "targetSymbol", "--format=json" });
    const sites = callers.object.get("callers").?.array.items;
    try testing.expectEqual(1, sites.len);
    try expectJsonString(sites[0], "file", "sample.go");
    try testing.expectEqual(4, sites[0].object.get("line").?.integer);

    const profile = try app_test.json(a, &.{ "taste", "show", "--format", "json" });
    try testing.expectEqualStrings("go", profile.object.get("languages").?.array.items[0].string);
    _ = profile.object.get("rules") orelse return error.MissingRules;
    const providers = try app_test.json(a, &.{ "llm", "providers", "--format", "json" });
    try testing.expectEqual(4, providers.array.items.len);
    try expectJsonString(providers.array.items[0], "name", "anthropic");
    try expectJsonString(providers.array.items[3], "name", "ollama");
    const simulation = try app_test.json(a, &.{ "dst", "run", "--seeds", "2", "--ops", "20", "--format", "json" });
    try testing.expectEqual(2, simulation.object.get("seeds_run").?.integer);
    try testing.expectEqual(160, simulation.object.get("ops_run").?.integer);
    try testing.expectEqual(0, simulation.object.get("failures").?.array.items.len);
    try testing.expectEqual(8, simulation.object.get("outcomes").?.array.items.len);
    const last = try app_test.json(a, &.{ "dst", "status", "--format=json" });
    try testing.expectEqual(160, last.object.get("ops_run").?.integer);
}

test "azdo org-scoped env resolution and origin gating" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    try testing.expectEqualStrings("AZURE_DEVOPS_EXT_PAT_MY_ORG", (try azdoOrgEnvName(a, "https://dev.azure.com/my-org")).?);
    try testing.expectEqualStrings("AZURE_DEVOPS_EXT_PAT_ACME", (try azdoOrgEnvName(a, "HTTPS://DEV.AZURE.COM/acme/proj")).?);
    try testing.expect((try azdoOrgEnvName(a, "https://dev.azure.com/")) == null);
    try testing.expect((try azdoOrgEnvName(a, "https://example.com/my-org")) == null);

    var env_map: std.process.Environ.Map = .init(testing.allocator);
    defer env_map.deinit();
    try env_map.put("AZURE_DEVOPS_EXT_PAT", "global-pat");
    try env_map.put("AZURE_DEVOPS_EXT_PAT_MY_ORG", "org-scoped-pat");
    var out_buf: [256]u8 = undefined;
    var err_buf: [256]u8 = undefined;
    var out_w: std.Io.Writer = .fixed(&out_buf);
    var err_w: std.Io.Writer = .fixed(&err_buf);
    var s: Session = .{
        .gpa = testing.allocator,
        .arena = &arena,
        .a = a,
        .context = .{ .io = testing.io, .env = &env_map, .cwd_override = "." },
        .io = testing.io,
        .global = .{},
        .streams = .{ .out = &out_w, .err = &err_w },
        .args = &.{},
    };
    var stores = Stores.init(a);
    const scoped: ProviderSettings = .{ .kind = .azdo, .origin = "https://dev.azure.com/my-org", .scope = .{ .azdo = .{ .project = "p", .repository = "" } } };
    var secret = try scoped.loadSecret(&s, &stores);
    defer secret.deinit();
    try testing.expectEqualStrings("org-scoped-pat", secret.reveal());

    const other: ProviderSettings = .{ .kind = .azdo, .origin = "https://dev.azure.com/other", .scope = .{ .azdo = .{ .project = "p", .repository = "" } } };
    var fallback = try other.loadSecret(&s, &stores);
    defer fallback.deinit();
    try testing.expectEqualStrings("global-pat", fallback.reveal());

    const insecure: ProviderSettings = .{ .kind = .azdo, .origin = "http://127.0.0.1:8080/my-org", .scope = .{ .azdo = .{ .project = "p", .repository = "" } } };
    var denied = try insecure.loadSecret(&s, &stores);
    defer denied.deinit();
    try testing.expectEqualStrings("", denied.reveal());
}

fn serveTestDaemon(server: *app.daemon.Server, backend: *app.daemon.Backend) void {
    server.run(testing.allocator, testing.io, backend) catch {};
}

test "cli daemon status and stop roundtrip over loopback" {
    var arena = Arena.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    var backend = app.daemon.Backend.init(testing.allocator);
    defer backend.deinit();
    const key = "cli-daemon-test-key";
    var server = try app.daemon.Server.listen(io, 0, key);
    defer server.deinit(io);
    const host = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{server.port()});
    var task = try io.concurrent(serveTestDaemon, .{ &server, &backend });
    defer task.cancel(io);

    var cli_test: TestCli = .{};
    defer cli_test.deinit();
    const status = try cli_test.json(a, &.{ "daemon", "status", "--daemon-host", host, "--daemon-key", key, "--format", "json" });
    try testing.expect(status.object.get("running").?.bool);
    const stopped = try cli_test.json(a, &.{ "daemon", "stop", "--daemon-host", host, "--daemon-key", key, "--format", "json" });
    try testing.expect(stopped.object.get("stopping").?.bool);
    task.await(io);
}
