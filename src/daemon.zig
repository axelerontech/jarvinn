//! Local JSON-RPC transport for the shared index and query pipeline.
//! Each connection carries one request and, except for notifications, one reply.
//! Dispatch is serial: a loaded SQLite connection is never used simultaneously
//! by a refresh, a query, or an unload. Parameters are named: `load_repo`
//! takes `repo`, `repo_path`, and optional `seg_dir`; `unload_repo` takes `repo`.
//! Query methods and `refresh` may omit `repo` when exactly one is loaded.
//! `search` and `read_file` accept the corresponding codequery option names.
const std = @import("std");
const codequery = @import("codequery.zig");
const codeidx = @import("codeidx.zig");
const sqlite = @import("sqlite.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Sha256 = std.crypto.hash.sha2.Sha256;
const assert = std.debug.assert;
const eql = std.mem.eql;
const log = std.log.scoped(.daemon);

/// The wire limit includes the terminating LF.
pub const max_message_bytes = 1024 * 1024;
const max_body_bytes = max_message_bytes - 1;
const max_repos = 1024;
const max_repo_name_bytes = 128;
const rpc_version = "2.0";
const private_dir: Io.File.Permissions = if (@hasDecl(Io.File.Permissions, "fromMode")) .fromMode(0o700) else .default_dir;

const Method = enum {
    ping,
    status,
    search,
    read_file,
    find_file,
    callers,
    imports,
    refresh,
    load_repo,
    unload_repo,
    logs,
    stop,
};

const RpcError = struct {
    code: i32,
    message: []const u8,
    data: ?[]const u8 = null,

    const parse_error: RpcError = .{ .code = -32700, .message = "Invalid JSON" };
    const invalid_request: RpcError = .{ .code = -32600, .message = "Invalid JSON-RPC request" };
    const unauthorized: RpcError = .{ .code = -32001, .message = "Authentication required; supply the configured auth token" };
    const message_too_large: RpcError = .{ .code = -32002, .message = "JSON-RPC frame exceeds 1 MiB" };

    fn fromError(err: anyerror) RpcError {
        return switch (err) {
            error.UnknownMethod => .{ .code = -32601, .message = "Unknown method" },
            error.InvalidParams,
            error.InvalidPath,
            error.PathOutsideRepo,
            error.InvalidLineRange,
            error.InvalidQuery,
            error.UnknownFileType,
            error.InvalidPattern,
            error.InvalidSymbol,
            error.SegmentDirectoryIsRepoRoot,
            => .{ .code = -32602, .message = "Invalid method parameters", .data = @errorName(err) },
            error.RepoNotLoaded => .{ .code = -32003, .message = "Load the repository before querying it" },
            error.RepoAlreadyLoaded => .{ .code = -32004, .message = "Unload the existing repository name before replacing it" },
            error.TooManyRepositories => .{ .code = -32005, .message = "Repository limit reached; unload an unused repository" },
            error.Stopping => .{ .code = -32006, .message = "Daemon is stopping" },
            error.WriteFailed => message_too_large,
            else => .{ .code = -32603, .message = "Repository operation failed", .data = @errorName(err) },
        };
    }
};

fn field(value: Json, name: []const u8) ?Json {
    return if (value == .object) value.object.get(name) else null;
}

fn optionalString(params: Json, name: []const u8) !?[]const u8 {
    const value = field(params, name) orelse return null;
    if (value != .string) return error.InvalidParams;
    return value.string;
}

fn requiredString(params: Json, name: []const u8) ![]const u8 {
    return (try optionalString(params, name)) orelse error.InvalidParams;
}

fn boolean(params: Json, name: []const u8, default: bool) !bool {
    const value = field(params, name) orelse return default;
    if (value != .bool) return error.InvalidParams;
    return value.bool;
}

fn size(params: Json, name: []const u8, default: usize) !usize {
    const value = field(params, name) orelse return default;
    return switch (value) {
        .integer => std.math.cast(usize, value.integer) orelse error.InvalidParams,
        .number_string => |text| blk: {
            for (text) |c| if (!std.ascii.isDigit(c)) return error.InvalidParams;
            break :blk std.fmt.parseInt(usize, text, 10) catch return error.InvalidParams;
        },
        else => error.InvalidParams,
    };
}

fn requestId(request: Json) ?Json {
    const id = field(request, "id") orelse return null;
    return switch (id) {
        .null, .integer, .float, .number_string, .string => id,
        else => null,
    };
}

fn writeError(writer: *Io.Writer, id: Json, failure: RpcError) !void {
    assert(failure.code < 0);
    assert(failure.message.len != 0);
    try std.json.Stringify.value(.{ .jsonrpc = rpc_version, .id = id, .@"error" = failure }, .{ .emit_null_optional_fields = false }, writer);
}

const LogEntry = struct {
    unix_ms: i64,
    elapsed_us: i64,
    method: ?Method,
    outcome: []const u8,
};

const Logs = struct {
    pub const capacity = 128;
    entries: [capacity]LogEntry = undefined,
    next: usize = 0,
    count: usize = 0,

    fn push(self: *Logs, entry: LogEntry) void {
        assert(self.next < capacity);
        assert(self.count <= capacity);
        self.entries[self.next] = entry;
        self.next = (self.next + 1) % capacity;
        self.count = @min(capacity, self.count + 1);
        assert(self.next < capacity);
        assert(self.count > 0);
    }

    fn recent(self: *const Logs, storage: *[capacity]LogEntry, limit: usize) []const LogEntry {
        assert(self.next < capacity);
        assert(self.count <= capacity);
        const n = @min(self.count, limit);
        const start = self.next + capacity - n;
        for (storage[0..n], 0..) |*entry, i| entry.* = self.entries[(start + i) % capacity];
        assert(n <= self.count);
        assert(n <= limit);
        return storage[0..n];
    }
};

pub const Snapshot = struct {
    repo_path: []const u8,
    db: sqlite.Db,
    seg_dir: []const u8,

    fn deinit(self: *Snapshot, allocator: Allocator) void {
        self.db.close();
        allocator.free(self.repo_path);
        allocator.free(self.seg_dir);
        self.* = undefined;
    }
};

/// Owns loaded repository state independently of transport. All access,
/// including calls to handleRequest, must be serialized by its owner.
pub const Backend = struct {
    allocator: Allocator,
    repos: std.StringArrayHashMapUnmanaged(Snapshot) = .empty,
    logs: Logs = .{},
    active_requests: usize = 0,
    stopping: bool = false,

    pub fn init(allocator: Allocator) Backend {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Backend) void {
        assert(self.active_requests == 0);
        assert(self.repos.count() <= max_repos);
        for (self.repos.keys(), self.repos.values()) |name, *repo| {
            repo.deinit(self.allocator);
            self.allocator.free(name);
        }
        self.repos.deinit(self.allocator);
        self.* = undefined;
    }

    /// Open a dedicated persistent index. `segment_dir`, if relative, is
    /// relative to the repository; the default is `<repo>/.codeidx`.
    /// A new database is empty until refresh. Unload only closes it.
    pub fn loadRepo(self: *Backend, io: Io, name: []const u8, repo_path: []const u8, segment_dir: ?[]const u8) !void {
        assert(self.repos.count() <= max_repos);
        if (name.len == 0 or name.len > max_repo_name_bytes or std.mem.findScalar(u8, name, 0) != null or
            !std.unicode.utf8ValidateSlice(name)) return error.InvalidParams;
        if (self.repos.contains(name)) return error.RepoAlreadyLoaded;
        if (self.repos.count() == max_repos) return error.TooManyRepositories;
        const a = self.allocator;
        const canonical_repo = try canonicalDir(a, io, repo_path);
        errdefer a.free(canonical_repo);
        const segment = segment_dir orelse ".codeidx";
        if (segment.len == 0 or std.mem.findScalar(u8, segment, 0) != null) return error.InvalidPath;
        const output = if (std.fs.path.isAbsolute(segment)) try a.dupe(u8, segment) else try std.fs.path.join(a, &.{ canonical_repo, segment });
        defer a.free(output);
        _ = try Io.Dir.cwd().createDirPathStatus(io, output, private_dir);
        const canonical_segment = try canonicalDir(a, io, output);
        errdefer a.free(canonical_segment);
        if (eql(u8, canonical_repo, canonical_segment)) return error.SegmentDirectoryIsRepoRoot;

        // The graph APIs operate on a whole DB. Key the database by canonical
        // repo path so two repos can use the same artifact directory safely.
        const db_file = "repo-" ++ std.fmt.bytesToHex(digest(canonical_repo), .lower) ++ ".sqlite3";
        const db_path = try std.fs.path.joinZ(a, &.{ canonical_segment, db_file });
        defer a.free(db_path);
        var db = try sqlite.Db.open(db_path);
        errdefer db.close();
        try db.initSchema();
        const retained_name = try a.dupe(u8, name);
        errdefer a.free(retained_name);
        try self.repos.putNoClobber(a, retained_name, .{ .repo_path = canonical_repo, .db = db, .seg_dir = canonical_segment });
        assert(self.repos.contains(name));
        assert(self.repos.count() <= max_repos);
    }

    pub fn unloadRepo(self: *Backend, name: []const u8) !void {
        assert(self.repos.count() <= max_repos);
        var old = self.repos.fetchOrderedRemove(name) orelse return error.RepoNotLoaded;
        assert(!self.repos.contains(old.key));
        old.value.deinit(self.allocator);
        self.allocator.free(old.key);
    }

    fn selectRepo(self: *const Backend, params: Json) !*const Snapshot {
        if (try optionalString(params, "repo")) |name| return self.repos.getPtr(name) orelse error.RepoNotLoaded;
        if (self.repos.count() == 0) return error.RepoNotLoaded;
        if (self.repos.count() != 1) return error.InvalidParams;
        const repo = &self.repos.values()[0];
        assert(std.fs.path.isAbsolute(repo.repo_path));
        assert(std.fs.path.isAbsolute(repo.seg_dir));
        return repo;
    }

    fn record(self: *Backend, io: Io, start: Io.Timestamp, method: ?Method, outcome: []const u8) void {
        assert(outcome.len > 0);
        const elapsed = start.durationTo(Io.Clock.awake.now(io)).toMicroseconds();
        assert(elapsed >= 0);
        self.logs.push(.{
            .unix_ms = Io.Clock.real.now(io).toMilliseconds(),
            .elapsed_us = elapsed,
            .method = method,
            .outcome = outcome,
        });
        // Do not log request content, paths, or credentials.
        log.debug("{s}: {s} ({d} us)", .{ if (method) |m| @tagName(m) else "rpc", outcome, elapsed });
    }

    /// Accept a decoded JSON-RPC 2.0 request and return an owned reply body
    /// (without the LF), or null for a notification. The caller frees the body.
    /// Authentication belongs to the transport and must happen before dispatch.
    pub fn handleRequest(self: *Backend, allocator: Allocator, io: Io, json_req: Json) !?[]u8 {
        assert(self.active_requests == 0);
        const storage = try allocator.alloc(u8, max_body_bytes);
        defer allocator.free(storage);
        var writer: Io.Writer = .fixed(storage);
        if (!try self.handle(allocator, io, json_req, &writer)) return null;
        assert(writer.buffered().len > 0);
        assert(writer.buffered().len <= max_body_bytes);
        return try allocator.dupe(u8, writer.buffered());
    }

    fn handle(self: *Backend, a: Allocator, io: Io, request: Json, writer: *Io.Writer) !bool {
        assert(writer.end == 0);
        assert(self.active_requests == 0);
        self.active_requests += 1;
        defer self.active_requests -= 1;
        const start = Io.Clock.awake.now(io);
        var method: ?Method = null;
        var outcome: []const u8 = "ok";
        defer self.record(io, start, method, outcome);

        const version = field(request, "jsonrpc") orelse .null;
        const method_name = field(request, "method") orelse .null;
        const id = requestId(request);
        if (version != .string or !eql(u8, version.string, rpc_version) or method_name != .string or
            (field(request, "id") != null and id == null))
        {
            outcome = "invalid_request";
            try writeError(writer, .null, RpcError.invalid_request);
            return true;
        }
        method = std.meta.stringToEnum(Method, method_name.string);
        // A notification still dispatches, but its output is discarded.
        var discard: Io.Writer.Discarding = .init(&.{});
        const output = if (id == null) &discard.writer else writer;
        var envelope: std.json.Stringify = .{ .writer = output };
        const params = field(request, "params") orelse .null;
        self.writeResult(a, io, method, params, id orelse .null, &envelope) catch |err| {
            outcome = @errorName(err);
            if (err == error.OutOfMemory or err == error.Canceled) return err;
            if (id == null) return false;
            writer.end = 0;
            writeError(writer, id.?, RpcError.fromError(err)) catch {
                // An unusually large ID can itself prevent the error fitting.
                writer.end = 0;
                try writeError(writer, .null, RpcError.message_too_large);
            };
        };
        assert(self.active_requests == 1);
        assert((id != null) == (writer.end > 0));
        return id != null;
    }

    fn writeResult(self: *Backend, a: Allocator, io: Io, method: ?Method, params: Json, id: Json, json: *std.json.Stringify) !void {
        assert(self.active_requests == 1);
        assert(json.writer.end == 0);
        if (self.stopping) return error.Stopping;
        const operation = method orelse return error.UnknownMethod;
        if (params != .null and params != .object) return error.InvalidParams;
        try json.beginObject();
        try json.objectField("jsonrpc");
        try json.write(rpc_version);
        try json.objectField("id");
        try json.write(id);
        try json.objectField("result");
        try self.dispatch(a, io, operation, params, json);
        try json.endObject();
        if (operation == .stop) self.stopping = true;
        assert(self.active_requests == 1);
        assert(json.indent_level == 0);
    }

    fn dispatch(self: *Backend, a: Allocator, io: Io, method: Method, params: Json, json: *std.json.Stringify) !void {
        assert(self.active_requests == 1);
        assert(self.repos.count() <= max_repos);
        switch (method) {
            .ping => try json.write(.{ .ok = true }),
            .status => try json.write(.{ .running = !self.stopping, .repos = self.repos.keys(), .active_requests = self.active_requests }),
            .load_repo => {
                const name = try requiredString(params, "repo");
                try self.loadRepo(io, name, try requiredString(params, "repo_path"), try optionalString(params, "seg_dir"));
                try json.write(.{ .loaded = name });
            },
            .unload_repo => {
                const name = try requiredString(params, "repo");
                try self.unloadRepo(name);
                try json.write(.{ .unloaded = name });
            },
            .logs => {
                var storage: [Logs.capacity]LogEntry = undefined;
                try json.write(.{ .logs = self.logs.recent(&storage, try size(params, "limit", Logs.capacity)) });
            },
            .stop => try json.write(.{ .stopping = true }),
            .search, .read_file, .find_file, .callers, .imports, .refresh => {
                const repo = try self.selectRepo(params);
                switch (method) {
                    .search => {
                        var result = try codequery.search(a, io, .{ .repo_path = repo.repo_path, .db = &repo.db, .seg_dir = repo.seg_dir }, .{
                            .query = try requiredString(params, "query"),
                            .no_db = try boolean(params, "no_db", false),
                            .exact = try boolean(params, "exact", false),
                            .path_filter = (try optionalString(params, "path_filter")) orelse "",
                            .file_pattern = (try optionalString(params, "file_pattern")) orelse "",
                            .file_type = (try optionalString(params, "file_type")) orelse "",
                            .limit = try size(params, "limit", 30),
                        });
                        defer result.deinit();
                        try writeShared(json, result);
                    },
                    .read_file => {
                        var result = try codequery.readFile(a, io, repo.repo_path, try requiredString(params, "path"), .{
                            .start_line = try size(params, "start_line", 0),
                            .end_line = try size(params, "end_line", 0),
                            .lines = try optionalString(params, "lines"),
                            .full = try boolean(params, "full", false),
                        });
                        defer result.deinit();
                        try writeShared(json, result);
                    },
                    .find_file => {
                        var result = try codequery.findFiles(a, io, &repo.db, repo.repo_path, try requiredString(params, "pattern"), try size(params, "limit", 30));
                        defer result.deinit();
                        try writeShared(json, result);
                    },
                    .callers => {
                        var result = try codequery.findCallers(a, &repo.db, try requiredString(params, "symbol"), try size(params, "limit", 30));
                        defer result.deinit();
                        try writeShared(json, result);
                    },
                    .imports => {
                        var result = try codequery.findImports(a, &repo.db, try requiredString(params, "path"));
                        defer result.deinit();
                        try writeShared(json, result);
                    },
                    .refresh => {
                        const stats = try codeidx.indexRepo(a, io, &repo.db, repo.seg_dir, repo.repo_path, .{ .full = try boolean(params, "full", false) });
                        try json.write(stats);
                    },
                    else => unreachable,
                }
            },
        }
        assert(self.repos.count() <= max_repos);
        assert(!self.stopping);
    }
};

fn canonicalDir(a: Allocator, io: Io, path: []const u8) ![]const u8 {
    if (path.len == 0 or std.mem.findScalar(u8, path, 0) != null) return error.InvalidPath;
    const dir = try Io.Dir.cwd().openDir(io, path, .{});
    defer dir.close(io);
    var buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const canonical = buffer[0..try dir.realPath(io, &buffer)];
    assert(canonical.len > 0);
    assert(std.fs.path.isAbsolute(canonical));
    return a.dupe(u8, canonical);
}

fn writeShared(json: *std.json.Stringify, result: anytype) !void {
    assert(json.indent_level == 1);
    try json.beginWriteRaw();
    try result.write(json.writer, .json);
    json.endWriteRaw();
    assert(json.indent_level == 1);
}

fn digest(text: []const u8) [Sha256.digest_length]u8 {
    var hash: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(text, &hash, .{});
    return hash;
}

fn loopback(port: u16) Io.net.IpAddress {
    return .{ .ip4 = .loopback(port) };
}

fn readFrame(io: Io, stream: Io.net.Stream, storage: []u8) ![]const u8 {
    assert(storage.len == max_message_bytes);
    var reader = stream.reader(io, storage);
    const line = reader.interface.takeDelimiterInclusive('\n') catch |err| switch (err) {
        error.ReadFailed => return reader.err orelse err,
        error.StreamTooLong => return error.MessageTooLarge,
        else => |e| return e,
    };
    assert(line.len <= max_message_bytes);
    assert(line[line.len - 1] == '\n');
    return line[0 .. line.len - 1];
}

fn writeFrame(io: Io, stream: Io.net.Stream, payload: []const u8) !void {
    assert(payload.len <= max_body_bytes);
    assert(std.mem.findScalar(u8, payload, '\n') == null);
    var out = stream.writer(io, &.{});
    const writer = &out.interface;
    writer.writeAll(payload) catch |err| return out.err orelse err;
    writer.writeByte('\n') catch |err| return out.err orelse err;
    writer.flush() catch |err| return out.err orelse err;
    assert(writer.end == 0);
}

pub const Server = struct {
    listener: ?Io.net.Server,
    address: Io.net.IpAddress,
    auth_digest: ?[Sha256.digest_length]u8,

    /// The listener always binds 127.0.0.1. Port zero requests an ephemeral port.
    /// An absent token disables auth; an empty configured token is an error.
    pub fn listen(io: Io, port_: u16, auth_token: ?[]const u8) !Server {
        if (auth_token) |token| {
            if (token.len == 0 or token.len > max_body_bytes or !std.unicode.utf8ValidateSlice(token)) return error.InvalidAuthToken;
        }
        const listener = try loopback(port_).listen(io, .{});
        const address = listener.socket.address;
        assert(address.eql(&loopback(address.getPort())));
        assert(address.getPort() != 0);
        return .{ .listener = listener, .address = address, .auth_digest = if (auth_token) |token| digest(token) else null };
    }

    pub fn port(self: *const Server) u16 {
        return self.address.getPort();
    }

    pub fn deinit(self: *Server, io: Io) void {
        if (self.listener) |*listener| listener.deinit(io);
        self.listener = null;
        if (self.auth_digest) |*secret| std.crypto.secureZero(u8, secret);
        self.auth_digest = null;
    }

    fn authorized(self: *const Server, request: Json) bool {
        const expected = self.auth_digest orelse return true;
        const supplied = field(request, "auth_token") orelse .null;
        const actual = digest(if (supplied == .string) supplied.string else "");
        const match = std.crypto.timing_safe.eql([Sha256.digest_length]u8, expected, actual);
        return match and supplied == .string;
    }

    /// Blocks until an authenticated stop request or an I/O cancellation.
    /// The stop response is flushed before the listener is closed.
    pub fn run(self: *Server, a: Allocator, io: Io, backend: *Backend) !void {
        const listener = if (self.listener) |*l| l else return error.ServerClosed;
        assert(self.address.eql(&loopback(self.port())));
        assert(backend.active_requests == 0);
        defer self.deinit(io);
        const input = try a.alloc(u8, max_message_bytes);
        defer a.free(input);
        const output = try a.alloc(u8, max_body_bytes);
        defer a.free(output);
        while (!backend.stopping) {
            const stream = listener.accept(io) catch |err| switch (err) {
                error.ConnectionAborted, error.BlockedByFirewall => continue,
                else => |e| return e,
            };
            defer stream.close(io);
            self.serve(a, io, backend, stream, input, output) catch |err| switch (err) {
                error.OutOfMemory, error.Canceled => |e| return e,
                error.EndOfStream => {},
                else => log.debug("closing RPC connection: {s}", .{@errorName(err)}),
            };
            assert(backend.active_requests == 0);
        }
    }

    fn serve(self: *const Server, a: Allocator, io: Io, backend: *Backend, stream: Io.net.Stream, input: []u8, output: []u8) !void {
        assert(input.len == max_message_bytes);
        assert(output.len == max_body_bytes);
        var writer: Io.Writer = .fixed(output);
        const start = Io.Clock.awake.now(io);
        const line = readFrame(io, stream, input) catch |err| switch (err) {
            error.MessageTooLarge => {
                backend.record(io, start, null, "message_too_large");
                try writeError(&writer, .null, RpcError.message_too_large);
                return writeFrame(io, stream, writer.buffered());
            },
            else => |e| return e,
        };
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        // Retain numeric IDs verbatim, even when they exceed f64 precision.
        const request = std.json.parseFromSliceLeaky(Json, arena.allocator(), line, .{ .parse_numbers = false }) catch |err| {
            if (err == error.OutOfMemory) return err;
            backend.record(io, start, null, "parse_error");
            try writeError(&writer, .null, RpcError.parse_error);
            return writeFrame(io, stream, writer.buffered());
        };
        if (!self.authorized(request)) {
            backend.record(io, start, null, "unauthorized");
            writeError(&writer, requestId(request) orelse .null, RpcError.unauthorized) catch {
                writer.end = 0;
                try writeError(&writer, .null, RpcError.unauthorized);
            };
        } else if (!try backend.handle(a, io, request, &writer)) return;
        assert(writer.buffered().len > 0);
        try writeFrame(io, stream, writer.buffered());
    }
};

pub const Client = struct {
    port: u16,
    auth_token: ?[]const u8,

    /// Borrows the token for the lifetime of the client.
    pub fn init(port: u16, auth_token: ?[]const u8) Client {
        return .{ .port = port, .auth_token = auth_token };
    }

    /// Send one request and decode its reply. The result owns its allocations;
    /// call deinit on it. JSON-RPC errors are returned as reply objects, while
    /// framing, transport, and response validation failures are Zig errors.
    pub fn call(self: Client, a: Allocator, io: Io, method: []const u8, params: anytype) !std.json.Parsed(Json) {
        if (self.port == 0 or method.len == 0) return error.InvalidParams;
        const id: i64 = 1; // Each call uses a separate connection.
        const storage = try a.alloc(u8, max_message_bytes);
        defer a.free(storage);
        var writer: Io.Writer = .fixed(storage[0..max_body_bytes]);
        std.json.Stringify.value(.{ .jsonrpc = rpc_version, .id = id, .method = method, .params = params, .auth_token = self.auth_token }, .{ .emit_null_optional_fields = false }, &writer) catch return error.MessageTooLarge;

        const stream = try loopback(self.port).connect(io, .{ .mode = .stream, .protocol = .tcp });
        defer stream.close(io);
        try writeFrame(io, stream, writer.buffered());
        const line = try readFrame(io, stream, storage);
        const response = try std.json.parseFromSlice(Json, a, line, .{ .allocate = .alloc_always });
        errdefer response.deinit();
        const version = field(response.value, "jsonrpc") orelse return error.InvalidResponse;
        const reply_id = field(response.value, "id") orelse return error.InvalidResponse;
        const rpc_error = field(response.value, "error");
        const result = field(response.value, "result");
        if (version != .string or !eql(u8, version.string, rpc_version) or (rpc_error == null) == (result == null)) return error.InvalidResponse;
        if (rpc_error) |err| {
            const code = field(err, "code") orelse return error.InvalidResponse;
            const message = field(err, "message") orelse return error.InvalidResponse;
            if (code != .integer or message != .string) return error.InvalidResponse;
        }
        if (reply_id != .integer or reply_id.integer != id) {
            if (reply_id != .null or rpc_error == null) return error.InvalidResponse;
        }
        assert(response.value == .object);
        assert(rpc_error != null or result != null);
        return response;
    }
};

const testing = std.testing;

fn serveTest(server: *Server, backend: *Backend) !void {
    try server.run(testing.allocator, testing.io, backend);
}

fn resultOf(response: Json) !Json {
    if (field(response, "error")) |failure| {
        std.debug.print("unexpected RPC error: {f}\n", .{std.json.fmt(failure, .{})});
        return error.UnexpectedRpcError;
    }
    return field(response, "result") orelse error.MissingRpcResult;
}

fn expectErrorCode(response: Json, code: i32) !void {
    try testing.expect(field(response, "result") == null);
    const failure = field(response, "error") orelse return error.MissingRpcError;
    try testing.expectEqual(@as(i64, code), (field(failure, "code") orelse return error.MissingRpcCode).integer);
}

fn expectReply(client: Client, method: []const u8, params: anytype, expected: anytype) !void {
    const response = try client.call(testing.allocator, testing.io, method, params);
    defer response.deinit();
    const expected_json = try std.json.Stringify.valueAlloc(testing.allocator, expected, .{});
    defer testing.allocator.free(expected_json);
    const actual_json = try std.json.Stringify.valueAlloc(testing.allocator, try resultOf(response.value), .{});
    defer testing.allocator.free(actual_json);
    try testing.expectEqualStrings(expected_json, actual_json);
}

fn expectRemoteError(client: Client, method: []const u8, params: anytype, code: i32) !void {
    const response = try client.call(testing.allocator, testing.io, method, params);
    defer response.deinit();
    try expectErrorCode(response.value, code);
}

fn createFixtureRepo(dir: Io.Dir, io: Io) !void {
    const a = testing.allocator;
    const process: @import("git").ProcessRunner = .{ .io = io };
    var buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const path = buf[0..try dir.realPath(io, &buf)];
    const init = try process.runner().run(a, path, &.{ "init", "--quiet", "--template=", "--initial-branch=main" });
    defer init.deinit(a);
    try testing.expect(init.term.success());
    try dir.createDir(io, "sub", .default_dir);
    try dir.writeFile(io, .{ .sub_path = "sub/dependent.ts", .data = "import { callee } from '../dep';\nfunction enclosing() {\n  callee();\n}\ncallee_suffix();\n" });
    try dir.writeFile(io, .{ .sub_path = "dep.ts", .data = "export function callee() {}\n" });
    try dir.writeFile(io, .{ .sub_path = "notes.txt", .data = "callee in documentation\n" });
    const add = try process.runner().run(a, path, &.{ "add", "--force", "--", "sub/dependent.ts", "dep.ts", "notes.txt" });
    defer add.deinit(a);
    try testing.expect(add.term.success());
}

test "real loopback serves shared queries, refreshes persistent snapshots, enforces auth and stops" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const repo_dir = try tmp.dir.createDirPathOpen(io, "repo", .{});
    defer repo_dir.close(io);
    try createFixtureRepo(repo_dir, io);
    var repo_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const repo_path = repo_buf[0..try repo_dir.realPath(io, &repo_buf)];
    const output = try std.fs.path.join(a, &.{ std.fs.path.dirname(repo_path).?, "direct-segments" });
    defer a.free(output);

    var direct_db = try sqlite.Db.openMemory();
    defer direct_db.close();
    try direct_db.initSchema();
    const expected_stats = try codeidx.indexRepo(a, io, &direct_db, output, repo_path, .{});
    try testing.expectEqual(3, expected_stats.indexed_files);
    try testing.expect(expected_stats.rebuilt_full);

    var backend = Backend.init(a);
    defer backend.deinit();
    try testing.expectError(error.InvalidAuthToken, Server.listen(io, 0, ""));
    const token = "fixture-\"token";
    var server = try Server.listen(io, 0, token);
    defer server.deinit(io);
    const port = server.port();
    try testing.expect(server.address.eql(&loopback(port)));
    var peer = try io.concurrent(serveTest, .{ &server, &backend });
    defer peer.cancel(io) catch {};

    const client = Client.init(port, token);
    const wrong = Client.init(port, "fixture-\"tokeN");
    const missing = Client.init(port, null);
    const load = .{ .repo = "fixture", .repo_path = repo_path };
    try expectRemoteError(wrong, "stop", null, RpcError.unauthorized.code);
    try expectRemoteError(missing, "load_repo", load, RpcError.unauthorized.code);
    try expectReply(client, "ping", null, .{ .ok = true });
    try expectReply(client, "status", null, .{ .running = true, .repos = [0][]const u8{}, .active_requests = 1 });
    try expectReply(client, "load_repo", load, .{ .loaded = "fixture" });
    try expectRemoteError(client, "load_repo", load, -32004);
    try expectReply(client, "status", null, .{ .running = true, .repos = [_][]const u8{"fixture"}, .active_requests = 1 });
    try expectReply(client, "search", .{ .query = "callee" }, .{ .file_groups = [0]codequery.FileGroup{} });
    try expectReply(client, "refresh", .{ .repo = "fixture" }, expected_stats);

    const opts: codequery.SearchOptions = .{ .query = "CALLEE", .exact = true, .file_type = "typescript", .file_pattern = "*.ts", .limit = 2 };
    var direct_result = try codequery.search(a, io, .{ .repo_path = repo_path, .db = &direct_db, .seg_dir = output }, opts);
    defer direct_result.deinit();
    try testing.expectEqual(2, direct_result.file_groups.len);
    try testing.expectEqualSlices(usize, &.{ 1, 3 }, direct_result.file_groups[1].lines);
    try testing.expectEqual(1, direct_result.file_groups[0].definitions.len);
    var direct_json: Io.Writer.Allocating = .init(a);
    defer direct_json.deinit();
    try direct_result.write(&direct_json.writer, .json);

    const search = try client.call(a, io, "search", opts);
    defer search.deinit();
    const wire_result = try std.json.Stringify.valueAlloc(a, try resultOf(search.value), .{});
    defer a.free(wire_result);
    try testing.expectEqualStrings(direct_json.written(), wire_result);

    try expectReply(client, "read_file", .{ .repo = "fixture", .path = "sub/dependent.ts", .lines = "2-3" }, .{
        .path = "sub/dependent.ts",
        .lines = [_][]const u8{ "function enclosing() {", "  callee();" },
        .start_line = 2,
        .end_line = 3,
        .total_lines = 5,
        .truncated = false,
    });
    try expectRemoteError(client, "read_file", .{ .path = "../secret.ts" }, -32602);
    try expectReply(client, "find_file", .{ .pattern = "*.ts", .limit = 1 }, .{ .files = [_][]const u8{"dep.ts"}, .total = 2, .truncated = true });
    try expectReply(client, "callers", .{ .symbol = "callee" }, .{ .symbol = "callee", .callers = [_]codequery.Caller{.{
        .repo = repo_path,
        .file = "sub/dependent.ts",
        .line = 3,
        .column = 0,
        .enclosing_scope = "enclosing",
        .definition_line = 2,
    }} });
    const import_edge: codequery.Import = .{ .repo = repo_path, .file = "sub/dependent.ts", .line = 1, .target = "../dep", .enclosing_scope = "" };
    try expectReply(client, "imports", .{ .path = "dep.ts" }, .{ .path = "dep.ts", .imports = [0]codequery.Import{}, .importedBy = [_]codequery.Import{import_edge} });
    try expectReply(client, "imports", .{ .path = "sub/dependent.ts" }, .{ .path = "sub/dependent.ts", .imports = [_]codequery.Import{import_edge}, .importedBy = [0]codequery.Import{} });

    const history = try client.call(a, io, "logs", .{ .limit = 100 });
    defer history.deinit();
    const entries = (try resultOf(history.value)).object.get("logs").?.array.items;
    try testing.expect(entries.len >= 16);
    try testing.expectEqualStrings("unauthorized", entries[0].object.get("outcome").?.string);
    try testing.expectEqualStrings("unauthorized", entries[1].object.get("outcome").?.string);
    try testing.expect(entries[0].object.get("method").? == .null);
    try testing.expectEqualStrings("imports", entries[entries.len - 1].object.get("method").?.string);
    try testing.expect(entries[entries.len - 1].object.get("elapsed_us").?.integer >= 0);

    try expectReply(client, "unload_repo", .{ .repo = "fixture" }, .{ .unloaded = "fixture" });
    try expectRemoteError(client, "search", opts, -32003);
    try expectReply(client, "status", null, .{ .running = true, .repos = [0][]const u8{}, .active_requests = 1 });
    try expectReply(client, "load_repo", load, .{ .loaded = "fixture" });
    try expectReply(client, "search", opts, .{ .file_groups = direct_result.file_groups });

    const other_dir = try tmp.dir.createDirPathOpen(io, "other", .{});
    defer other_dir.close(io);
    var other_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const other_path = other_buf[0..try other_dir.realPath(io, &other_buf)];
    const shared_segments = try std.fs.path.join(a, &.{ repo_path, ".codeidx" });
    defer a.free(shared_segments);
    try expectReply(client, "load_repo", .{ .repo = "other", .repo_path = other_path, .seg_dir = shared_segments }, .{ .loaded = "other" });
    try expectRemoteError(client, "search", opts, -32602);
    try expectReply(client, "callers", .{ .repo = "other", .symbol = "callee" }, .{ .symbol = "callee", .callers = [0]codequery.Caller{} });
    try expectReply(client, "unload_repo", .{ .repo = "other" }, .{ .unloaded = "other" });

    try repo_dir.writeFile(io, .{ .sub_path = "notes.txt", .data = "freshmarker\n" });
    try expectReply(client, "search", .{ .query = "freshmarker" }, .{ .file_groups = [0]codequery.FileGroup{} });
    const incremental = try client.call(a, io, "refresh", null);
    defer incremental.deinit();
    const refreshed = try resultOf(incremental.value);
    try testing.expect(field(refreshed, "incremental").?.bool);
    try testing.expectEqual(1, field(refreshed, "indexed_files").?.integer);
    try testing.expectEqual(2, field(refreshed, "skipped_files").?.integer);
    try expectReply(client, "search", .{ .query = "freshmarker" }, .{ .file_groups = [_]codequery.FileGroup{.{
        .file = "notes.txt",
        .lines = &.{1},
        .line_texts = &.{"freshmarker"},
        .definitions = &.{},
    }} });
    try expectReply(client, "unload_repo", .{ .repo = "fixture" }, .{ .unloaded = "fixture" });
    try expectReply(client, "stop", null, .{ .stopping = true });
    try peer.await(io);
    try testing.expect(backend.stopping);
    try testing.expectEqual(0, backend.active_requests);
    try testing.expect(server.listener == null);
    try testing.expectError(error.ConnectionRefused, client.call(a, io, "ping", null));
}

fn rawExchange(port: u16, request: []const u8) !std.json.Parsed(Json) {
    const a = testing.allocator;
    const io = testing.io;
    const stream = try loopback(port).connect(io, .{ .mode = .stream, .protocol = .tcp });
    defer stream.close(io);
    var writer = stream.writer(io, &.{});
    try writer.interface.writeAll(request);
    try writer.interface.flush();
    try stream.shutdown(io, .send);
    const input = try a.alloc(u8, max_message_bytes);
    defer a.free(input);
    return std.json.parseFromSlice(Json, a, try readFrame(io, stream, input), .{ .allocate = .alloc_always });
}

test "real loopback enforces message bounds, framing and JSON-RPC envelopes" {
    const a = testing.allocator;
    const io = testing.io;
    var temporary = testing.tmpDir(.{});
    defer temporary.cleanup();
    var path_storage: [Io.Dir.max_path_bytes]u8 = undefined;
    const repo_path = path_storage[0..try temporary.dir.realPath(io, &path_storage)];
    const input = try a.alloc(u8, max_message_bytes);
    defer a.free(input);
    // Quotes double in size when the shared read_file writer serializes them.
    @memset(input[0 .. input.len / 2 + 1], '"');
    try temporary.dir.writeFile(io, .{ .sub_path = "large.txt", .data = input[0 .. input.len / 2 + 1] });

    var backend = Backend.init(a);
    defer backend.deinit();
    var server = try Server.listen(io, 0, null);
    defer server.deinit(io);
    const port = server.port();
    const client = Client.init(port, null);
    var peer = try io.concurrent(serveTest, .{ &server, &backend });
    defer peer.cancel(io) catch {};

    const ping = "{\"jsonrpc\":\"2.0\",\"id\":\"boundary\",\"method\":\"ping\"}";
    @memcpy(input[0..ping.len], ping);
    @memset(input[ping.len..], ' ');
    input[input.len - 1] = '\n';
    const boundary = try rawExchange(port, input);
    defer boundary.deinit();
    try testing.expectEqualStrings("boundary", field(boundary.value, "id").?.string);
    try testing.expect(field(try resultOf(boundary.value), "ok").?.bool);

    input[input.len - 1] = ' ';
    const too_large = try rawExchange(port, input);
    defer too_large.deinit();
    try expectErrorCode(too_large.value, RpcError.message_too_large.code);
    try testing.expect(field(too_large.value, "id").? == .null);
    try testing.expectError(error.MessageTooLarge, client.call(a, io, "ping", .{ .ignored = input }));
    // End-of-stream is not a delimiter; even a complete JSON text must not run.
    try testing.expectError(error.EndOfStream, rawExchange(port, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"stop\"}"));
    const malformed = try rawExchange(port, "{oops}\n");
    defer malformed.deinit();
    try expectErrorCode(malformed.value, RpcError.parse_error.code);
    const invalid = try rawExchange(port, "{\"jsonrpc\":\"2.0\",\"id\":true,\"method\":\"stop\"}\n");
    defer invalid.deinit();
    try expectErrorCode(invalid.value, RpcError.invalid_request.code);
    try expectRemoteError(client, "unknown", null, -32601);
    try expectRemoteError(client, "status", [_]bool{true}, -32602);
    try expectReply(client, "load_repo", .{ .repo = "limits", .repo_path = repo_path }, .{ .loaded = "limits" });
    try expectRemoteError(client, "read_file", .{ .path = "large.txt", .full = true }, RpcError.message_too_large.code);
    // Notifications dispatch without a response, even for mutating methods.
    try testing.expectError(error.EndOfStream, rawExchange(port, "{\"jsonrpc\":\"2.0\",\"method\":\"unload_repo\",\"params\":{\"repo\":\"limits\"}}\n"));
    try expectReply(client, "status", null, .{ .running = true, .repos = [0][]const u8{}, .active_requests = 1 });
    try expectReply(client, "stop", null, .{ .stopping = true });
    try peer.await(io);
}

test "backend reply ownership and ring wraparound" {
    const a = testing.allocator;
    const io = testing.io;
    var backend = Backend.init(a);
    defer backend.deinit();
    for (0..Logs.capacity + 4) |i| {
        backend.logs.push(.{ .unix_ms = @intCast(i), .elapsed_us = 0, .method = .ping, .outcome = "ok" });
    }
    const request = try std.json.parseFromSlice(Json, a, "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"logs\"}", .{});
    const response = blk: {
        defer request.deinit();
        break :blk (try backend.handleRequest(a, io, request.value)) orelse return error.MissingRpcResult;
    };
    defer a.free(response);
    const parsed = try std.json.parseFromSlice(Json, a, response, .{});
    defer parsed.deinit();
    try testing.expect(field(parsed.value, "id").? == .null);
    const entries = field(try resultOf(parsed.value), "logs").?.array.items;
    try testing.expectEqual(Logs.capacity, entries.len);
    for (entries, 4..) |entry, i| try testing.expectEqual(@as(i64, @intCast(i)), field(entry, "unix_ms").?.integer);
    var storage: [Logs.capacity]LogEntry = undefined;
    const recent = backend.logs.recent(&storage, 2);
    try testing.expectEqual(2, recent.len);
    try testing.expectEqual(Logs.capacity + 3, recent[0].unix_ms);
    try testing.expectEqual(Method.logs, recent[1].method.?);
    try testing.expectEqual(0, backend.logs.recent(&storage, 0).len);
    try testing.expectEqual(0, backend.active_requests);
}
