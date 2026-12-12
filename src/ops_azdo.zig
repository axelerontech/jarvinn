//! Azure DevOps Library operations. All scopes and inputs are borrowed; result
//! data is owned by the result. Resource writes make one attempt, never follow
//! redirects, and never write to a pipeline definition.
const std = @import("std");
const providers = @import("providers.zig");
const net = @import("net");
const cred = @import("cred.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const http = std.http;
const assert = std.debug.assert;

pub const max_secure_file_bytes = 10 * 1024 * 1024;
pub const max_records = 1000;
pub const max_response_bytes = 2 * 1024 * 1024;
pub const max_secret_bytes = 64 * 1024;
const max_token_bytes = 4096;
const max_json_depth = 48;
const preview = "api-version=7.1-preview.1";
const api = "api-version=7.1";
const file_endpoint = "distributedtask/securefiles";
const group_endpoint = "distributedtask/variablegroups";

pub const Guid = [36]u8;
pub const AllPipelines = enum { unknown, denied, allowed };
pub const WriteGuard = struct { dry_run: bool = false, confirmed: bool = false };
pub const MutationEffect = enum {
    no_write,
    write_unverified,
    deletion_unverified,
    /// A new GUID is known; no request to delete the old file was sent.
    uploaded_old_retained,
    /// A new GUID is known; a DELETE of the old file may have taken effect.
    uploaded_old_deletion_unverified,
};
pub const Reason = enum {
    invalid_input,
    confirmation_required,
    request_failed,
    resource_limit,
    incomplete_response,
    invalid_response,
    already_exists,
    not_found,
    ambiguous,
    concurrent_change,
    unknown_policy,
    unsupported_resource,
    verification_failed,
};
pub const Failure = struct {
    diagnostic: net.RequestDiagnostic,
    reason: Reason,
    effect: MutationEffect = .no_write,
    new_file_id: ?Guid = null,
    delete_status: ?http.Status = null,
};

pub fn Result(comptime T: type) type {
    return union(enum) {
        success: struct { value: T, arena: std.heap.ArenaAllocator },
        failure: Failure,

        pub fn deinit(self: *@This()) void {
            if (self.* == .success) self.success.arena.deinit();
            self.* = undefined;
        }
    };
}

pub const SecureFile = struct { id: Guid, name: []const u8, modified_on: ?[]const u8 = null };
pub const PipelinePermission = struct { id: u31, authorized: bool };
pub const SecureFilePermissions = struct { all_pipelines: AllPipelines, pipelines: []const PipelinePermission };
pub const UploadResult = struct { file: ?SecureFile, dry_run: bool, input_bytes: usize };
pub const AuthorizationResult = struct {
    file_id: Guid,
    pipeline_id: u31,
    dry_run: bool,
    already_authorized: bool,
    grant_verified: bool,
    all_pipelines: AllPipelines,
};
pub const DeleteResult = struct { file_id: Guid, dry_run: bool, delete_status: ?http.Status = null, deletion_verified: bool = false };
/// Replacement is staged using a different, unoccupied name. Azure does not
/// promise a way to stage two secure files with the same name without overwrite.
/// No automatic cleanup is attempted; a failed replacement can leave both IDs.
pub const Replacement = struct {
    old_file_id: []const u8,
    new_name: []const u8,
    bytes: []const u8,
    guard: WriteGuard = .{},
};
pub const ReplaceResult = struct {
    old_file_id: Guid,
    new_file: ?SecureFile,
    dry_run: bool,
    restored_policy: AllPipelines,
    delete_status: ?http.Status = null,
};
pub const Pipeline = struct { id: u31, name: []const u8, folder: []const u8 };
pub const PipelineSelector = struct { pipeline_id: ?u31 = null, name: ?[]const u8 = null, folder: ?[]const u8 = null };
pub const GroupSelector = union(enum) { id: u31, name: []const u8 };
pub const SecretUpdate = struct { group: GroupSelector, variable_name: []const u8, guard: WriteGuard = .{} };
pub const SecretUpdateResult = struct { group_id: u31, group_name: []const u8, dry_run: bool, verified: bool };

/// The transport must expose response headers, including an empty non-null
/// slice when none are present. Use HttpTransport for a std.http.Client: the
/// generic providers.Transport.fromHttpClient discards headers needed here.
pub const Client = struct {
    org_url: []const u8,
    project: []const u8,
    transport: providers.Transport,
    auth: providers.Auth = .anonymous,

    pub fn listSecureFiles(self: Client, allocator: Allocator) Result([]const SecureFile) {
        return self.run(allocator, []const SecureFile, .GET, .list, listFiles, .{});
    }

    pub fn uploadSecureFile(self: Client, allocator: Allocator, name: []const u8, bytes: []const u8, guard: WriteGuard) Result(UploadResult) {
        return self.run(allocator, UploadResult, .POST, .upload, uploadFile, .{ name, bytes, guard });
    }

    pub fn authorizeSecureFile(self: Client, allocator: Allocator, file_id: []const u8, pipeline_id: u31, guard: WriteGuard) Result(AuthorizationResult) {
        return self.run(allocator, AuthorizationResult, .PATCH, .update, authorizeFile, .{ file_id, pipeline_id, guard });
    }

    pub fn deleteSecureFile(self: Client, allocator: Allocator, file_id: []const u8, guard: WriteGuard) Result(DeleteResult) {
        return self.run(allocator, DeleteResult, .DELETE, .delete, deleteFile, .{ file_id, guard });
    }

    pub fn replaceSecureFile(self: Client, allocator: Allocator, input: Replacement) Result(ReplaceResult) {
        return self.run(allocator, ReplaceResult, .POST, .upload, replaceFile, .{input});
    }

    /// The caller owns `secret` and must deinit it. No returned data contains
    /// the secret; temporary request/response/DOM allocations are scrubbed.
    pub fn updateVariableGroupSecret(self: Client, allocator: Allocator, input: SecretUpdate, secret: *const cred.SecretBuffer) Result(SecretUpdateResult) {
        return self.run(allocator, SecretUpdateResult, .PUT, .update, updateSecret, .{ input, secret });
    }

    pub fn resolvePipeline(self: Client, allocator: Allocator, selector: PipelineSelector) Result(Pipeline) {
        return self.run(allocator, Pipeline, .GET, .read, resolve, .{selector});
    }

    fn run(self: Client, allocator: Allocator, comptime T: type, method: http.Method, op: net.Operation, comptime impl: anytype, args: anytype) Result(T) {
        var wipe: Wiping = .{ .parent = allocator };
        var work = std.heap.ArenaAllocator.init(wipe.allocator());
        defer work.deinit();
        var out = std.heap.ArenaAllocator.init(allocator);
        var s: State = .{
            .a = work.allocator(),
            .out = out.allocator(),
            .client = self,
            .last = .{ .method = method, .operation = op },
        };
        const value = @call(.auto, impl, .{&s} ++ args) catch |err| {
            out.deinit();
            if (err == error.OutOfMemory) return .{ .failure = s.failure(.resource_limit, .resource_exhausted) };
            return .{ .failure = s.err.? };
        };
        assert(s.err == null);
        return .{ .success = .{ .value = value, .arena = out } };
    }
};

pub const listSecureFiles = Client.listSecureFiles;
pub const uploadSecureFile = Client.uploadSecureFile;
pub const authorizeSecureFile = Client.authorizeSecureFile;
pub const deleteSecureFile = Client.deleteSecureFile;
pub const replaceSecureFile = Client.replaceSecureFile;
pub const updateVariableGroupSecret = Client.updateVariableGroupSecret;
pub const resolvePipeline = Client.resolvePipeline;

const Err = error{ Rejected, OutOfMemory };
const Content = enum { json, binary };
const Request = struct {
    body: ?[]const u8 = null,
    content: Content = .json,
    if_match: ?[]const u8 = null,
};
const Reply = struct { body: []const u8, etag: ?[]const u8 };
const State = struct {
    a: Allocator,
    out: Allocator,
    client: Client,
    last: net.RequestDiagnostic,
    err: ?Failure = null,
    effect: MutationEffect = .no_write,
    new_file_id: ?Guid = null,
    delete_status: ?http.Status = null,
    redact: []const u8 = "",

    fn failure(s: *const State, reason: Reason, category: net.Category) Failure {
        var last = s.last;
        if (last.category == null) last.category = category;
        return .{ .diagnostic = last, .reason = reason, .effect = s.effect, .new_file_id = s.new_file_id, .delete_status = s.delete_status };
    }

    fn reject(s: *State, reason: Reason) error{Rejected} {
        const category: net.Category = switch (reason) {
            .invalid_input, .confirmation_required => .invalid_request,
            .resource_limit => .resource_exhausted,
            else => .response_body,
        };
        s.err = s.failure(reason, category);
        return error.Rejected;
    }

    fn guard(s: *State, choice: WriteGuard) Err!void {
        if (!choice.dry_run and !choice.confirmed) return s.reject(.confirmation_required);
        assert(choice.dry_run or choice.confirmed);
    }

    fn url(s: *State, project_scope: bool, path: []const u8, query: []const u8) Err![]const u8 {
        const base = std.mem.trimEnd(u8, s.client.org_url, "/");
        _ = cred.normalizeOrigin(base) catch return s.reject(.invalid_input);
        const uri = std.Uri.parse(base) catch return s.reject(.invalid_input);
        if (uri.query != null or uri.fragment != null or !validBasePath(uri.path)) return s.reject(.invalid_input);
        if (!validName(s.client.project) or eql(s.client.project, ".") or eql(s.client.project, "..") or
            std.mem.findAny(u8, s.client.project, "%/\\") != null) return s.reject(.invalid_input);
        if (!project_scope) return std.fmt.allocPrint(s.a, "{s}/_apis/{s}?{s}", .{ base, path, query });
        const project = try escape(s.a, s.client.project);
        assert(path.len != 0);
        return std.fmt.allocPrint(s.a, "{s}/{s}/_apis/{s}?{s}", .{ base, project, path, query });
    }

    fn request(s: *State, method: http.Method, op: net.Operation, url_: []const u8, input: Request) Err!Reply {
        var wire: Wire = .{ .inner = s.client.transport, .content = input.content, .if_match = input.if_match };
        const provider: providers.ProviderHttp = .{
            .kind = .azdo,
            .configured_origin = s.client.org_url,
            .auth = s.client.auth,
            .max_body_bytes = max_response_bytes,
            .transport = .{ .context = &wire, .fetch_fn = Wire.fetch },
        };
        assert((method == .GET or method == .DELETE) == (input.body == null));
        const result = provider.request(s.a, method, op, url_, input.body);
        s.last = switch (result) {
            .success => |r| .{ .method = method, .operation = op, .http_status = r.status, .request_id = r.request_id, .effect = .unknown },
            .failure => |f| f,
        };
        if (s.last.request_id) |id| if (s.redact.len != 0 and std.mem.find(u8, id.slice(), s.redact) != null) {
            s.last.request_id = null;
        };
        if (method == .DELETE) s.delete_status = s.last.http_status;
        if (method != .GET and s.last.effect != .not_sent) {
            s.effect = if (method == .DELETE)
                (if (s.new_file_id != null) .uploaded_old_deletion_unverified else .deletion_unverified)
            else if (s.new_file_id != null) .uploaded_old_retained else .write_unverified;
        }
        if (result == .failure) return s.reject(.request_failed);
        const response = result.success;
        if (wire.incomplete or response.status == .partial_content or (method == .GET and !wire.headers_seen))
            return s.reject(.incomplete_response);
        if (method == .GET and response.status != .ok) return s.reject(.incomplete_response);
        assert(response.body.len <= max_response_bytes);
        return .{ .body = response.body, .etag = wire.etag };
    }

    fn json(s: *State, reply: Reply) Err!Json {
        if (!boundedJsonDepth(reply.body)) return s.reject(.resource_limit);
        const root = std.json.parseFromSliceLeaky(Json, s.a, reply.body, .{ .parse_numbers = false }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return s.reject(.invalid_response),
        };
        if (root != .object) return s.reject(.invalid_response);
        if (field(root, "continuationToken")) |token| {
            if (!(token == .null or (token == .string and token.string.len == 0))) return s.reject(.incomplete_response);
        }
        if (field(root, "truncated")) |v| if (v != .bool or v.bool) return s.reject(.incomplete_response);
        return root;
    }

    fn entries(s: *State, root: Json) Err![]const Json {
        const values = field(root, "value") orelse return s.reject(.invalid_response);
        if (values != .array) return s.reject(.invalid_response);
        const items = values.array.items;
        if (items.len > max_records) return s.reject(.resource_limit);
        const count = field(root, "count") orelse return s.reject(.incomplete_response);
        if (number(count) != @as(i64, @intCast(items.len))) return s.reject(.incomplete_response);
        if (field(root, "totalCount")) |total| if (number(total) != @as(i64, @intCast(items.len))) return s.reject(.incomplete_response);
        assert(items.len <= max_records);
        return items;
    }
};

/// Augment ProviderHttp's authenticated request without taking ownership away
/// from the transport or retaining its borrowed headers past fetch.
const Wire = struct {
    inner: providers.Transport,
    content: Content,
    if_match: ?[]const u8,
    headers_seen: bool = false,
    incomplete: bool = false,
    etag: ?[]const u8 = null,

    fn fetch(context: *anyopaque, a: Allocator, incoming: net.FetchOptions, diag: *net.RequestDiagnostic) net.FetchError!providers.Transport.Response {
        const self: *Wire = @ptrCast(@alignCast(context));
        assert(incoming.headers.len <= 4);
        assert(incoming.max_redirect_hops == 0);
        var headers: [5]http.Header = undefined;
        @memcpy(headers[0..incoming.headers.len], incoming.headers);
        var len = incoming.headers.len;
        if (self.content == .binary) for (headers[0..len]) |*h| {
            if (eqFold(h.name, "Content-Type")) h.value = "application/octet-stream";
        };
        if (self.if_match) |tag| {
            headers[len] = .{ .name = "If-Match", .value = tag };
            len += 1;
        }
        var options = incoming;
        options.headers = headers[0..len];
        const reply = try self.inner.fetch_fn(self.inner.context, a, options, diag);
        if (reply.headers) |received| {
            self.headers_seen = true;
            for (received) |h| {
                if (eqFold(h.name, "Content-Range") or eqFold(h.name, "x-ms-continuationtoken") or eqFold(h.name, "x-vss-continuationtoken")) {
                    if (std.mem.trim(u8, h.value, " \t").len != 0 or eqFold(h.name, "Content-Range")) self.incomplete = true;
                } else if (eqFold(h.name, "ETag") and options.operation == .read and options.method == .GET) {
                    if (self.etag != null or !validEtag(h.value)) {
                        self.incomplete = true;
                    } else {
                        self.etag = a.dupe(u8, h.value) catch |err| {
                            a.free(reply.body);
                            diag.http_status = reply.status;
                            diag.effect = .unknown;
                            return err;
                        };
                    }
                }
            }
        }
        return reply;
    }
};

fn validEtag(tag: []const u8) bool {
    const quoted = if (std.mem.startsWith(u8, tag, "W/")) tag[2..] else tag;
    if (quoted.len < 2 or quoted.len > max_token_bytes or quoted[0] != '"' or quoted[quoted.len - 1] != '"') return false;
    for (quoted[1 .. quoted.len - 1]) |c| if (!std.ascii.isGraphical(c) or c == '"') return false;
    return true;
}

/// Scrub the entire backing allocation, including unused capacity and old
/// buffers left behind by arena growth. Disallow remap/shrink in place so no
/// discarded suffix can bypass the scrub. HTTP SDK allocations are external.
const Wiping = struct {
    parent: Allocator,

    fn allocator(self: *Wiping) Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = Allocator.noResize, .remap = Allocator.noRemap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, addr: usize) ?[*]u8 {
        const self: *Wiping = @ptrCast(@alignCast(ctx));
        return self.parent.rawAlloc(len, alignment, addr);
    }
    fn free(ctx: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, addr: usize) void {
        const self: *Wiping = @ptrCast(@alignCast(ctx));
        std.crypto.secureZero(u8, bytes);
        self.parent.rawFree(bytes, alignment, addr);
    }
};

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
fn eqFold(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(a, b);
}
fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > max_token_bytes or !std.unicode.utf8ValidateSlice(name)) return false;
    for (name) |c| if (std.ascii.isControl(c)) return false;
    return true;
}
fn asciiName(name: []const u8) bool {
    if (!validName(name)) return false;
    for (name) |c| if (!std.ascii.isAscii(c)) return false;
    return true;
}
fn field(v: Json, name: []const u8) ?Json {
    return if (v == .object) v.object.get(name) else null;
}
fn text(v: Json, name: []const u8) ?[]const u8 {
    const member = field(v, name) orelse return null;
    return if (member == .string and validName(member.string)) member.string else null;
}
fn number(v: Json) ?i64 {
    if (v == .integer) return v.integer;
    if (v != .number_string) return null;
    return std.fmt.parseInt(i64, v.number_string, 10) catch null;
}
fn positiveId(v: Json) ?u31 {
    const n = number(v) orelse return null;
    if (n <= 0 or n > std.math.maxInt(u31)) return null;
    return @intCast(n);
}
fn getBool(v: Json, name: []const u8) ?bool {
    const member = field(v, name) orelse return null;
    return if (member == .bool) member.bool else null;
}
fn guid(s: []const u8) ?Guid {
    if (s.len != 36) return null;
    for (s, 0..) |c, i| switch (i) {
        8, 13, 18, 23 => if (c != '-') return null,
        else => if (!std.ascii.isHex(c)) return null,
    };
    return s[0..36].*;
}
fn validBasePath(component: std.Uri.Component) bool {
    const path = switch (component) {
        .raw => |p| p,
        .percent_encoded => |p| p,
    };
    var parts = std.mem.splitScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (eql(part, ".") or eql(part, "..")) return false;
        for (part) |c| if (!std.ascii.isGraphical(c) or c == '%') return false;
    }
    return true;
}
fn escape(a: Allocator, value: []const u8) Allocator.Error![]const u8 {
    assert(value.len <= max_token_bytes);
    var encoded: std.ArrayList(u8) = .empty;
    try encoded.ensureTotalCapacity(a, value.len * 3);
    const hex = "0123456789ABCDEF";
    for (value) |c| switch (c) {
        'A'...'Z', 'a'...'z', '0'...'9', '-', '.', '_', '~' => encoded.appendAssumeCapacity(c),
        else => encoded.appendSliceAssumeCapacity(&.{ '%', hex[c >> 4], hex[c & 15] }),
    };
    assert(encoded.items.len >= value.len);
    return encoded.items;
}
fn boundedJsonDepth(bytes: []const u8) bool {
    var depth: usize = 0;
    var quoted = false;
    var escaped = false;
    for (bytes) |c| {
        if (quoted) {
            if (escaped) escaped = false else if (c == '\\') escaped = true else if (c == '"') quoted = false;
            continue;
        }
        switch (c) {
            '"' => quoted = true,
            '{', '[' => {
                depth += 1;
                if (depth > max_json_depth) return false;
            },
            '}', ']' => depth -|= 1,
            else => {},
        }
    }
    return true;
}

fn fileResource(s: *State, v: Json) Err!SecureFile {
    const id = guid(text(v, "id") orelse return s.reject(.invalid_response)) orelse return s.reject(.invalid_response);
    const name = text(v, "name") orelse return s.reject(.invalid_response);
    const modified = if (field(v, "modifiedOn") != null)
        text(v, "modifiedOn") orelse return s.reject(.invalid_response)
    else
        null;
    return .{ .id = id, .name = name, .modified_on = modified };
}

fn inventory(s: *State) Err![]SecureFile {
    const url = try s.url(true, file_endpoint, "includeDownloadTickets=false&" ++ preview);
    const root = try s.json(try s.request(.GET, .list, url, .{}));
    const items = try s.entries(root);
    const files = try s.a.alloc(SecureFile, items.len);
    var ids: std.AutoHashMap(Guid, void) = .init(s.a);
    for (items, files) |item, *file| {
        file.* = try fileResource(s, item);
        var canonical = file.id;
        for (&canonical) |*c| c.* = std.ascii.toLower(c.*);
        const entry = try ids.getOrPut(canonical);
        if (entry.found_existing) return s.reject(.invalid_response);
    }
    assert(ids.count() == files.len);
    return files;
}

fn ownFile(s: *State, file: SecureFile) Allocator.Error!SecureFile {
    return .{ .id = file.id, .name = try s.out.dupe(u8, file.name), .modified_on = if (file.modified_on) |v| try s.out.dupe(u8, v) else null };
}

fn listFiles(s: *State) Err![]const SecureFile {
    const files = try inventory(s);
    const result = try s.out.alloc(SecureFile, files.len);
    for (files, result) |from, *to| to.* = try ownFile(s, from);
    assert(result.len <= max_records);
    return result;
}

fn findFile(files: []const SecureFile, id: Guid) ?SecureFile {
    for (files) |file| if (eqFold(&file.id, &id)) return file;
    return null;
}

fn nameExists(files: []const SecureFile, name: []const u8) bool {
    for (files) |file| if (eqFold(file.name, name)) return true;
    return false;
}

fn validUpload(s: *State, name: []const u8, bytes: []const u8) Err!void {
    if (!validName(name) or bytes.len == 0) return s.reject(.invalid_input);
    if (bytes.len > max_secure_file_bytes) return s.reject(.resource_limit);
    assert(bytes.len != 0);
}

fn postFile(s: *State, name: []const u8, bytes: []const u8, before: []const SecureFile) Err!SecureFile {
    assert(!nameExists(before, name));
    assert(bytes.len <= max_secure_file_bytes);
    const query = try std.fmt.allocPrint(s.a, "name={s}&authorizePipelines=false&" ++ preview, .{try escape(s.a, name)});
    const url = try s.url(true, file_endpoint, query);
    const root = try s.json(try s.request(.POST, .upload, url, .{ .body = bytes, .content = .binary }));
    // Recover a fresh GUID even if the remaining response fields are invalid.
    const id = guid(text(root, "id") orelse return s.reject(.invalid_response)) orelse return s.reject(.invalid_response);
    if (findFile(before, id) != null) return s.reject(.verification_failed);
    s.new_file_id = id;
    const file = try fileResource(s, root);
    if (!eql(file.name, name)) return s.reject(.verification_failed);
    return file;
}

fn uploadFile(s: *State, name: []const u8, bytes: []const u8, guard: WriteGuard) Err!UploadResult {
    try s.guard(guard);
    try validUpload(s, name, bytes);
    const files = try inventory(s);
    if (nameExists(files, name)) return s.reject(.already_exists);
    if (guard.dry_run) return .{ .file = null, .dry_run = true, .input_bytes = bytes.len };
    assert(guard.confirmed);
    const file = try postFile(s, name, bytes, files);
    return .{ .file = try ownFile(s, file), .dry_run = false, .input_bytes = bytes.len };
}

fn permissionUrl(s: *State, id: Guid) Err![]const u8 {
    assert(guid(&id) != null);
    const path = try std.fmt.allocPrint(s.a, "pipelines/pipelinepermissions/securefile/{s}", .{&id});
    return s.url(true, path, preview);
}

fn getPermissions(s: *State, id: Guid) Err!SecureFilePermissions {
    const url = try permissionUrl(s, id);
    const root = try s.json(try s.request(.GET, .read, url, .{}));
    if (field(root, "resource")) |resource| {
        const got_id = text(resource, "id") orelse return s.reject(.invalid_response);
        const got_type = text(resource, "type") orelse return s.reject(.invalid_response);
        if (!eqFold(got_id, &id) or !eql(got_type, "securefile")) return s.reject(.verification_failed);
    }
    var all: AllPipelines = .unknown;
    if (field(root, "allPipelines")) |value| {
        const allowed = getBool(value, "authorized") orelse return s.reject(.invalid_response);
        all = if (allowed) .allowed else .denied;
    }
    const array = field(root, "pipelines") orelse return s.reject(.invalid_response);
    if (array != .array) return s.reject(.invalid_response);
    if (array.array.items.len > max_records) return s.reject(.resource_limit);
    const pipelines = try s.a.alloc(PipelinePermission, array.array.items.len);
    for (array.array.items, pipelines) |entry, *out| {
        const id_value = field(entry, "id") orelse return s.reject(.invalid_response);
        out.* = .{ .id = positiveId(id_value) orelse return s.reject(.invalid_response), .authorized = getBool(entry, "authorized") orelse return s.reject(.invalid_response) };
    }
    std.mem.sortUnstable(PipelinePermission, pipelines, {}, struct {
        fn less(_: void, a: PipelinePermission, b: PipelinePermission) bool {
            return a.id < b.id;
        }
    }.less);
    if (pipelines.len > 0) for (pipelines[1..], pipelines[0 .. pipelines.len - 1]) |current, previous| {
        if (current.id == previous.id) return s.reject(.invalid_response);
    };
    return .{ .all_pipelines = all, .pipelines = pipelines };
}

fn patchPermissions(s: *State, id: Guid, all: AllPipelines, changes: []const PipelinePermission) Err!void {
    const payload = struct {
        allPipelines: ?struct { authorized: bool },
        pipelines: []const PipelinePermission,
    }{ .allPipelines = if (all == .unknown) null else .{ .authorized = all == .allowed }, .pipelines = changes };
    assert(changes.len <= max_records);
    const body = try std.json.Stringify.valueAlloc(s.a, payload, .{ .emit_null_optional_fields = false });
    _ = try s.request(.PATCH, .update, try permissionUrl(s, id), .{ .body = body });
}

fn samePermissions(a: SecureFilePermissions, b: SecureFilePermissions, excluding: u31) bool {
    if (a.all_pipelines != b.all_pipelines) return false;
    var j: usize = 0;
    for (a.pipelines) |expected| {
        if (expected.id == excluding) continue;
        if (j < b.pipelines.len and b.pipelines[j].id == excluding) j += 1;
        if (j == b.pipelines.len or !std.meta.eql(b.pipelines[j], expected)) return false;
        j += 1;
    }
    if (j < b.pipelines.len and b.pipelines[j].id == excluding) j += 1;
    return j == b.pipelines.len;
}

fn pipelinePermission(p: SecureFilePermissions, pipeline_id: u31) ?bool {
    for (p.pipelines) |item| if (item.id == pipeline_id) return item.authorized;
    return null;
}

fn authorizeFile(s: *State, raw_id: []const u8, pipeline_id: u31, guard: WriteGuard) Err!AuthorizationResult {
    try s.guard(guard);
    const id = guid(raw_id) orelse return s.reject(.invalid_input);
    if (pipeline_id == 0) return s.reject(.invalid_input);
    if (findFile(try inventory(s), id) == null) return s.reject(.not_found);
    _ = try lookupPipeline(s, pipeline_id);
    const before = try getPermissions(s, id);
    const already = pipelinePermission(before, pipeline_id) == true;
    var result: AuthorizationResult = .{ .file_id = id, .pipeline_id = pipeline_id, .dry_run = guard.dry_run, .already_authorized = already, .grant_verified = already, .all_pipelines = before.all_pipelines };
    if (guard.dry_run or already) return result;
    assert(guard.confirmed);
    if (before.pipelines.len == max_records and pipelinePermission(before, pipeline_id) == null) return s.reject(.resource_limit);
    // The PATCH contains only the requested grant, not even a known broad policy.
    try patchPermissions(s, id, .unknown, &.{.{ .id = pipeline_id, .authorized = true }});
    const after = try getPermissions(s, id);
    if (pipelinePermission(after, pipeline_id) != true or !samePermissions(before, after, pipeline_id)) return s.reject(.verification_failed);
    result.grant_verified = true;
    return result;
}

fn deleteAndVerify(s: *State, id: Guid, retained: ?SecureFile) Err!void {
    assert(guid(&id) != null);
    const path = try std.fmt.allocPrint(s.a, file_endpoint ++ "/{s}", .{&id});
    _ = try s.request(.DELETE, .delete, try s.url(true, path, preview), .{});
    assert(s.delete_status != null);
    if (s.delete_status != .ok and s.delete_status != .no_content) return s.reject(.verification_failed);
    const files = try inventory(s);
    if (findFile(files, id) != null) return s.reject(.verification_failed);
    if (retained) |expected| {
        const found = findFile(files, expected.id) orelse return s.reject(.verification_failed);
        if (!eql(found.name, expected.name) or !optionalTextEqual(found.modified_on, expected.modified_on)) return s.reject(.verification_failed);
    }
}

fn deleteFile(s: *State, raw_id: []const u8, guard: WriteGuard) Err!DeleteResult {
    try s.guard(guard);
    const id = guid(raw_id) orelse return s.reject(.invalid_input);
    if (findFile(try inventory(s), id) == null) return s.reject(.not_found);
    if (guard.dry_run) return .{ .file_id = id, .dry_run = true };
    assert(guard.confirmed);
    try deleteAndVerify(s, id, null);
    return .{ .file_id = id, .dry_run = false, .delete_status = s.delete_status, .deletion_verified = true };
}

fn replaceFile(s: *State, input: Replacement) Err!ReplaceResult {
    try s.guard(input.guard);
    try validUpload(s, input.new_name, input.bytes);
    const id = guid(input.old_file_id) orelse return s.reject(.invalid_input);
    const files = try inventory(s);
    const old = findFile(files, id) orelse return s.reject(.not_found);
    if (nameExists(files, input.new_name)) return s.reject(.already_exists);
    const before = try getPermissions(s, id);
    if (before.all_pipelines == .unknown) return s.reject(.unknown_policy);
    try verifyReplacementProtections(s, old, null);
    if (input.guard.dry_run) return .{ .old_file_id = id, .new_file = null, .dry_run = true, .restored_policy = before.all_pipelines };
    assert(input.guard.confirmed);
    const new = postFile(s, input.new_name, input.bytes, files) catch |err| {
        if (s.new_file_id) |new_id| {
            s.effect = .uploaded_old_retained;
            if (s.err != null) {
                s.err.?.effect = s.effect;
                s.err.?.new_file_id = new_id;
            }
        }
        return err;
    };
    assert(!eqFold(&new.id, &id));
    s.effect = .uploaded_old_retained;
    const old_check = try getPermissions(s, id);
    if (old_check.all_pipelines == .unknown) return s.reject(.unknown_policy);
    if (!samePermissions(before, old_check, 0)) return s.reject(.concurrent_change);
    const now = try inventory(s);
    const old_now = findFile(now, id) orelse return s.reject(.concurrent_change);
    const new_now = findFile(now, new.id) orelse return s.reject(.verification_failed);
    if (!eql(old_now.name, old.name) or !optionalTextEqual(old_now.modified_on, old.modified_on) or !eql(new_now.name, new.name))
        return s.reject(.concurrent_change);
    try verifyReplacementProtections(s, old_now, new_now);
    const destination = try getPermissions(s, new.id);
    if (!restored(before, destination)) {
        var changes: std.ArrayList(PipelinePermission) = .empty;
        try changes.appendSlice(s.a, before.pipelines);
        for (destination.pipelines) |entry| {
            if (!entry.authorized or pipelinePermission(before, entry.id) != null) continue;
            if (changes.items.len == max_records) return s.reject(.resource_limit);
            try changes.append(s.a, .{ .id = entry.id, .authorized = false });
        }
        try patchPermissions(s, new.id, before.all_pipelines, changes.items);
    }
    const old_final = try getPermissions(s, id);
    if (old_final.all_pipelines == .unknown) return s.reject(.unknown_policy);
    if (!samePermissions(before, old_final, 0)) return s.reject(.concurrent_change);
    if (!restored(before, try getPermissions(s, new.id))) return s.reject(.verification_failed);
    // Allocate the caller's result before the destructive step.
    const output_file = try ownFile(s, new_now);
    try deleteAndVerify(s, id, new_now);
    return .{ .old_file_id = id, .new_file = output_file, .dry_run = false, .restored_policy = before.all_pipelines, .delete_status = s.delete_status };
}

fn optionalTextEqual(a: ?[]const u8, b: ?[]const u8) bool {
    return if (a) |value| b != null and eql(value, b.?) else b == null;
}

fn restored(expected: SecureFilePermissions, observed: SecureFilePermissions) bool {
    assert(expected.all_pipelines != .unknown);
    if (observed.all_pipelines != expected.all_pipelines) return false;
    for (expected.pipelines) |entry| if (pipelinePermission(observed, entry.id) != entry.authorized) return false;
    for (observed.pipelines) |entry| if (entry.authorized and pipelinePermission(expected, entry.id) != true) return false;
    return true;
}

fn pipelineResource(s: *State, v: Json) Err!Pipeline {
    const id = positiveId(field(v, "id") orelse return s.reject(.invalid_response)) orelse return s.reject(.invalid_response);
    const name = text(v, "name") orelse return s.reject(.invalid_response);
    const folder = text(v, "folder") orelse return s.reject(.invalid_response);
    if (folder[0] != '\\') return s.reject(.invalid_response);
    return .{ .id = id, .name = name, .folder = folder };
}

fn lookupPipeline(s: *State, id: u31) Err!Pipeline {
    assert(id > 0);
    const path = try std.fmt.allocPrint(s.a, "pipelines/{d}", .{id});
    const root = try s.json(try s.request(.GET, .read, try s.url(true, path, api), .{}));
    const pipeline = try pipelineResource(s, root);
    if (pipeline.id != id) return s.reject(.verification_failed);
    return pipeline;
}

fn resolve(s: *State, input: PipelineSelector) Err!Pipeline {
    if (input.pipeline_id == null and input.name == null) return s.reject(.invalid_input);
    if (input.name) |name| if (!validName(name)) return s.reject(.invalid_input);
    if (input.folder) |folder| if (!validName(folder) or folder[0] != '\\') return s.reject(.invalid_input);
    const selected = if (input.pipeline_id) |id| by_id: {
        if (id == 0) return s.reject(.invalid_input);
        const found = try lookupPipeline(s, id);
        if (input.name) |name| if (!eql(name, found.name)) return s.reject(.not_found);
        if (input.folder) |folder| if (!eql(folder, found.folder)) return s.reject(.not_found);
        break :by_id found;
    } else by_name: {
        const root = try s.json(try s.request(.GET, .list, try s.url(true, "pipelines", api), .{}));
        var candidate: ?Pipeline = null;
        var ids: std.AutoHashMap(u31, void) = .init(s.a);
        for (try s.entries(root)) |entry| {
            const item = try pipelineResource(s, entry);
            if ((try ids.getOrPut(item.id)).found_existing) return s.reject(.invalid_response);
            if (!eqFold(item.name, input.name.?)) continue;
            if (input.folder) |folder| if (!eqFold(folder, item.folder)) continue;
            if (candidate != null) return s.reject(.ambiguous);
            candidate = item;
        }
        const found = candidate orelse return s.reject(.not_found);
        if (!eql(found.name, input.name.?)) return s.reject(.not_found);
        if (input.folder) |folder| if (!eql(folder, found.folder)) return s.reject(.not_found);
        break :by_name found;
    };
    assert(selected.id > 0);
    return .{ .id = selected.id, .name = try s.out.dupe(u8, selected.name), .folder = try s.out.dupe(u8, selected.folder) };
}

/// The permission PATCH can reproduce explicit pipeline grants and denials,
/// not custom Library ACLs, checks, or properties. Refuse to delete when any
/// such protection cannot be ruled out using complete scoped inventories.
fn verifyReplacementProtections(s: *State, old: SecureFile, new: ?SecureFile) Err!void {
    if (new) |file| assert(!eqFold(&old.id, &file.id));
    for ([_]?SecureFile{ old, new }) |maybe_file| {
        const file = maybe_file orelse continue;
        const path = try std.fmt.allocPrint(s.a, file_endpoint ++ "/{s}", .{&file.id});
        const detail = try s.json(try s.request(.GET, .read, try s.url(true, path, "includeDownloadTicket=false&" ++ preview), .{}));
        const actual = try fileResource(s, detail);
        if (!eqFold(&actual.id, &file.id) or !eql(actual.name, file.name) or
            !optionalTextEqual(actual.modified_on, file.modified_on)) return s.reject(.concurrent_change);
        if (field(detail, "properties")) |props| {
            if (props != .object or props.object.count() != 0) return s.reject(.unsupported_resource);
        }
        const query = try std.fmt.allocPrint(s.a, "resourceType=securefile&resourceId={s}&" ++ preview, .{&file.id});
        const checks = try s.json(try s.request(.GET, .list, try s.url(true, "pipelines/checks/configurations", query), .{}));
        if ((try s.entries(checks)).len != 0) return s.reject(.unsupported_resource);
    }
    const project_path = try std.fmt.allocPrint(s.a, "projects/{s}", .{try escape(s.a, s.client.project)});
    const project = try s.json(try s.request(.GET, .read, try s.url(false, project_path, api), .{}));
    const project_id = guid(text(project, "id") orelse return s.reject(.invalid_response)) orelse return s.reject(.invalid_response);
    const project_name = text(project, "name") orelse return s.reject(.invalid_response);
    if ((!eqFold(project_name, s.client.project) and !eqFold(&project_id, s.client.project)) or
        eqFold(&project_id, &old.id)) return s.reject(.verification_failed);
    if (new) |file| if (eqFold(&project_id, &file.id)) return s.reject(.verification_failed);
    const root = try std.fmt.allocPrint(s.a, "Library/{s}", .{&project_id});
    const token = try escape(s.a, root);
    const namespaces = [_]struct { id: []const u8, name: []const u8 }{
        .{ .id = "b7e84409-6553-448a-bbb2-af228e07cbeb", .name = "Library" },
        .{ .id = "101eae8c-1709-47f9-b228-0e476c35b3ba", .name = "DistributedTask" },
    };
    for (namespaces) |ns| {
        const namespace_path = try std.fmt.allocPrint(s.a, "securitynamespaces/{s}", .{ns.id});
        const description = try s.json(try s.request(.GET, .list, try s.url(false, namespace_path, api), .{}));
        const entries = try s.entries(description);
        if (entries.len != 1) return s.reject(.unsupported_resource);
        const shape = entries[0];
        if (!eqFold(text(shape, "namespaceId") orelse "", ns.id) or !eql(text(shape, "name") orelse "", ns.name) or
            !eql(text(shape, "separatorValue") orelse "", "/") or number(field(shape, "structureValue") orelse .null) != 1 or
            number(field(shape, "elementLength") orelse .null) != -1 or getBool(shape, "useTokenTranslator") != false)
            return s.reject(.unsupported_resource);
        const acl_path = try std.fmt.allocPrint(s.a, "accesscontrollists/{s}", .{ns.id});
        const query = try std.fmt.allocPrint(s.a, "token={s}&recurse=true&includeExtendedInfo=false&" ++ api, .{token});
        const acls = try s.json(try s.request(.GET, .list, try s.url(false, acl_path, query), .{}));
        var tokens: std.StringHashMap(void) = .init(s.a);
        for (try s.entries(acls)) |acl| {
            const scope = text(acl, "token") orelse return s.reject(.invalid_response);
            if (!safeAclScope(scope, root)) return s.reject(.unsupported_resource);
            const folded = try std.ascii.allocLowerString(s.a, scope);
            if ((try tokens.getOrPut(folded)).found_existing) return s.reject(.invalid_response);
            if (containsGuid(scope, old.id)) return s.reject(.unsupported_resource);
            if (new) |file| if (containsGuid(scope, file.id)) return s.reject(.unsupported_resource);
        }
    }
}

fn containsGuid(scope: []const u8, id: Guid) bool {
    if (scope.len < id.len) return false;
    for (0..scope.len - id.len + 1) |i| if (eqFold(scope[i..][0..id.len], &id)) return true;
    return false;
}

fn safeAclScope(scope: []const u8, root: []const u8) bool {
    if (!std.mem.startsWith(u8, scope, root)) return false;
    if (scope.len != root.len and scope[root.len] != '/') return false;
    var parts = std.mem.splitScalar(u8, scope, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or eql(part, ".") or eql(part, "..")) return false;
        for (part) |c| if (!std.ascii.isGraphical(c) or std.mem.findScalar(u8, "%\\,?#", c) != null) return false;
    }
    return true;
}

fn groupId(s: *State, group: GroupSelector) Err!u31 {
    switch (group) {
        .id => |id| return if (id > 0) id else s.reject(.invalid_input),
        .name => |name| {
            if (!asciiName(name)) return s.reject(.invalid_input);
            const root = try s.json(try s.request(.GET, .list, try s.url(true, group_endpoint, api), .{}));
            var matching: ?u31 = null;
            var ids: std.AutoHashMap(u31, void) = .init(s.a);
            var exact = false;
            for (try s.entries(root)) |entry| {
                const candidate = text(entry, "name") orelse return s.reject(.invalid_response);
                const id = positiveId(field(entry, "id") orelse .null) orelse return s.reject(.invalid_response);
                if (!asciiName(candidate) or (try ids.getOrPut(id)).found_existing) return s.reject(.ambiguous);
                if (!eqFold(name, candidate)) continue;
                if (matching != null) return s.reject(.ambiguous);
                matching = id;
                exact = eql(candidate, name);
            }
            if (!exact) return s.reject(.not_found);
            assert(matching != null);
            return matching.?;
        },
    }
}

fn groupName(s: *State, root: Json, id: u31) Err![]const u8 {
    if (positiveId(field(root, "id") orelse .null) != id) return s.reject(.verification_failed);
    const name = text(root, "name") orelse return s.reject(.invalid_response);
    if (!eql(text(root, "type") orelse "", "Vsts")) return s.reject(.unsupported_resource);
    const provider = field(root, "providerData") orelse .null;
    if (provider != .null) return s.reject(.unsupported_resource);
    const description = field(root, "description") orelse return s.reject(.invalid_response);
    if (description != .null and description != .string) return s.reject(.invalid_response);
    if (getBool(root, "isShared") == null) return s.reject(.invalid_response);
    const refs = field(root, "variableGroupProjectReferences") orelse return s.reject(.invalid_response);
    if (refs != .array or refs.array.items.len == 0) return s.reject(.invalid_response);
    if (refs.array.items.len > max_records) return s.reject(.resource_limit);
    var project_matches = false;
    for (refs.array.items) |reference| {
        _ = text(reference, "name") orelse return s.reject(.invalid_response);
        const project = field(reference, "projectReference") orelse return s.reject(.invalid_response);
        const project_id = text(project, "id") orelse return s.reject(.invalid_response);
        const project_name = text(project, "name") orelse return s.reject(.invalid_response);
        if (eqFold(project_name, s.client.project) or eqFold(project_id, s.client.project)) project_matches = true;
    }
    if (!project_matches) return s.reject(.verification_failed);
    const vars = field(root, "variables") orelse return s.reject(.invalid_response);
    if (vars != .object) return s.reject(.invalid_response);
    if (vars.object.count() > max_records) return s.reject(.resource_limit);
    for (vars.object.keys(), vars.object.values()) |key, record| {
        if (!asciiName(key) or record != .object) return s.reject(.invalid_response);
        if (field(record, "isReadOnly")) |v| if (v != .bool) return s.reject(.invalid_response);
        if (field(record, "isSecret")) |v| if (v != .bool) return s.reject(.invalid_response);
        const value = field(record, "value") orelse .null;
        if (value != .string and !(value == .null and getBool(record, "isSecret") == true)) return s.reject(.invalid_response);
    }
    return name;
}

fn updateSecret(s: *State, input: SecretUpdate, secret: *const cred.SecretBuffer) Err!SecretUpdateResult {
    try s.guard(input.guard);
    if (!asciiName(input.variable_name)) return s.reject(.invalid_input);
    const value = secret.reveal();
    if (value.len > max_secret_bytes) return s.reject(.resource_limit);
    if (!std.unicode.utf8ValidateSlice(value)) return s.reject(.invalid_input);
    s.redact = value;
    const id = try groupId(s, input.group);
    const path = try std.fmt.allocPrint(s.a, group_endpoint ++ "/{d}", .{id});
    const read_url = try s.url(true, path, api);
    const original = try s.request(.GET, .read, read_url, .{});
    var group = try s.json(original);
    const name = try groupName(s, group, id);
    if (input.group == .name and !eql(name, input.group.name)) return s.reject(.concurrent_change);
    const variables = group.object.getPtr("variables").?;
    var matches: usize = 0;
    for (variables.object.keys()) |key| if (eqFold(key, input.variable_name)) {
        matches += 1;
    };
    if (matches > 1) return s.reject(.ambiguous);
    const target = variables.object.getPtr(input.variable_name) orelse return s.reject(.not_found);
    if (getBool(target.*, "isReadOnly") == true) return s.reject(.unsupported_resource);
    assert(matches == 1);
    var result: SecretUpdateResult = .{ .group_id = id, .group_name = try s.out.dupe(u8, name), .dry_run = input.guard.dry_run, .verified = false };
    if (input.guard.dry_run) return result;
    assert(input.guard.confirmed);
    const latest = try s.request(.GET, .read, read_url, .{});
    if (!optionalTextEqual(original.etag, latest.etag) or !jsonEqual(group, try s.json(latest))) return s.reject(.concurrent_change);

    omitHidden(variables, input.variable_name);
    try target.object.put(s.a, "isSecret", .{ .bool = true });
    try target.object.put(s.a, "value", .{ .string = value });
    const put_url = try s.url(false, path, api);
    {
        const encoded = try std.json.Stringify.valueAlloc(s.a, group, .{});
        defer std.crypto.secureZero(u8, encoded);
        if (encoded.len > max_response_bytes + max_secret_bytes * 6) return s.reject(.resource_limit);
        // Clear the exact wire payload as soon as the synchronous request ends.
        var body = try cred.SecretBuffer.init(s.a, encoded);
        defer body.deinit();
        _ = try s.request(.PUT, .update, put_url, .{ .body = body.reveal(), .if_match = latest.etag });
        if (s.last.http_status != .ok) return s.reject(.verification_failed);
    }

    var after = try s.json(try s.request(.GET, .read, read_url, .{}));
    _ = try groupName(s, after, id);
    const observed = after.object.getPtr("variables").?;
    const actual = observed.object.get(input.variable_name) orelse return s.reject(.verification_failed);
    if (getBool(actual, "isSecret") != true) return s.reject(.verification_failed);
    const actual_value = field(actual, "value") orelse .null;
    // Hidden value representation confirms metadata only, not the secret bytes.
    if (actual_value == .string and !eql(actual_value.string, value)) return s.reject(.verification_failed);
    if (!objectEqualExcept(target.*, actual, &.{"value"})) return s.reject(.verification_failed);
    omitHidden(observed, input.variable_name);
    if (!objectEqualExcept(variables.*, observed.*, &.{input.variable_name}) or
        !objectEqualExcept(group, after, &.{ "variables", "modifiedOn", "modifiedBy" })) return s.reject(.verification_failed);
    result.verified = true;
    return result;
}

fn omitHidden(variables: *Json, target: []const u8) void {
    assert(variables.* == .object);
    for (variables.object.keys(), variables.object.values()) |key, *record| {
        if (eql(key, target) or getBool(record.*, "isSecret") != true) continue;
        if (field(record.*, "value")) |value| if (value == .null) {
            const removed = record.object.orderedRemove("value");
            assert(removed);
            assert(field(record.*, "value") == null);
        };
    }
}

fn jsonEqual(a: Json, b: Json) bool {
    if (std.meta.activeTag(a) != std.meta.activeTag(b)) return false;
    return switch (a) {
        .null => true,
        .bool => a.bool == b.bool,
        .integer => a.integer == b.integer,
        .float => a.float == b.float,
        .string => eql(a.string, b.string),
        .number_string => eql(a.number_string, b.number_string),
        .array => arrays: {
            if (a.array.items.len != b.array.items.len) break :arrays false;
            for (a.array.items, b.array.items) |x, y| if (!jsonEqual(x, y)) break :arrays false;
            break :arrays true;
        },
        .object => objectEqualExcept(a, b, &.{}),
    };
}
fn skipped(key: []const u8, except: []const []const u8) bool {
    for (except) |skip| if (eql(key, skip)) return true;
    return false;
}
fn objectEqualExcept(a: Json, b: Json, except: []const []const u8) bool {
    assert(a == .object);
    assert(b == .object);
    var remaining = b.object.count();
    for (except) |key| if (b.object.contains(key)) {
        remaining -= 1;
    };
    for (a.object.keys(), a.object.values()) |key, member| {
        if (skipped(key, except)) continue;
        const other = b.object.get(key) orelse return false;
        if (!jsonEqual(member, other)) return false;
        remaining -= 1;
    }
    return remaining == 0;
}

pub const max_p12_bytes = 4 * 1024 * 1024;
pub const max_profile_bytes = 4 * 1024 * 1024;
pub const max_plist_bytes = 1024 * 1024;
pub const max_profiles = 64;
pub const max_total_profile_bytes = 32 * 1024 * 1024;
const max_plist_depth = 32;
const max_plist_nodes = 8192;

pub const SigningAssets = struct { pkcs12: []const u8, mobileprovisions: []const []const u8 };
pub const SigningProfile = struct {
    name: []const u8,
    uuid: Guid,
    team_identifier: []const u8,
    expiration_date: []const u8,
    application_identifier: []const u8,
    bundle_identifier: []const u8,
};
pub const SigningPreflight = struct {
    profiles: []const SigningProfile,
    arena: std.heap.ArenaAllocator,

    pub fn deinit(self: *SigningPreflight) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
pub const SigningError = Allocator.Error || error{ AssetLimit, InvalidPkcs12, InvalidProvisioningCms, InvalidPlist, InvalidProfile, DuplicateProfile };

/// Offline structure/metadata inspection only. Does not verify CMS signatures
/// or Apple trust, decrypt the PFX, match private keys, or assert current expiry.
pub fn preflightSigningAssets(allocator: Allocator, input: SigningAssets) SigningError!SigningPreflight {
    if (input.pkcs12.len > max_p12_bytes or input.mobileprovisions.len > max_profiles) return error.AssetLimit;
    if (input.mobileprovisions.len == 0) return error.InvalidProfile;
    var aggregate: usize = 0;
    for (input.mobileprovisions) |bytes| {
        if (bytes.len > max_profile_bytes) return error.AssetLimit;
        aggregate += bytes.len;
        if (aggregate > max_total_profile_bytes) return error.AssetLimit;
    }
    inspectPfx(input.pkcs12) catch return error.InvalidPkcs12;
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();
    const profiles = try a.alloc(SigningProfile, input.mobileprovisions.len);
    for (input.mobileprovisions, profiles, 0..) |bytes, *profile, i| {
        const attached = extractCms(bytes) catch return error.InvalidProvisioningCms;
        if (attached.len > max_plist_bytes) return error.AssetLimit;
        var scratch = std.heap.ArenaAllocator.init(allocator);
        defer scratch.deinit();
        const root = try readPlist(scratch.allocator(), attached);
        profile.* = try signingProfile(a, root);
        for (profiles[0..i]) |earlier| if (eqFold(&profile.uuid, &earlier.uuid)) return error.DuplicateProfile;
    }
    assert(profiles.len == input.mobileprovisions.len);
    return .{ .profiles = profiles, .arena = arena };
}

const DerError = error{InvalidDer};
const Der = struct {
    tail: []const u8,
    const Element = struct { tag: u8, data: []const u8 };

    fn next(self: *Der) DerError!Element {
        const bytes = self.tail;
        if (bytes.len < 2 or bytes[0] == 0 or bytes[0] & 0x1f == 0x1f) return error.InvalidDer;
        var i: usize = 2;
        var len: usize = bytes[1];
        if (len >= 128) {
            const n = len & 127;
            if (n == 0 or n > 4 or bytes.len < i + n or bytes[i] == 0) return error.InvalidDer;
            len = 0;
            for (bytes[i..][0..n]) |b| len = (len << 8) | b;
            if (len < 128) return error.InvalidDer;
            i += n;
        }
        if (len > bytes.len - i) return error.InvalidDer;
        const end = i + len;
        self.tail = bytes[end..];
        assert(self.tail.len < bytes.len);
        return .{ .tag = bytes[0], .data = bytes[i..end] };
    }
    fn take(self: *Der, tag: u8) DerError![]const u8 {
        const element = try self.next();
        if (element.tag != tag) return error.InvalidDer;
        return element.data;
    }
    fn optional(self: *Der, tag: u8) DerError!?[]const u8 {
        if (self.tail.len == 0 or self.tail[0] != tag) return null;
        return try self.take(tag);
    }
    fn requireEnd(self: Der) DerError!void {
        if (self.tail.len != 0) return error.InvalidDer;
    }
    fn whole(bytes: []const u8, tag: u8) DerError![]const u8 {
        var stream: Der = .{ .tail = bytes };
        const result = try stream.take(tag);
        try stream.requireEnd();
        assert(result.len < bytes.len);
        return result;
    }
    fn unsigned(self: *Der) DerError!u32 {
        const bytes = try self.take(2);
        if (bytes.len == 0 or bytes.len > 5 or bytes[0] >= 128) return error.InvalidDer;
        if (bytes.len > 1 and bytes[0] == 0 and bytes[1] < 128) return error.InvalidDer;
        if (bytes.len == 5 and bytes[0] != 0) return error.InvalidDer;
        var n: u32 = 0;
        for (bytes) |b| n = (n << 8) | b;
        return n;
    }
};

const oid_data = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
const oid_signed_data = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";
const oid_encrypted_data = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x06";

fn contentInfo(body: []const u8, expected_oid: []const u8) DerError![]const u8 {
    var fields: Der = .{ .tail = body };
    if (!eql(try fields.take(6), expected_oid)) return error.InvalidDer;
    const content = try fields.take(0xa0);
    try fields.requireEnd();
    return content;
}

fn derAlgorithm(bytes: []const u8) DerError!void {
    var fields: Der = .{ .tail = bytes };
    const oid = try fields.take(6);
    if (!validOid(oid)) return error.InvalidDer;
    if (fields.tail.len != 0) _ = try fields.next(); // optional parameters
    try fields.requireEnd();
}

fn validOid(oid: []const u8) bool {
    if (oid.len == 0 or oid.len > 128) return false;
    var starts = true;
    for (oid) |b| {
        if (starts and b == 0x80) return false;
        starts = b & 0x80 == 0;
    }
    return starts;
}

fn extractCms(bytes: []const u8) DerError![]const u8 {
    const signed = try contentInfo(try Der.whole(bytes, 0x30), oid_signed_data);
    var fields: Der = .{ .tail = try Der.whole(signed, 0x30) };
    const version = try fields.unsigned();
    if (version < 1 or version > 5) return error.InvalidDer;
    var digests: Der = .{ .tail = try fields.take(0x31) };
    if (digests.tail.len == 0) return error.InvalidDer;
    while (digests.tail.len != 0) try derAlgorithm(try digests.take(0x30));
    const encap = try contentInfo(try fields.take(0x30), oid_data);
    const payload = try Der.whole(encap, 4);
    _ = try fields.optional(0xa0); // certificates
    _ = try fields.optional(0xa1); // CRLs
    var signers: Der = .{ .tail = try fields.take(0x31) };
    if (signers.tail.len == 0) return error.InvalidDer;
    while (signers.tail.len != 0) if ((try signers.take(0x30)).len == 0) return error.InvalidDer;
    try fields.requireEnd();
    assert(payload.len < bytes.len);
    return payload;
}

fn inspectPfx(bytes: []const u8) DerError!void {
    var fields: Der = .{ .tail = try Der.whole(bytes, 0x30) };
    if (try fields.unsigned() != 3) return error.InvalidDer;
    const auth_data = try contentInfo(try fields.take(0x30), oid_data);
    const safe_bytes = try Der.whole(auth_data, 4);
    var entries: Der = .{ .tail = try Der.whole(safe_bytes, 0x30) };
    if (entries.tail.len == 0) return error.InvalidDer;
    while (entries.tail.len != 0) {
        var item: Der = .{ .tail = try entries.take(0x30) };
        const oid = try item.take(6);
        const content = try item.take(0xa0);
        try item.requireEnd();
        if (eql(oid, oid_data)) {
            const octets = try Der.whole(content, 4);
            var bags: Der = .{ .tail = try Der.whole(octets, 0x30) };
            while (bags.tail.len != 0) {
                var bag: Der = .{ .tail = try bags.take(0x30) };
                if (!validOid(try bag.take(6))) return error.InvalidDer;
                var value: Der = .{ .tail = try bag.take(0xa0) };
                _ = try value.next();
                try value.requireEnd();
                _ = try bag.optional(0x31); // attributes
                try bag.requireEnd();
            }
        } else if (eql(oid, oid_encrypted_data)) {
            var encrypted: Der = .{ .tail = try Der.whole(content, 0x30) };
            const version = try encrypted.unsigned();
            if (version != 0 and version != 2) return error.InvalidDer;
            var eci: Der = .{ .tail = try encrypted.take(0x30) };
            if (!eql(try eci.take(6), oid_data)) return error.InvalidDer;
            try derAlgorithm(try eci.take(0x30));
            if ((try eci.take(0x80)).len == 0) return error.InvalidDer;
            try eci.requireEnd();
            _ = try encrypted.optional(0xa1);
            try encrypted.requireEnd();
        } else return error.InvalidDer;
    }
    if (try fields.optional(0x30)) |raw_mac| {
        var mac: Der = .{ .tail = raw_mac };
        var digest: Der = .{ .tail = try mac.take(0x30) };
        try derAlgorithm(try digest.take(0x30));
        if ((try digest.take(4)).len == 0) return error.InvalidDer;
        try digest.requireEnd();
        if ((try mac.take(4)).len == 0) return error.InvalidDer;
        if (mac.tail.len != 0 and try mac.unsigned() == 0) return error.InvalidDer;
        try mac.requireEnd();
    }
    try fields.requireEnd();
}

const Plist = union(enum) {
    dict: std.StringHashMapUnmanaged(Plist),
    array: []const Plist,
    string: []const u8,
    date: []const u8,
    other,

    fn get(self: Plist, key: []const u8) ?Plist {
        return if (self == .dict) self.dict.get(key) else null;
    }
    fn stringAt(self: Plist, key: []const u8) ?[]const u8 {
        const v = self.get(key) orelse return null;
        return if (v == .string and validName(v.string)) v.string else null;
    }
};

const Xml = struct {
    tail: []const u8,
    a: Allocator,
    nodes: usize = 0,
    const ws = " \t\r\n";

    fn eat(self: *Xml, prefix: []const u8) bool {
        if (!std.mem.startsWith(u8, self.tail, prefix)) return false;
        self.tail = self.tail[prefix.len..];
        return true;
    }
    fn space(self: *Xml) void {
        self.tail = std.mem.trimStart(u8, self.tail, ws);
    }
    fn misc(self: *Xml) SigningError!void {
        while (true) {
            self.space();
            if (!self.eat("<!--")) return;
            const end = std.mem.find(u8, self.tail, "--") orelse return error.InvalidPlist;
            self.tail = self.tail[end..];
            if (!self.eat("-->")) return error.InvalidPlist;
        }
    }
    fn close(self: *Xml, name: []const u8) SigningError!void {
        if (!self.eat("</") or !self.eat(name)) return error.InvalidPlist;
        self.space();
        if (!self.eat(">")) return error.InvalidPlist;
    }
    fn attribute(self: *Xml, name: []const u8) SigningError![]const u8 {
        if (!self.eat(name)) return error.InvalidPlist;
        self.space();
        if (!self.eat("=")) return error.InvalidPlist;
        self.space();
        if (self.tail.len == 0 or (self.tail[0] != '"' and self.tail[0] != '\'')) return error.InvalidPlist;
        const quote = self.tail[0];
        const end = std.mem.findScalar(u8, self.tail[1..@min(129, self.tail.len)], quote) orelse return error.InvalidPlist;
        const value = self.tail[1..][0..end];
        self.tail = self.tail[end + 2 ..];
        return value;
    }
    fn separated(self: *Xml) bool {
        const before = self.tail.len;
        self.space();
        return self.tail.len < before;
    }
    fn declaration(self: *Xml) SigningError!void {
        if (!self.separated() or !eql(try self.attribute("version"), "1.0")) return error.InvalidPlist;
        var space_after = self.separated();
        if (space_after and std.mem.startsWith(u8, self.tail, "encoding")) {
            if (!eqFold(try self.attribute("encoding"), "UTF-8")) return error.InvalidPlist;
            space_after = self.separated();
        }
        if (space_after and std.mem.startsWith(u8, self.tail, "standalone")) {
            const flag = try self.attribute("standalone");
            if (!eql(flag, "yes") and !eql(flag, "no")) return error.InvalidPlist;
            self.space();
        }
        if (!self.eat("?>")) return error.InvalidPlist;
    }
    fn node(self: *Xml, depth: usize) SigningError!Plist {
        if (depth > max_plist_depth or self.nodes >= max_plist_nodes) return error.AssetLimit;
        self.nodes += 1;
        try self.misc();
        if (!self.eat("<")) return error.InvalidPlist;
        const end = std.mem.findAny(u8, self.tail, ws ++ "/>") orelse return error.InvalidPlist;
        const name = self.tail[0..end];
        self.tail = self.tail[end..];
        self.space();
        const empty = self.eat("/>");
        if (!empty and !self.eat(">")) return error.InvalidPlist;
        if (eql(name, "dict")) {
            var map: std.StringHashMapUnmanaged(Plist) = .empty;
            if (!empty) while (true) {
                try self.misc();
                if (std.mem.startsWith(u8, self.tail, "</")) break;
                if (!self.eat("<key")) return error.InvalidPlist;
                self.space();
                if (!self.eat(">")) return error.InvalidPlist;
                const key = try self.characters("key");
                if (!validName(key)) return error.InvalidPlist;
                if (map.contains(key)) return error.InvalidPlist;
                const value = try self.node(depth + 1);
                try map.putNoClobber(self.a, key, value);
            };
            if (!empty) try self.close(name);
            return .{ .dict = map };
        }
        if (eql(name, "array")) {
            var values: std.ArrayList(Plist) = .empty;
            if (!empty) while (true) {
                try self.misc();
                if (std.mem.startsWith(u8, self.tail, "</")) break;
                try values.append(self.a, try self.node(depth + 1));
            };
            if (!empty) try self.close(name);
            return .{ .array = values.items };
        }
        if (eql(name, "string")) return .{ .string = if (empty) "" else try self.characters(name) };
        if (eql(name, "date")) {
            if (empty) return error.InvalidPlist;
            return .{ .date = try self.characters(name) };
        }
        if (eql(name, "true") or eql(name, "false")) {
            if (!empty) {
                self.space();
                try self.close(name);
            }
            return .other;
        }
        if (eql(name, "data") or eql(name, "integer") or eql(name, "real")) {
            if (!empty) _ = try self.characters(name);
            return .other;
        }
        return error.InvalidPlist;
    }
    fn characters(self: *Xml, name: []const u8) SigningError![]const u8 {
        const end = std.mem.findScalar(u8, self.tail, '<') orelse return error.InvalidPlist;
        const raw = self.tail[0..end];
        self.tail = self.tail[end..];
        try self.close(name);
        if (std.mem.find(u8, raw, "]]>") != null) return error.InvalidPlist;
        if (std.mem.findScalar(u8, raw, '&') == null) return raw;
        const buf = try self.a.alloc(u8, raw.len);
        var i: usize = 0;
        var n: usize = 0;
        while (i < raw.len) {
            if (raw[i] != '&') {
                buf[n] = raw[i];
                n += 1;
                i += 1;
                continue;
            }
            const from = i + 1;
            const stop = @min(raw.len, from + 12);
            const end_entity = std.mem.findScalar(u8, raw[from..stop], ';') orelse return error.InvalidPlist;
            const cp = try xmlEntity(raw[from..][0..end_entity]);
            n += std.unicode.utf8Encode(cp, buf[n..]) catch return error.InvalidPlist;
            i = from + end_entity + 1;
        }
        assert(n <= raw.len);
        return buf[0..n];
    }
};

fn xmlEntity(entity: []const u8) SigningError!u21 {
    if (eql(entity, "amp")) return '&';
    if (eql(entity, "lt")) return '<';
    if (eql(entity, "gt")) return '>';
    if (eql(entity, "quot")) return '"';
    if (eql(entity, "apos")) return '\'';
    if (entity.len < 2 or entity[0] != '#') return error.InvalidPlist;
    const is_hex = entity[1] == 'x';
    const digits = if (is_hex) entity[2..] else entity[1..];
    if (digits.len == 0) return error.InvalidPlist;
    for (digits) |c| if (!(if (is_hex) std.ascii.isHex(c) else std.ascii.isDigit(c))) return error.InvalidPlist;
    const cp = std.fmt.parseInt(u21, digits, if (is_hex) 16 else 10) catch return error.InvalidPlist;
    if (!xmlChar(cp)) return error.InvalidPlist;
    return cp;
}
fn xmlChar(cp: u21) bool {
    return switch (cp) {
        9, 10, 13, 0x20...0xd7ff, 0xe000...0xfffd, 0x10000...0x10ffff => true,
        else => false,
    };
}

fn readPlist(a: Allocator, payload: []const u8) SigningError!Plist {
    const view = std.unicode.Utf8View.init(payload) catch return error.InvalidPlist;
    var codepoints = view.iterator();
    while (codepoints.nextCodepoint()) |cp| if (!xmlChar(cp)) return error.InvalidPlist;
    var xml: Xml = .{ .tail = payload, .a = a };
    _ = xml.eat("\xef\xbb\xbf");
    xml.space();
    if (xml.eat("<?xml")) try xml.declaration();
    try xml.misc();
    if (xml.eat("<!DOCTYPE")) {
        // Recognize only Apple's normal declaration; do not resolve it or
        // accept entity declarations/internal subsets.
        xml.space();
        if (!xml.eat("plist")) return error.InvalidPlist;
        xml.space();
        if (!xml.eat("PUBLIC")) return error.InvalidPlist;
        xml.space();
        if (!xml.eat("\"-//Apple//DTD PLIST 1.0//EN\"") and !xml.eat("'-//Apple//DTD PLIST 1.0//EN'")) return error.InvalidPlist;
        xml.space();
        if (!xml.eat("\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"") and
            !xml.eat("'http://www.apple.com/DTDs/PropertyList-1.0.dtd'")) return error.InvalidPlist;
        xml.space();
        if (!xml.eat(">")) return error.InvalidPlist;
    }
    try xml.misc();
    if (!xml.eat("<plist") or xml.tail.len == 0 or std.mem.findScalar(u8, Xml.ws, xml.tail[0]) == null) return error.InvalidPlist;
    xml.space();
    if (!xml.eat("version")) return error.InvalidPlist;
    xml.space();
    if (!xml.eat("=")) return error.InvalidPlist;
    xml.space();
    if (!xml.eat("\"1.0\"") and !xml.eat("'1.0'")) return error.InvalidPlist;
    xml.space();
    if (!xml.eat(">")) return error.InvalidPlist;
    const value = try xml.node(0);
    try xml.misc();
    try xml.close("plist");
    try xml.misc();
    if (xml.tail.len != 0 or value != .dict) return error.InvalidPlist;
    assert(xml.nodes <= max_plist_nodes);
    return value;
}

fn signingProfile(a: Allocator, root: Plist) SigningError!SigningProfile {
    const name = root.stringAt("Name") orelse return error.InvalidProfile;
    const uuid = guid(root.stringAt("UUID") orelse return error.InvalidProfile) orelse return error.InvalidProfile;
    const team_array = root.get("TeamIdentifier") orelse return error.InvalidProfile;
    if (team_array != .array or team_array.array.len != 1 or team_array.array[0] != .string) return error.InvalidProfile;
    const team = team_array.array[0].string;
    if (!appleToken(team)) return error.InvalidProfile;
    const expiration = root.get("ExpirationDate") orelse return error.InvalidProfile;
    if (expiration != .date or !validDate(expiration.date)) return error.InvalidProfile;
    const ents = root.get("Entitlements") orelse return error.InvalidProfile;
    if (ents.get("com.apple.developer.team-identifier")) |declared| if (declared != .string or !eql(team, declared.string)) return error.InvalidProfile;
    const application = ents.stringAt("application-identifier") orelse return error.InvalidProfile;
    const prefix, const bundle = std.mem.cutScalar(u8, application, '.') orelse return error.InvalidProfile;
    if (!appleToken(prefix)) return error.InvalidProfile;
    if (!eql(prefix, team)) {
        const prefixes = root.get("ApplicationIdentifierPrefix") orelse return error.InvalidProfile;
        if (prefixes != .array) return error.InvalidProfile;
        for (prefixes.array) |entry| {
            if (entry == .string and eql(entry.string, prefix)) break;
        } else return error.InvalidProfile;
    }
    var pieces = std.mem.splitScalar(u8, bundle, '.');
    while (pieces.next()) |piece| {
        if (eql(piece, "*") and pieces.index == null) break;
        if (!appleToken(piece)) return error.InvalidProfile;
    }
    assert(bundle.len < application.len);
    return .{
        .name = try a.dupe(u8, name),
        .uuid = uuid,
        .team_identifier = try a.dupe(u8, team),
        .expiration_date = try a.dupe(u8, expiration.date),
        .application_identifier = try a.dupe(u8, application),
        .bundle_identifier = try a.dupe(u8, bundle),
    };
}
fn appleToken(s: []const u8) bool {
    if (s.len == 0 or s.len > max_token_bytes) return false;
    for (s) |c| if (!std.ascii.isAlphanumeric(c) and c != '-') return false;
    return true;
}
fn validDate(s: []const u8) bool {
    if (s.len != 20) return false;
    for (s, 0..) |c, i| {
        const valid = switch (i) {
            4, 7 => c == '-',
            10 => c == 'T',
            13, 16 => c == ':',
            19 => c == 'Z',
            else => std.ascii.isDigit(c),
        };
        if (!valid) return false;
    }
    const year = std.fmt.parseInt(u16, s[0..4], 10) catch unreachable;
    const month = std.fmt.parseInt(u8, s[5..7], 10) catch unreachable;
    const day = std.fmt.parseInt(u8, s[8..10], 10) catch unreachable;
    const hour = std.fmt.parseInt(u8, s[11..13], 10) catch unreachable;
    const minute = std.fmt.parseInt(u8, s[14..16], 10) catch unreachable;
    const second = std.fmt.parseInt(u8, s[17..19], 10) catch unreachable;
    if (year == 0 or month == 0 or month > 12 or day == 0 or hour > 23 or minute > 59 or second > 59) return false;
    const leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0);
    const days = [_]u8{ 31, if (leap) 29 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    return day <= days[month - 1];
}

/// Header-preserving, single-attempt std.http transport. Keep the adapter and
/// client alive for the Client's lifetime. Calls using an adapter must be
/// serialized so its borrowed response headers remain valid through dispatch.
pub const HttpTransport = struct {
    client: *http.Client,
    headers: [4]http.Header = undefined,
    id_bytes: [64]u8 = undefined,
    etag_bytes: [max_token_bytes + 2]u8 = undefined,
    header_count: usize = 0,

    pub fn transport(self: *HttpTransport) providers.Transport {
        return .{ .context = self, .fetch_fn = fetch };
    }

    pub fn deinit(self: *HttpTransport) void {
        std.crypto.secureZero(u8, &self.id_bytes);
        std.crypto.secureZero(u8, &self.etag_bytes);
        self.header_count = 0;
    }

    fn append(self: *HttpTransport, name: []const u8, value: []const u8) void {
        assert(self.header_count < self.headers.len);
        self.headers[self.header_count] = .{ .name = name, .value = value };
        self.header_count += 1;
    }

    fn capture(self: *HttpTransport, head: http.Client.Response.Head, names: []const []const u8, diag: *net.RequestDiagnostic) void {
        assert(self.header_count == 0);
        var iter = head.iterateHeaders();
        var id_header: ?http.Header = null;
        var duplicate_id = false;
        var range = false;
        var continuation = false;
        var etag: ?[]const u8 = null;
        while (iter.next()) |header| {
            if (eqFold(header.name, "Content-Range")) range = true;
            if (eqFold(header.name, "x-ms-continuationtoken") or eqFold(header.name, "x-vss-continuationtoken"))
                continuation = continuation or std.mem.trim(u8, header.value, " \t").len != 0;
            if (eqFold(header.name, "ETag") and diag.method == .GET and diag.operation == .read) {
                if (etag != null or !validEtag(header.value)) {
                    range = true; // incomplete or ambiguous evidence
                } else etag = header.value;
            }
            var matches_id = eqFold(header.name, "x-request-id") or eqFold(header.name, "request-id");
            for (names) |name| if (eqFold(name, header.name)) {
                matches_id = true;
            };
            if (matches_id) {
                duplicate_id = id_header != null;
                id_header = header;
            }
        }
        if (!duplicate_id) if (id_header) |header| if (net.extractRequestId(&.{header}, names)) |value| {
            assert(value.len <= self.id_bytes.len);
            @memcpy(self.id_bytes[0..value.len], value);
            self.append("x-request-id", self.id_bytes[0..value.len]);
            var id: net.RequestId = .{ .len = @intCast(value.len) };
            @memcpy(id.bytes[0..value.len], value);
            diag.request_id = id;
        };
        if (range) self.append("Content-Range", "present");
        if (continuation) self.append("x-ms-continuationtoken", "present");
        if (etag) |tag| {
            assert(tag.len <= self.etag_bytes.len);
            @memcpy(self.etag_bytes[0..tag.len], tag);
            self.append("ETag", self.etag_bytes[0..tag.len]);
        }
    }

    fn fetch(context: *anyopaque, a: Allocator, opt: net.FetchOptions, diag: *net.RequestDiagnostic) net.FetchError!providers.Transport.Response {
        const self: *HttpTransport = @ptrCast(@alignCast(context));
        self.deinit();
        const method = opt.method orelse return error.InvalidRequest;
        diag.* = .{ .method = method, .operation = opt.operation };
        if (opt.max_redirect_hops != 0 or method == .CONNECT or method == .TRACE or
            (opt.payload != null and !method.requestHasBody())) return error.InvalidRequest;
        for (opt.url) |c| if (!std.ascii.isGraphical(c) or c == '#' or c == '\\') return error.InvalidRequest;
        const origin = cred.normalizeOrigin(opt.url) catch return error.InvalidRequest;
        if (origin.host != .dns or (http.Client.disable_tls and origin.scheme == .https)) return error.InvalidRequest;
        var uri = std.Uri.parse(opt.url) catch return error.InvalidRequest;
        if (uri.user != null or uri.password != null) return error.InvalidRequest;
        uri.scheme = @tagName(origin.scheme);
        for (opt.headers) |h| {
            if (!(eqFold(h.name, "Accept") or eqFold(h.name, "Authorization") or eqFold(h.name, "Content-Type") or eqFold(h.name, "If-Match"))) return error.InvalidRequest;
            for (h.value) |c| if (std.ascii.isControl(c)) return error.InvalidRequest;
        }
        var req = self.client.request(method, uri, .{
            .redirect_behavior = .unhandled,
            .keep_alive = false,
            .handle_continue = false,
            .headers = .{ .accept_encoding = .{ .override = "identity" } },
            .extra_headers = opt.headers,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Canceled => return error.Canceled,
            else => return error.ConnectFailed,
        };
        defer {
            req.connection.?.closing = true;
            req.deinit();
        }
        diag.effect = .unknown;
        if (opt.payload) |payload| {
            req.transfer_encoding = .{ .content_length = payload.len };
            var writer = req.sendBodyUnflushed(&.{}) catch return error.SendFailed;
            writer.writer.writeAll(payload) catch return error.SendFailed;
            writer.end() catch return error.SendFailed;
            req.connection.?.flush() catch return error.SendFailed;
        } else req.sendBodiless() catch return error.SendFailed;

        for (0..9) |_| {
            var reply = req.receiveHead(&.{}) catch return error.ReceiveFailed;
            const status_text = reply.head.bytes;
            if (status_text.len < 13 or status_text[9] < '1' or status_text[9] > '5' or
                !std.ascii.isDigit(status_text[10]) or !std.ascii.isDigit(status_text[11]) or
                (status_text[12] != ' ' and status_text[12] != '\r')) return error.ReceiveFailed;
            const status = reply.head.status;
            if (status.class() == .informational and status != .switching_protocols) continue;
            diag.http_status = status;
            self.capture(reply.head, opt.extra_request_id_headers, diag);
            if (status.class() == .redirect) return error.TooManyRedirects;
            if (status.class() != .success) return error.HttpStatus;
            // Short fixed-length bodies can fail with no underlying socket
            // error; std.http.Connection.getReadError assumes one is present.
            const body: []u8 = if (status == .no_content or method == .HEAD) &.{} else try readResponse(&reply, a, opt.max_body_bytes);
            assert(body.len <= opt.max_body_bytes);
            return .{ .status = status, .body = body, .headers = self.headers[0..self.header_count] };
        }
        return error.ReceiveFailed;
    }

    fn readResponse(reply: *http.Client.Response, a: Allocator, limit: usize) net.FetchError![]u8 {
        if (reply.head.content_encoding != .identity) return error.UnsupportedEncoding;
        const expected = reply.head.content_length;
        if (expected) |length| {
            if (length > limit) return error.BodyTooLarge;
            if (reply.head.transfer_encoding != .none) return error.ReadFailed;
        }
        var transfer: [128]u8 = undefined;
        defer std.crypto.secureZero(u8, &transfer);
        const reader = reply.reader(&transfer);
        if (expected) |length| {
            const body = try a.alloc(u8, @intCast(length));
            errdefer {
                std.crypto.secureZero(u8, body);
                a.free(body);
            }
            if (try reader.readSliceShort(body) != length) return error.ReadFailed;
            return body;
        }
        var body: std.ArrayList(u8) = .empty;
        defer {
            std.crypto.secureZero(u8, body.items);
            body.deinit(a);
        }
        var chunk: [4096]u8 = undefined;
        defer std.crypto.secureZero(u8, &chunk);
        while (body.items.len < limit) {
            const window = chunk[0..@min(chunk.len, limit - body.items.len)];
            const n = try reader.readSliceShort(window);
            try body.appendSlice(a, window[0..n]);
            if (n < window.len) return body.toOwnedSlice(a);
        }
        if (try reader.readSliceShort(chunk[0..1]) != 0) return error.BodyTooLarge;
        return body.toOwnedSlice(a);
    }
};

const testing = std.testing;
const old_guid = "11223344-2233-4455-6677-8899aabbccdd";
const new_guid = "22113344-2233-4455-6677-8899aabbccdd";
const demo_project_guid = "33221144-2233-4455-6677-8899aabbccdd";
const mock_base = "https://dev.azure.com/demo-org";
const project_api = "/sample-project/_apis/";
const inventory_url = project_api ++ file_endpoint ++ "?includeDownloadTickets=false&" ++ preview;
const old_permissions_url = project_api ++ "pipelines/pipelinepermissions/securefile/" ++ old_guid ++ "?" ++ preview;
const new_permissions_url = project_api ++ "pipelines/pipelinepermissions/securefile/" ++ new_guid ++ "?" ++ preview;
const pipeline_url = project_api ++ "pipelines/42?" ++ api;
const pipeline_list_url = project_api ++ "pipelines?" ++ api;
const get_group_url = project_api ++ group_endpoint ++ "/42?" ++ api;
const put_group_url = "/_apis/" ++ group_endpoint ++ "/42?" ++ api;
const upload_url = project_api ++ file_endpoint ++ "?name=new%20sample.p12&authorizePipelines=false&" ++ preview;
const delete_url = project_api ++ file_endpoint ++ "/" ++ old_guid ++ "?" ++ preview;
const no_files = "{\"count\":0,\"value\":[]}";
const old_resource = "{\"id\":\"" ++ old_guid ++ "\",\"name\":\"old-sample.p12\",\"modifiedOn\":\"2026-07-01\"}";
const new_resource = "{\"id\":\"" ++ new_guid ++ "\",\"name\":\"new sample.p12\",\"modifiedOn\":\"2026-07-02\"}";
const old_inventory = "{\"count\":1,\"value\":[" ++ old_resource ++ "]}";
const new_inventory = "{\"count\":1,\"value\":[" ++ new_resource ++ "]}";
const both_inventory = "{\"count\":2,\"value\":[" ++ old_resource ++ "," ++ new_resource ++ "]}";
const unknown_acl = "{\"pipelines\":[]}";
const denied_acl = "{\"allPipelines\":{\"authorized\":false},\"pipelines\":[]}";
const source_acl = "{\"allPipelines\":{\"authorized\":true},\"pipelines\":[{\"id\":99,\"authorized\":false},{\"id\":42,\"authorized\":true}]}";
const source_acl_unknown = "{\"pipelines\":[{\"id\":99,\"authorized\":false},{\"id\":42,\"authorized\":true}]}";
const destination_default = "{\"allPipelines\":{\"authorized\":false},\"pipelines\":[{\"id\":24,\"authorized\":true}]}";
const restore_delta = "{\"allPipelines\":{\"authorized\":true},\"pipelines\":[{\"id\":42,\"authorized\":true},{\"id\":99,\"authorized\":false},{\"id\":24,\"authorized\":false}]}";
const restored_acl = "{\"allPipelines\":{\"authorized\":true},\"pipelines\":[{\"id\":24,\"authorized\":false},{\"id\":42,\"authorized\":true},{\"id\":99,\"authorized\":false}]}";
const sample_pipeline = "{\"id\":42,\"name\":\"sample-pipeline\",\"folder\":\"\\\\ios\"}";
const apply = WriteGuard{ .confirmed = true };
const preview_only = WriteGuard{ .dry_run = true };
const fixture_secret = "synthetic secret\x00\n";
const request_id = http.Header{ .name = "x-ms-request-id", .value = "demo1234" };
const etag_header = http.Header{ .name = "ETag", .value = "\"test-v1\"" };

const Mock = struct {
    calls: []const Step,
    i: usize = 0,
    const Step = struct {
        url: []const u8,
        method: http.Method = .GET,
        status: http.Status = .ok,
        response: []const u8 = "",
        headers: ?[]const http.Header = &.{request_id},
        payload: ?[]const u8 = null,
        content: ?[]const u8 = null,
        if_match: ?[]const u8 = null,
        token: ?[]const u8 = null,
        fault: ?net.FetchError = null,
        group_put: bool = false,
    };

    fn client(mock: *Mock) Client {
        return .{ .org_url = mock_base, .project = "sample-project", .transport = .{ .context = mock, .fetch_fn = fetch } };
    }
    fn fetch(ctx: *anyopaque, a: Allocator, opt: net.FetchOptions, diag: *net.RequestDiagnostic) net.FetchError!providers.Transport.Response {
        const self: *Mock = @ptrCast(@alignCast(ctx));
        if (self.i >= self.calls.len) @panic("unscripted network access");
        const expected = self.calls[self.i];
        self.i += 1;
        testing.expectEqual(expected.method, opt.method.?) catch unreachable;
        testing.expectEqual(@as(u8, 0), opt.max_redirect_hops) catch unreachable;
        testing.expectEqual(@as(usize, max_response_bytes), opt.max_body_bytes) catch unreachable;
        testing.expect(std.mem.startsWith(u8, opt.url, mock_base)) catch unreachable;
        testing.expectEqualStrings(expected.url, opt.url[mock_base.len..]) catch unreachable;
        expectHeader(opt.headers, "Content-Type", expected.content);
        expectHeader(opt.headers, "If-Match", expected.if_match);
        expectHeader(opt.headers, "Authorization", expected.token);
        if (expected.group_put) {
            checkGroupPut(a, opt.payload.?) catch unreachable;
        } else if (expected.payload) |payload| {
            // Avoid printing raw payload even for fixtures when comparing.
            testing.expect(eql(payload, opt.payload.?)) catch unreachable;
        } else testing.expect(opt.payload == null) catch unreachable;
        if (expected.fault) |fault| {
            diag.http_status = expected.status;
            diag.effect = .unknown;
            return fault;
        }
        return .{ .status = expected.status, .body = try a.dupe(u8, expected.response), .headers = expected.headers };
    }
    fn done(self: Mock) !void {
        try testing.expectEqual(self.calls.len, self.i);
    }
};

fn expectHeader(headers: []const http.Header, name: []const u8, value: ?[]const u8) void {
    var result: ?[]const u8 = null;
    for (headers) |h| if (eqFold(h.name, name)) {
        assert(result == null);
        result = h.value;
    };
    testing.expect(optionalTextEqual(result, value)) catch unreachable;
}

fn expectFailure(got: anytype, reason: Reason, status: ?http.Status, effect: MutationEffect) !Failure {
    try testing.expect(got == .failure);
    const failure = got.failure;
    try testing.expectEqual(reason, failure.reason);
    try testing.expectEqual(status, failure.diagnostic.http_status);
    try testing.expectEqual(effect, failure.effect);
    try testing.expect(failure.diagnostic.category != null);
    return failure;
}

test "secure-file inventory bounds and completeness preserve HTTP diagnostics" {
    var over: std.ArrayList(u8) = .empty;
    defer over.deinit(testing.allocator);
    try over.appendSlice(testing.allocator, "{\"count\":1001,\"value\":[");
    for (0..1001) |i| try over.appendSlice(testing.allocator, if (i == 0) "{}" else ",{}");
    try over.appendSlice(testing.allocator, "]}");
    const cases = [_]struct { step: Mock.Step, reason: Reason }{
        .{ .step = .{ .url = inventory_url, .response = no_files, .headers = null }, .reason = .incomplete_response },
        .{ .step = .{ .url = inventory_url, .response = no_files, .status = .partial_content }, .reason = .incomplete_response },
        .{ .step = .{ .url = inventory_url, .response = no_files, .headers = &.{.{ .name = "cOnTeNt-RaNgE", .value = "" }} }, .reason = .incomplete_response },
        .{ .step = .{ .url = inventory_url, .response = no_files, .headers = &.{ request_id, .{ .name = "X-MS-ContinuationToken", .value = "cursor" } } }, .reason = .incomplete_response },
        .{ .step = .{ .url = inventory_url, .response = "{\"count\":0,\"value\":[],\"continuationToken\":\"cursor\"}" }, .reason = .incomplete_response },
        .{ .step = .{ .url = inventory_url, .response = "{\"count\":0,\"value\":[],\"truncated\":true}" }, .reason = .incomplete_response },
        .{ .step = .{ .url = inventory_url, .response = "{\"count\":1,\"value\":[]}" }, .reason = .incomplete_response },
        .{ .step = .{ .url = inventory_url, .response = "{\"count\":0,\"totalCount\":7,\"value\":[]}" }, .reason = .incomplete_response },
        .{ .step = .{ .url = inventory_url, .response = over.items }, .reason = .resource_limit },
        .{ .step = .{ .url = inventory_url, .response = "{\"count\":2,\"value\":[" ++ old_resource ++ "," ++ old_resource ++ "]}" }, .reason = .invalid_response },
        .{ .step = .{ .url = inventory_url, .response = "{\"count\":0,\"count\":0,\"value\":[]}" }, .reason = .invalid_response },
    };
    for (cases) |item| {
        var mock: Mock = .{ .calls = &.{item.step} };
        var read = mock.client().listSecureFiles(testing.allocator);
        defer read.deinit();
        const f = try expectFailure(read, item.reason, item.step.status, .no_write);
        try testing.expectEqual(http.Method.GET, f.diagnostic.method);
        try testing.expectEqual(net.Operation.list, f.diagnostic.operation);
        if (item.step.headers != null and item.step.headers.?.len > 0 and eql(item.step.headers.?[0].name, request_id.name))
            try testing.expectEqualStrings(request_id.value, f.diagnostic.request_id.?.slice());
        try mock.done();
    }
    var mock: Mock = .{ .calls = &.{.{ .url = inventory_url, .response = both_inventory }} };
    var listed = mock.client().listSecureFiles(testing.allocator);
    defer listed.deinit();
    try testing.expectEqual(@as(usize, 2), listed.success.value.len);
    try testing.expectEqualStrings(new_guid, &listed.success.value[1].id);
    try mock.done();
}

test "every mutation requires consent before transport; invalid GUIDs and oversized input are local" {
    var mock: Mock = .{ .calls = &.{} };
    const c = mock.client();
    const a = testing.allocator;
    var secret = try cred.SecretBuffer.init(a, fixture_secret);
    defer secret.deinit();
    for ([_]Failure{
        c.uploadSecureFile(a, "new sample.p12", "data", .{}).failure,
        c.authorizeSecureFile(a, old_guid, 42, .{}).failure,
        c.deleteSecureFile(a, old_guid, .{}).failure,
        c.replaceSecureFile(a, .{ .old_file_id = old_guid, .new_name = "new sample.p12", .bytes = "data" }).failure,
        c.updateVariableGroupSecret(a, .{ .group = .{ .id = 42 }, .variable_name = "TARGET" }, &secret).failure,
    }) |f| {
        try testing.expectEqual(Reason.confirmation_required, f.reason);
        try testing.expectEqual(MutationEffect.no_write, f.effect);
        try testing.expectEqual(net.Effect.not_sent, f.diagnostic.effect);
        try testing.expectEqual(@as(?http.Status, null), f.diagnostic.http_status);
    }
    _ = try expectFailure(c.deleteSecureFile(a, "../../sample", apply), .invalid_input, null, .no_write);
    _ = try expectFailure(c.authorizeSecureFile(a, old_guid, 0, apply), .invalid_input, null, .no_write);
    const big = try a.alloc(u8, max_secure_file_bytes + 1);
    defer a.free(big);
    _ = try expectFailure(c.uploadSecureFile(a, "sample", big, apply), .resource_limit, null, .no_write);
    try mock.done();
}

test "upload refuses existing names and dry-run is read only" {
    var clash: Mock = .{ .calls = &.{.{ .url = inventory_url, .response = new_inventory }} };
    _ = try expectFailure(clash.client().uploadSecureFile(testing.allocator, "NEW sample.p12", "data", apply), .already_exists, .ok, .no_write);
    try clash.done();
    var dry: Mock = .{ .calls = &.{.{ .url = inventory_url, .response = old_inventory }} };
    var plan = dry.client().uploadSecureFile(testing.allocator, "new sample.p12", "data", .{ .confirmed = true, .dry_run = true });
    defer plan.deinit();
    try testing.expect(plan.success.value.dry_run and plan.success.value.file == null);
    try dry.done();
}

test "upload sends raw bounded bytes once, reports real errors and verifies new identity" {
    const read: Mock.Step = .{ .url = inventory_url, .response = old_inventory };
    const write: Mock.Step = .{ .url = upload_url, .method = .POST, .status = .created, .payload = "data\x00\xff", .content = "application/octet-stream", .response = new_resource };
    var mock: Mock = .{ .calls = &.{ read, write } };
    var uploaded = mock.client().uploadSecureFile(testing.allocator, "new sample.p12", write.payload.?, apply);
    defer uploaded.deinit();
    try testing.expectEqualStrings(new_guid, &uploaded.success.value.file.?.id);
    try mock.done();
    var rejected = write;
    rejected.status = .conflict;
    var conflicts: Mock = .{ .calls = &.{ read, rejected } };
    const f = try expectFailure(conflicts.client().uploadSecureFile(testing.allocator, "new sample.p12", write.payload.?, apply), .request_failed, .conflict, .write_unverified);
    try testing.expectEqual(net.Category.http_status, f.diagnostic.category.?);
    try testing.expectEqual(http.Method.POST, f.diagnostic.method);
    try conflicts.done();
    var recycled = write;
    recycled.response = old_resource;
    var corrupt: Mock = .{ .calls = &.{ read, recycled } };
    const bad = try expectFailure(corrupt.client().uploadSecureFile(testing.allocator, "new sample.p12", write.payload.?, apply), .verification_failed, .created, .write_unverified);
    try testing.expect(bad.new_file_id == null);
    try corrupt.done();
}

test "authorization sends a single narrow PATCH, including when broad policy is unknown" {
    const reads = [_]Mock.Step{
        .{ .url = inventory_url, .response = old_inventory },
        .{ .url = pipeline_url, .response = sample_pipeline },
        .{ .url = old_permissions_url, .response = unknown_acl },
    };
    const patch: Mock.Step = .{ .url = old_permissions_url, .method = .PATCH, .payload = "{\"pipelines\":[{\"id\":42,\"authorized\":true}]}", .content = "application/json" };
    const granted: Mock.Step = .{ .url = old_permissions_url, .response = "{\"pipelines\":[{\"id\":42,\"authorized\":true}]}" };
    var plan_mock: Mock = .{ .calls = &reads };
    var plan = plan_mock.client().authorizeSecureFile(testing.allocator, old_guid, 42, preview_only);
    defer plan.deinit();
    try testing.expect(!plan.success.value.grant_verified and plan.success.value.all_pipelines == .unknown);
    try plan_mock.done();
    var success_mock: Mock = .{ .calls = &(reads ++ [_]Mock.Step{ patch, granted }) };
    var result = success_mock.client().authorizeSecureFile(testing.allocator, old_guid, 42, apply);
    defer result.deinit();
    try testing.expect(result.success.value.grant_verified and result.success.value.all_pipelines == .unknown);
    try success_mock.done();
    var already: Mock = .{ .calls = &.{ reads[0], reads[1], granted } };
    var exists = already.client().authorizeSecureFile(testing.allocator, old_guid, 42, apply);
    defer exists.deinit();
    try testing.expect(exists.success.value.already_authorized);
    try already.done();
    var timeout = patch;
    timeout.status = .service_unavailable;
    timeout.fault = error.HttpStatus;
    var uncertain: Mock = .{ .calls = &(reads ++ [_]Mock.Step{timeout}) };
    _ = try expectFailure(uncertain.client().authorizeSecureFile(testing.allocator, old_guid, 42, apply), .request_failed, .service_unavailable, .write_unverified);
    try uncertain.done();
    const incorrect = [_][]const u8{
        unknown_acl, // Explicit grant absent.
        source_acl, // Broad policy and an unrelated grant differ.
        source_acl_unknown, // Unrelated explicit denial differs.
    };
    for (incorrect) |observed| {
        var readback = granted;
        readback.response = observed;
        var mismatch: Mock = .{ .calls = &(reads ++ [_]Mock.Step{ patch, readback }) };
        _ = try expectFailure(mismatch.client().authorizeSecureFile(testing.allocator, old_guid, 42, apply), .verification_failed, .ok, .write_unverified);
        try mismatch.done();
    }
}

test "exact DELETE reports acknowledgement separately from complete inventory verification" {
    const read: Mock.Step = .{ .url = inventory_url, .response = old_inventory };
    const write: Mock.Step = .{ .url = delete_url, .method = .DELETE, .status = .no_content };
    var dry: Mock = .{ .calls = &.{read} };
    var plan = dry.client().deleteSecureFile(testing.allocator, old_guid, preview_only);
    defer plan.deinit();
    try testing.expect(plan.success.value.dry_run and plan.success.value.delete_status == null);
    try dry.done();
    var good: Mock = .{ .calls = &.{ read, write, .{ .url = inventory_url, .response = no_files } } };
    var deleted = good.client().deleteSecureFile(testing.allocator, old_guid, apply);
    defer deleted.deinit();
    try testing.expect(deleted.success.value.deletion_verified);
    try testing.expectEqual(http.Status.no_content, deleted.success.value.delete_status.?);
    try good.done();
    var denied = write;
    denied.status = .forbidden;
    var failure: Mock = .{ .calls = &.{ read, denied } };
    const f = try expectFailure(failure.client().deleteSecureFile(testing.allocator, old_guid, apply), .request_failed, .forbidden, .deletion_unverified);
    try testing.expectEqual(http.Status.forbidden, f.delete_status.?);
    try testing.expectEqual(http.Method.DELETE, f.diagnostic.method);
    try failure.done();
    var stale: Mock = .{ .calls = &.{ read, write, read } };
    const v = try expectFailure(stale.client().deleteSecureFile(testing.allocator, old_guid, apply), .verification_failed, .ok, .deletion_unverified);
    try testing.expectEqual(http.Status.no_content, v.delete_status.?);
    try stale.done();
    var partial: Mock = .{ .calls = &.{ read, write, .{ .url = inventory_url, .status = .partial_content, .response = no_files } } };
    const p = try expectFailure(partial.client().deleteSecureFile(testing.allocator, old_guid, apply), .incomplete_response, .partial_content, .deletion_unverified);
    try testing.expectEqual(http.Status.no_content, p.delete_status.?);
    try partial.done();
}

const replace_initial = [_]Mock.Step{
    .{ .url = inventory_url, .response = old_inventory },
    .{ .url = old_permissions_url, .response = source_acl },
};
const staged_upload = Mock.Step{ .url = upload_url, .method = .POST, .status = .created, .payload = "data", .content = "application/octet-stream", .response = new_resource };
const restore = [_]Mock.Step{
    .{ .url = new_permissions_url, .response = destination_default },
    .{ .url = new_permissions_url, .method = .PATCH, .payload = restore_delta, .content = "application/json" },
};
const protection_checks = [_]Mock.Step{
    .{ .url = project_api ++ file_endpoint ++ "/" ++ old_guid ++ "?includeDownloadTicket=false&" ++ preview, .response = old_resource },
    .{ .url = project_api ++ "pipelines/checks/configurations?resourceType=securefile&resourceId=" ++ old_guid ++ "&" ++ preview, .response = no_files },
    .{ .url = project_api ++ file_endpoint ++ "/" ++ new_guid ++ "?includeDownloadTicket=false&" ++ preview, .response = new_resource },
    .{ .url = project_api ++ "pipelines/checks/configurations?resourceType=securefile&resourceId=" ++ new_guid ++ "&" ++ preview, .response = no_files },
    .{ .url = "/_apis/projects/sample-project?" ++ api, .response = "{\"id\":\"" ++ demo_project_guid ++ "\",\"name\":\"sample-project\"}" },
    .{ .url = "/_apis/securitynamespaces/b7e84409-6553-448a-bbb2-af228e07cbeb?" ++ api, .response = "{\"count\":1,\"value\":[{\"namespaceId\":\"b7e84409-6553-448a-bbb2-af228e07cbeb\",\"name\":\"Library\",\"separatorValue\":\"/\",\"structureValue\":1,\"elementLength\":-1,\"useTokenTranslator\":false}]}" },
    .{ .url = "/_apis/accesscontrollists/b7e84409-6553-448a-bbb2-af228e07cbeb?token=Library%2F" ++ demo_project_guid ++ "&recurse=true&includeExtendedInfo=false&" ++ api, .response = no_files },
    .{ .url = "/_apis/securitynamespaces/101eae8c-1709-47f9-b228-0e476c35b3ba?" ++ api, .response = "{\"count\":1,\"value\":[{\"namespaceId\":\"101eae8c-1709-47f9-b228-0e476c35b3ba\",\"name\":\"DistributedTask\",\"separatorValue\":\"/\",\"structureValue\":1,\"elementLength\":-1,\"useTokenTranslator\":false}]}" },
    .{ .url = "/_apis/accesscontrollists/101eae8c-1709-47f9-b228-0e476c35b3ba?token=Library%2F" ++ demo_project_guid ++ "&recurse=true&includeExtendedInfo=false&" ++ api, .response = no_files },
};
const replace_plan = replace_initial ++ protection_checks[0..2].* ++ protection_checks[4..].*;
const staged = replace_plan ++ [_]Mock.Step{staged_upload};
const both_files_observed = staged ++ [_]Mock.Step{ replace_initial[1], .{ .url = inventory_url, .response = both_inventory } };
const before_delete = both_files_observed ++ protection_checks ++ restore ++ [_]Mock.Step{replace_initial[1]};
const replacement_fixture = Replacement{ .old_file_id = old_guid, .new_name = "new sample.p12", .bytes = "data", .guard = apply };

test "replacement never deletes on unknown old policy or unverified restoration; returns exact new GUID" {
    var before = replace_initial[1];
    before.response = unknown_acl;
    var refused: Mock = .{ .calls = &.{ replace_initial[0], before } };
    _ = try expectFailure(refused.client().replaceSecureFile(testing.allocator, replacement_fixture), .unknown_policy, .ok, .no_write);
    try refused.done();
    var lost_policy: Mock = .{ .calls = &(staged ++ [_]Mock.Step{before}) };
    const lost = try expectFailure(lost_policy.client().replaceSecureFile(testing.allocator, replacement_fixture), .unknown_policy, .ok, .uploaded_old_retained);
    try testing.expectEqualStrings(new_guid, &lost.new_file_id.?);
    try testing.expect(lost.delete_status == null);
    try lost_policy.done();
    for ([_][]const u8{ source_acl_unknown, denied_acl, "{\"allPipelines\":{\"authorized\":true},\"pipelines\":[{\"id\":42,\"authorized\":true}]}" }) |readback| {
        var failed: Mock = .{ .calls = &(before_delete ++ [_]Mock.Step{.{ .url = new_permissions_url, .response = readback }}) };
        const f = try expectFailure(failed.client().replaceSecureFile(testing.allocator, replacement_fixture), .verification_failed, .ok, .uploaded_old_retained);
        try testing.expectEqualStrings(new_guid, &f.new_file_id.?);
        try failed.done();
    }
    var bad_patch = restore[1];
    bad_patch.status = .forbidden;
    var patch_failed: Mock = .{ .calls = &(both_files_observed ++ protection_checks ++ [_]Mock.Step{ restore[0], bad_patch }) };
    const f = try expectFailure(patch_failed.client().replaceSecureFile(testing.allocator, replacement_fixture), .request_failed, .forbidden, .uploaded_old_retained);
    try testing.expectEqualStrings(new_guid, &f.new_file_id.?);
    try patch_failed.done();
}

test "replacement refuses custom ACLs and checks, verifies inherited protections before exact DELETE" {
    var checks = protection_checks[1];
    checks.response = "{\"count\":1,\"value\":[{}]}";
    var custom: Mock = .{ .calls = &(replace_initial ++ [_]Mock.Step{ protection_checks[0], checks }) };
    _ = try expectFailure(custom.client().replaceSecureFile(testing.allocator, replacement_fixture), .unsupported_resource, .ok, .no_write);
    try custom.done();
    var acl = protection_checks[6];
    acl.response = "{\"count\":1,\"value\":[{\"token\":\"Library/" ++ demo_project_guid ++ "/" ++ old_guid ++ "\"}]}";
    var custom_acl: Mock = .{ .calls = &(both_files_observed ++ protection_checks[0..6].* ++ [_]Mock.Step{acl}) };
    _ = try expectFailure(custom_acl.client().replaceSecureFile(testing.allocator, replacement_fixture), .unsupported_resource, .ok, .uploaded_old_retained);
    try custom_acl.done();
    const permissions: Mock.Step = .{ .url = new_permissions_url, .response = restored_acl };
    const del: Mock.Step = .{ .url = delete_url, .method = .DELETE, .status = .no_content };
    var success: Mock = .{ .calls = &(before_delete ++ [_]Mock.Step{ permissions, del, .{ .url = inventory_url, .response = new_inventory } }) };
    var result = success.client().replaceSecureFile(testing.allocator, replacement_fixture);
    defer result.deinit();
    try testing.expectEqualStrings(new_guid, &result.success.value.new_file.?.id);
    try testing.expectEqual(AllPipelines.allowed, result.success.value.restored_policy);
    try testing.expectEqual(http.Status.no_content, result.success.value.delete_status.?);
    try success.done();
    var stale: Mock = .{ .calls = &(before_delete ++ [_]Mock.Step{ permissions, del, .{ .url = inventory_url, .response = both_inventory } }) };
    const f = try expectFailure(stale.client().replaceSecureFile(testing.allocator, replacement_fixture), .verification_failed, .ok, .uploaded_old_deletion_unverified);
    try testing.expectEqual(http.Status.no_content, f.delete_status.?);
    try testing.expectEqualStrings(new_guid, &f.new_file_id.?);
    try stale.done();
    var dry: Mock = .{ .calls = &replace_plan };
    var preview_request = replacement_fixture;
    preview_request.guard = preview_only;
    var plan = dry.client().replaceSecureFile(testing.allocator, preview_request);
    defer plan.deinit();
    try testing.expect(plan.success.value.dry_run and plan.success.value.new_file == null);
    try dry.done();
}

test "pipeline --pipeline-id and --folder are read only and unqualified matches are ambiguous" {
    const response = "{\"count\":2,\"value\":[" ++ sample_pipeline ++ ",{\"id\":43,\"name\":\"sample-pipeline\",\"folder\":\"\\\\shared\"}]}";
    const list: Mock.Step = .{ .url = pipeline_list_url, .response = response };
    var mocks: Mock = .{ .calls = &.{ list, list, .{ .url = pipeline_url, .response = sample_pipeline } } };
    const c = mocks.client();
    _ = try expectFailure(c.resolvePipeline(testing.allocator, .{ .name = "sample-pipeline" }), .ambiguous, .ok, .no_write);
    var by_folder = c.resolvePipeline(testing.allocator, .{ .name = "sample-pipeline", .folder = "\\shared" });
    defer by_folder.deinit();
    try testing.expectEqual(@as(u31, 43), by_folder.success.value.id);
    var by_id = c.resolvePipeline(testing.allocator, .{ .pipeline_id = 42, .folder = "\\ios" });
    defer by_id.deinit();
    try testing.expectEqualStrings("sample-pipeline", by_id.success.value.name);
    try mocks.done();
    var incomplete: Mock = .{ .calls = &.{.{ .url = pipeline_list_url, .response = response, .headers = &.{.{ .name = "x-ms-continuationtoken", .value = "more" }} }} };
    _ = try expectFailure(incomplete.client().resolvePipeline(testing.allocator, .{ .name = "sample-pipeline", .folder = "\\ios" }), .incomplete_response, .ok, .no_write);
    try incomplete.done();
}

const group_prefix = "{\"id\":42,\"name\":\"sample-signing\",\"type\":\"Vsts\",\"isShared\":false,\"providerData\":null," ++
    "\"description\":\"sample metadata\",\"variableGroupProjectReferences\":[{\"name\":\"sample-signing\",\"projectReference\":{\"name\":\"sample-project\",\"id\":\"" ++ demo_project_guid ++ "\"}}]," ++
    "\"custom\":{\"integer\":9999999999999999999999,\"float\":1.234567890123456789e5,\"array\":[true,null]},";
const initial_group = group_prefix ++ "\"modifiedOn\":\"before\",\"variables\":{" ++
    "\"TARGET\":{\"isSecret\":true,\"value\":null,\"isReadOnly\":false,\"owner\":\"sample\"}," ++
    "\"MASKED\":{\"isSecret\":true,\"value\":null,\"owner\":\"sample\"},\"OMITTED\":{\"isSecret\":true}," ++
    "\"EMPTY\":{\"isSecret\":true,\"value\":\"\"},\"PLAIN\":{\"value\":\"keep\",\"isSecret\":false,\"other\":null}}}";
const group_after = group_prefix ++ "\"modifiedOn\":\"after\",\"variables\":{" ++
    "\"PLAIN\":{\"value\":\"keep\",\"isSecret\":false,\"other\":null}," ++
    "\"OMITTED\":{\"isSecret\":true,\"value\":null},\"MASKED\":{\"isSecret\":true,\"owner\":\"sample\"}," ++
    "\"TARGET\":{\"isSecret\":true,\"isReadOnly\":false,\"owner\":\"sample\"},\"EMPTY\":{\"isSecret\":true,\"value\":\"\"}}}";
const group_read = Mock.Step{ .url = get_group_url, .response = initial_group, .headers = &.{ request_id, etag_header } };
const group_put = Mock.Step{ .url = put_group_url, .method = .PUT, .response = "{}", .group_put = true, .content = "application/json", .if_match = etag_header.value };
const secret_update = SecretUpdate{ .group = .{ .id = 42 }, .variable_name = "TARGET", .guard = apply };

fn checkGroupPut(a: Allocator, body: []const u8) !void {
    const sent = try std.json.parseFromSliceLeaky(Json, a, body, .{ .parse_numbers = false });
    const before = try std.json.parseFromSliceLeaky(Json, a, initial_group, .{ .parse_numbers = false });
    try testing.expect(objectEqualExcept(before, sent, &.{"variables"}));
    const sent_vars = field(sent, "variables").?;
    const old_vars = field(before, "variables").?;
    const target = field(sent_vars, "TARGET").?;
    const masked = field(sent_vars, "MASKED").?;
    try testing.expectEqual(@as(?bool, true), getBool(target, "isSecret"));
    try testing.expect(eql(field(target, "value").?.string, fixture_secret));
    try testing.expect(objectEqualExcept(field(old_vars, "TARGET").?, target, &.{"value"}));
    try testing.expect(field(masked, "value") == null);
    try testing.expect(objectEqualExcept(field(old_vars, "MASKED").?, masked, &.{"value"}));
    try testing.expect(objectEqualExcept(old_vars, sent_vars, &.{ "TARGET", "MASKED" }));
    try testing.expectEqualStrings("", field(field(sent_vars, "EMPTY").?, "value").?.string);
}

test "variable group PUT omits only unrelated null secret values and verifies null or omission on GET" {
    var secret = try cred.SecretBuffer.init(testing.allocator, fixture_secret);
    defer secret.deinit();
    const discovered = Mock.Step{ .url = project_api ++ group_endpoint ++ "?" ++ api, .response = "{\"count\":1,\"value\":[{\"id\":42,\"name\":\"sample-signing\"}]}" };
    var mock: Mock = .{ .calls = &.{ discovered, group_read, group_read, group_put, .{ .url = get_group_url, .response = group_after } } };
    var input = secret_update;
    input.group = .{ .name = "sample-signing" };
    var result = mock.client().updateVariableGroupSecret(testing.allocator, input, &secret);
    defer result.deinit();
    try testing.expect(result.success.value.verified and !result.success.value.dry_run);
    try testing.expectEqualStrings("sample-signing", result.success.value.group_name);
    try mock.done();
    var dry: Mock = .{ .calls = &.{group_read} };
    input = secret_update;
    input.guard = preview_only;
    var plan = dry.client().updateVariableGroupSecret(testing.allocator, input, &secret);
    defer plan.deinit();
    try testing.expect(plan.success.value.dry_run and !plan.success.value.verified);
    try dry.done();
}

test "variable group optimism refuses either snapshot or ETag drift and never retries a failed PUT" {
    var secret = try cred.SecretBuffer.init(testing.allocator, fixture_secret);
    defer secret.deinit();
    var metadata_changed = group_read;
    metadata_changed.response = group_after;
    var etag_changed = group_read;
    etag_changed.headers = &.{.{ .name = "etag", .value = "\"test-v2\"" }};
    for ([_]Mock.Step{ metadata_changed, etag_changed }) |changed| {
        var mock: Mock = .{ .calls = &.{ group_read, changed } };
        _ = try expectFailure(mock.client().updateVariableGroupSecret(testing.allocator, secret_update, &secret), .concurrent_change, .ok, .no_write);
        try mock.done();
    }
    var stale = group_put;
    stale.status = .precondition_failed;
    var mock: Mock = .{ .calls = &.{ group_read, group_read, stale } };
    const f = try expectFailure(mock.client().updateVariableGroupSecret(testing.allocator, secret_update, &secret), .request_failed, .precondition_failed, .write_unverified);
    try testing.expectEqual(http.Method.PUT, f.diagnostic.method);
    try mock.done();
}

test "variable group read-back rejects changes to a visible unrelated value or to the target" {
    var secret = try cred.SecretBuffer.init(testing.allocator, fixture_secret);
    defer secret.deinit();
    const cases = [_]struct { from: []const u8, to: []const u8 }{
        .{ .from = "\"value\":\"keep\"", .to = "\"value\":\"changed\"" },
        .{ .from = "\"EMPTY\":{\"isSecret\":true,\"value\":\"\"}", .to = "\"EMPTY\":{\"isSecret\":true,\"value\":null}" },
        .{ .from = "\"TARGET\":{\"isSecret\":true", .to = "\"TARGET\":{\"value\":\"wrong\",\"isSecret\":true" },
        .{ .from = "\"isReadOnly\":false", .to = "\"isReadOnly\":true" },
        .{ .from = "\"float\":1.234567890123456789e5", .to = "\"float\":1.234567890123456789e6" },
    };
    for (cases) |item| {
        const changed = try std.mem.replaceOwned(u8, testing.allocator, group_after, item.from, item.to);
        defer testing.allocator.free(changed);
        var mock: Mock = .{ .calls = &.{ group_read, group_read, group_put, .{ .url = get_group_url, .response = changed } } };
        const f = try expectFailure(mock.client().updateVariableGroupSecret(testing.allocator, secret_update, &secret), .verification_failed, .ok, .write_unverified);
        try testing.expectEqual(http.Method.GET, f.diagnostic.method);
        try mock.done();
    }
}

test "variable group rejects ambiguous targets and unsupported provider-backed groups" {
    var secret = try cred.SecretBuffer.init(testing.allocator, fixture_secret);
    defer secret.deinit();
    const cases = [_]struct { from: []const u8, to: []const u8, reason: Reason }{
        .{ .from = "\"TARGET\":", .to = "\"target\":{\"isSecret\":true},\"TARGET\":", .reason = .ambiguous },
        .{ .from = "\"isReadOnly\":false", .to = "\"isReadOnly\":true", .reason = .unsupported_resource },
        .{ .from = "\"type\":\"Vsts\"", .to = "\"type\":\"AzureKeyVault\"", .reason = .unsupported_resource },
        .{ .from = "\"providerData\":null", .to = "\"providerData\":{}", .reason = .unsupported_resource },
        .{ .from = "\"sample-project\"", .to = "\"other-project\"", .reason = .verification_failed },
    };
    for (cases) |item| {
        const changed = try std.mem.replaceOwned(u8, testing.allocator, initial_group, item.from, item.to);
        defer testing.allocator.free(changed);
        var read = group_read;
        read.response = changed;
        var mock: Mock = .{ .calls = &.{read} };
        _ = try expectFailure(mock.client().updateVariableGroupSecret(testing.allocator, secret_update, &secret), item.reason, .ok, .no_write);
        try mock.done();
    }
}

const profile_xml =
    \\<?xml version="1.0" encoding="UTF-8"?>
    \\<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    \\<plist version="1.0">
    \\<dict>
    \\  <key>Name</key><string>Sample &amp; Demo &#x2713;</string>
    \\  <key>UUID</key><string>11223344-2233-4455-6677-8899aabbccdd</string>
    \\  <key>TeamIdentifier</key><array><string>DEMOTEAM01</string></array>
    \\  <key>ExpirationDate</key><date>2028-02-29T23:59:59Z</date>
    \\  <key>Entitlements</key><dict>
    \\    <key>application-identifier</key><string>DEMOTEAM01.test.sample.app</string>
    \\    <key>com.apple.developer.team-identifier</key><string>DEMOTEAM01</string>
    \\    <key>sample-debug</key><false/>
    \\  </dict>
    \\  <key>DeveloperCertificates</key><array><data>AA==</data></array>
    \\</dict>
    \\</plist>
;

const DerFixture = struct {
    a: Allocator,

    fn tlv(self: DerFixture, tag: u8, parts: []const []const u8) ![]const u8 {
        var n: usize = 0;
        for (parts) |part| n += part.len;
        const len_len: usize = if (n < 128) 1 else if (n <= 255) 2 else if (n <= 65535) 3 else 4;
        const out = try self.a.alloc(u8, 1 + len_len + n);
        out[0] = tag;
        if (len_len == 1) out[1] = @intCast(n) else {
            out[1] = 128 + @as(u8, @intCast(len_len - 1));
            for (0..len_len - 1) |i| out[2 + i] = @truncate(n >> @intCast(8 * (len_len - i - 2)));
        }
        var at = len_len + 1;
        for (parts) |part| {
            @memcpy(out[at..][0..part.len], part);
            at += part.len;
        }
        assert(at == out.len);
        return out;
    }
    fn info(self: DerFixture, oid: []const u8, contents: []const u8) ![]const u8 {
        return self.tlv(0x30, &.{ try self.tlv(6, &.{oid}), try self.tlv(0xa0, &.{contents}) });
    }
    fn pfx(self: DerFixture) ![]const u8 {
        const bag = try self.tlv(0x30, &.{ "\x06\x02\x2a\x03", "\xa0\x02\x05\x00" });
        const safe = try self.tlv(0x30, &.{bag});
        const data = try self.info(oid_data, try self.tlv(4, &.{safe}));
        const authenticated_safe = try self.tlv(0x30, &.{data});
        return self.tlv(0x30, &.{ "\x02\x01\x03", try self.info(oid_data, try self.tlv(4, &.{authenticated_safe})) });
    }
    fn cms(self: DerFixture, plist: []const u8) ![]const u8 {
        const encap = try self.info(oid_data, try self.tlv(4, &.{plist}));
        const signed = try self.tlv(0x30, &.{ "\x02\x01\x01", "\x31\x06\x30\x04\x06\x02\x2a\x03", encap, "\x31\x05\x30\x03\x02\x01\x01" });
        return self.info(oid_signed_data, signed);
    }
};

test "offline signing preflight extracts only the CMS attached plist" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const der: DerFixture = .{ .a = ar.allocator() };
    const pfx = try der.pfx();
    var got = try preflightSigningAssets(testing.allocator, .{ .pkcs12 = pfx, .mobileprovisions = &.{try der.cms(profile_xml)} });
    defer got.deinit();
    const profile = got.profiles[0];
    try testing.expectEqualStrings("Sample & Demo ✓", profile.name);
    try testing.expectEqualStrings(old_guid, &profile.uuid);
    try testing.expectEqualStrings("DEMOTEAM01", profile.team_identifier);
    try testing.expectEqualStrings("2028-02-29T23:59:59Z", profile.expiration_date);
    try testing.expectEqualStrings("DEMOTEAM01.test.sample.app", profile.application_identifier);
    try testing.expectEqualStrings("test.sample.app", profile.bundle_identifier);
    try testing.expectError(error.InvalidProvisioningCms, preflightSigningAssets(testing.allocator, .{ .pkcs12 = pfx, .mobileprovisions = &.{profile_xml} }));
    const decoy = try der.info(oid_data, try der.tlv(4, &.{profile_xml}));
    try testing.expectError(error.InvalidProvisioningCms, preflightSigningAssets(testing.allocator, .{ .pkcs12 = pfx, .mobileprovisions = &.{decoy} }));
}

test "signing preflight rejects malformed DER and enforces input budgets" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const der: DerFixture = .{ .a = ar.allocator() };
    const pfx = try der.pfx();
    const cms = try der.cms(profile_xml);
    for ([_][]const u8{ "", "\x30\x80\x00\x00", "\x30\x81\x00", "\x30\x03\x02\x01\x03", pfx[0 .. pfx.len - 1] }) |bad| {
        try testing.expectError(error.InvalidPkcs12, preflightSigningAssets(testing.allocator, .{ .pkcs12 = bad, .mobileprovisions = &.{cms} }));
    }
    const wrong_version = try der.a.dupe(u8, pfx);
    wrong_version[4] = 2;
    try testing.expectError(error.InvalidPkcs12, preflightSigningAssets(testing.allocator, .{ .pkcs12 = wrong_version, .mobileprovisions = &.{cms} }));
    const p12_big = try der.a.alloc(u8, max_p12_bytes + 1);
    try testing.expectError(error.AssetLimit, preflightSigningAssets(testing.allocator, .{ .pkcs12 = p12_big, .mobileprovisions = &.{cms} }));
    const profile_big = try der.a.alloc(u8, max_profile_bytes + 1);
    try testing.expectError(error.AssetLimit, preflightSigningAssets(testing.allocator, .{ .pkcs12 = pfx, .mobileprovisions = &.{profile_big} }));
    const raw_plist_big = try der.a.alloc(u8, max_plist_bytes + 1);
    @memset(raw_plist_big, 'x');
    try testing.expectError(error.AssetLimit, preflightSigningAssets(testing.allocator, .{ .pkcs12 = pfx, .mobileprovisions = &.{try der.cms(raw_plist_big)} }));
    try testing.expectError(error.AssetLimit, preflightSigningAssets(testing.allocator, .{ .pkcs12 = pfx, .mobileprovisions = &(@as([max_profiles + 1][]const u8, @splat(cms))) }));
    try testing.expectError(error.InvalidProvisioningCms, preflightSigningAssets(testing.allocator, .{ .pkcs12 = pfx, .mobileprovisions = &.{cms[0 .. cms.len - 1]} }));
    const trail = try std.mem.concat(der.a, u8, &.{ cms, "x" });
    try testing.expectError(error.InvalidProvisioningCms, preflightSigningAssets(testing.allocator, .{ .pkcs12 = pfx, .mobileprovisions = &.{trail} }));
    try testing.expectError(error.DuplicateProfile, preflightSigningAssets(testing.allocator, .{ .pkcs12 = pfx, .mobileprovisions = &.{ cms, cms } }));
}

test "signing preflight refuses XML entities, duplicate keys, invalid dates and ambiguous team identity" {
    var ar = std.heap.ArenaAllocator.init(testing.allocator);
    defer ar.deinit();
    const der: DerFixture = .{ .a = ar.allocator() };
    const pfx = try der.pfx();
    const cases = [_]struct { from: []const u8, to: []const u8, err: SigningError }{
        .{ .from = "&amp;", .to = "&external;", .err = error.InvalidPlist },
        .{ .from = "&amp;", .to = "&#0;", .err = error.InvalidPlist },
        .{ .from = "encoding=\"UTF-8\"", .to = "encoding=\"UTF-16\"", .err = error.InvalidPlist },
        .{ .from = "PropertyList-1.0.dtd\">", .to = "PropertyList-1.0.dtd\" [<!ENTITY x SYSTEM 'file:///example'>]>", .err = error.InvalidPlist },
        .{ .from = "<key>Name</key>", .to = "<key>N&#97;me</key><string>duplicate</string><key>Name</key>", .err = error.InvalidPlist },
        .{ .from = "2028-02-29", .to = "2027-02-29", .err = error.InvalidProfile },
        .{ .from = "<string>DEMOTEAM01</string></array>", .to = "<string>DEMOTEAM01</string><string>DEMOTEAM02</string></array>", .err = error.InvalidProfile },
        .{ .from = "DEMOTEAM01.test.sample.app", .to = "DIFFERENT.test.sample.app", .err = error.InvalidProfile },
        .{ .from = "test.sample.app", .to = "test.*.app", .err = error.InvalidProfile },
        .{ .from = "<key>UUID</key>", .to = "<key>notUUID</key>", .err = error.InvalidProfile },
    };
    for (cases) |item| {
        const plist = try std.mem.replaceOwned(u8, der.a, profile_xml, item.from, item.to);
        try testing.expectError(item.err, preflightSigningAssets(testing.allocator, .{ .pkcs12 = pfx, .mobileprovisions = &.{try der.cms(plist)} }));
    }
}

test "header-aware real transport refuses an invalid request before opening a socket" {
    var http_client: http.Client = .{ .allocator = testing.allocator, .io = testing.io };
    defer http_client.deinit();
    var adapter: HttpTransport = .{ .client = &http_client };
    defer adapter.deinit();
    const t = adapter.transport();
    var diag: net.RequestDiagnostic = .{};
    try testing.expectError(error.InvalidRequest, t.fetch_fn(t.context, testing.allocator, .{ .url = "https://dev.azure.com/demo-org", .method = .TRACE, .max_redirect_hops = 0 }, &diag));
    try testing.expectEqual(net.Effect.not_sent, diag.effect);
}

fn serveInventory(listener: *std.Io.net.Server) !void {
    const io = testing.io;
    const continuation = "HTTP/1.1 200 OK\r\nConnection: close\r\nX-MS-ContinuationToken: cursor\r\nX-VSS-E2EID: demo2345\r\n\r\n" ++ no_files;
    const truncated = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 512\r\n\r\n" ++ no_files;
    for ([_][]const u8{ continuation, truncated }) |response| {
        const stream = try listener.accept(io);
        defer stream.close(io);
        var read_buf: [4096]u8 = undefined;
        var reader = stream.reader(io, &read_buf);
        try testing.expectEqualStrings("GET /demo-org" ++ inventory_url ++ " HTTP/1.1\r\n", try reader.interface.takeDelimiterInclusive('\n'));
        while (!eql(try reader.interface.takeDelimiterInclusive('\n'), "\r\n")) {}
        var write_buf: [2048]u8 = undefined;
        var writer = stream.writer(io, &write_buf);
        try writer.interface.writeAll(response);
        try writer.interface.flush();
    }
}

test "real loopback preserves pagination headers and rejects incomplete fixed-length bodies" {
    const io = testing.io;
    const endpoint = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var listener = try endpoint.listen(io, .{});
    defer listener.deinit(io);
    var peer = try io.concurrent(serveInventory, .{&listener});
    defer peer.cancel(io) catch {};
    var http_client: http.Client = .{ .allocator = testing.allocator, .io = io };
    defer http_client.deinit();
    var adapter: HttpTransport = .{ .client = &http_client };
    defer adapter.deinit();
    var url: [80]u8 = undefined;
    const origin = try std.fmt.bufPrint(&url, "http://127.0.0.1:{d}/demo-org", .{listener.socket.address.getPort()});
    const c: Client = .{ .org_url = origin, .project = "sample-project", .transport = adapter.transport() };
    const partial = try expectFailure(c.listSecureFiles(testing.allocator), .incomplete_response, .ok, .no_write);
    try testing.expectEqualStrings("demo2345", partial.diagnostic.request_id.?.slice());
    const short = try expectFailure(c.listSecureFiles(testing.allocator), .request_failed, .ok, .no_write);
    try testing.expectEqual(net.Category.response_body, short.diagnostic.category.?);
    try peer.await(io);
}

const ObserveFree = struct {
    frees: usize = 0,
    clean: bool = true,

    fn allocator(self: *ObserveFree) Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = Allocator.noResize, .remap = Allocator.noRemap, .free = free } };
    }
    fn alloc(_: *anyopaque, len: usize, alignment: std.mem.Alignment, addr: usize) ?[*]u8 {
        return testing.allocator.rawAlloc(len, alignment, addr);
    }
    fn free(ctx: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, addr: usize) void {
        const self: *ObserveFree = @ptrCast(@alignCast(ctx));
        self.frees += 1;
        for (bytes) |b| if (b != 0) {
            self.clean = false;
        };
        testing.allocator.rawFree(bytes, alignment, addr);
    }
};

test "secret buffer and workspace deinit scrub bytes before allocator release" {
    var observer: ObserveFree = .{};
    var secret = try cred.SecretBuffer.init(observer.allocator(), fixture_secret);
    secret.deinit();
    try testing.expectEqual(@as(usize, 1), observer.frees);
    try testing.expect(observer.clean);
    var scrubber: Wiping = .{ .parent = observer.allocator() };
    var arena = std.heap.ArenaAllocator.init(scrubber.allocator());
    _ = try arena.allocator().dupe(u8, fixture_secret);
    const moved = try arena.allocator().alloc(u8, 1024);
    @memset(moved, 'x');
    arena.deinit();
    try testing.expect(observer.frees > 1);
    try testing.expect(observer.clean);
}
