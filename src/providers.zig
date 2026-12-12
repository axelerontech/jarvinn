//! Issue and pull-request clients. Provider scopes and credentials are borrowed;
//! successful operation results own their normalized data independently.
const std = @import("std");
const net = @import("net");
const cred = @import("cred.zig");
const Allocator = std.mem.Allocator;
const http = std.http;
const assert = std.debug.assert;
const Json = std.json.Value;

pub const ProviderKind = enum { azdo, github, gitlab, jira };

pub const WorkItem = struct {
    id: []const u8,
    title: []const u8,
    state: []const u8 = "",
    kind: []const u8 = "",
    assigned_to: []const u8 = "",
    area_path: []const u8 = "",
    priority: ?u32 = null,
    url: []const u8 = "",
    updated_at: []const u8 = "",
    description: []const u8 = "",
    tags: []const []const u8 = &.{},
};

pub const Comment = struct {
    id: []const u8,
    author: []const u8 = "",
    body: []const u8 = "",
    created_at: []const u8 = "",
    updated_at: []const u8 = "",
};

pub const Revision = struct {
    rev: u32,
    changed_by: []const u8,
    changed_at: []const u8,
    field_changes_json: []const u8,
};

pub const Relation = struct {
    rel_type: []const u8,
    target_id: []const u8,
    target_url: []const u8,
    /// A recognized work-item link inside the configured organization, not a
    /// claim that the target exists or was fetched.
    resolved_local: bool,
};

pub const PullRequest = struct {
    id: []const u8,
    title: []const u8,
    state: []const u8 = "",
    source_branch: []const u8 = "",
    target_branch: []const u8 = "",
    author: []const u8 = "",
    url: []const u8 = "",
    created_at: []const u8 = "",
};

pub const Project = struct { id: []const u8, name: []const u8, description: []const u8, url: []const u8 };

/// The backend consumes options synchronously. An injected backend may return
/// raw response headers (borrowed through the end of ProviderHttp.request),
/// or populate the diagnostic directly using the supplied request-ID names.
/// Response bodies are owned by the request allocator on successful return.
pub const Transport = struct {
    context: *anyopaque,
    fetch_fn: *const fn (*anyopaque, Allocator, net.FetchOptions, *net.RequestDiagnostic) net.FetchError!Response,

    pub const Response = struct {
        status: http.Status,
        body: []u8,
        headers: ?[]const http.Header = null,
    };

    pub fn fromHttpClient(client: *http.Client) Transport {
        return .{ .context = client, .fetch_fn = fetchReal };
    }

    fn fetchReal(context: *anyopaque, allocator: Allocator, options: net.FetchOptions, diagnostic: *net.RequestDiagnostic) net.FetchError!Response {
        const client: *http.Client = @ptrCast(@alignCast(context));
        const result = try net.fetch(client, allocator, options, diagnostic);
        assert(result.status.class() == .success);
        assert(result.body.len <= options.max_body_bytes);
        return .{ .status = result.status, .body = result.body };
    }
};

pub const Auth = union(enum) {
    anonymous,
    /// AzDO PAT, GitHub bearer, GitLab private token, or Jira bearer.
    token: *const cred.SecretString,
    jira_basic: struct { username: []const u8, token: *const cred.SecretString },
    /// Store reads are gated by origin checks and emit only finite audit labels.
    stored: struct {
        store: cred.CredentialStore,
        account: []const u8,
        jira_username: ?[]const u8 = null,
        audit: ?cred.AuditLogger = null,
    },
};

pub const ProviderHttp = struct {
    kind: ProviderKind,
    configured_origin: []const u8,
    transport: Transport,
    auth: Auth = .anonymous,
    max_body_bytes: usize = net.default_max_body_bytes,

    pub const ResponseResult = union(enum) { success: net.FetchResult, failure: net.RequestDiagnostic };

    pub fn request(self: ProviderHttp, allocator: Allocator, method: http.Method, operation: net.Operation, url: []const u8, payload: ?[]const u8) ResponseResult {
        var diagnostic: net.RequestDiagnostic = .{ .method = method, .operation = operation };
        if (method == .CONNECT or method == .TRACE or (payload != null and !method.requestHasBody()) or
            !validRequestUrl(url))
            return failed(diagnostic, .invalid_request);

        var loaded: cred.SecretString = .{};
        defer loaded.deinit();
        var secret: []const u8 = "";
        var username: ?[]const u8 = null;
        switch (self.auth) {
            .anonymous => {
                // No credentials can enter this branch; plain HTTP is useful
                // for public services and testing (including real loopback).
                const configured = cred.normalizeOrigin(self.configured_origin) catch return failed(diagnostic, .invalid_request);
                const destination = cred.normalizeOrigin(url) catch return failed(diagnostic, .invalid_request);
                if (!configured.eql(destination)) return failed(diagnostic, .invalid_request);
            },
            .stored => |binding| {
                loaded = binding.store.getForRequest(allocator, .{
                    .account = binding.account,
                    .origin = self.configured_origin,
                }, url, binding.audit) catch |err| return failed(diagnostic, switch (err) {
                    error.OutOfMemory => .resource_exhausted,
                    else => .invalid_request,
                });
                secret = loaded.reveal();
                username = binding.jira_username;
            },
            .token, .jira_basic => {
                cred.validateCredentialOrigin(self.configured_origin, url) catch return failed(diagnostic, .invalid_request);
                switch (self.auth) {
                    .token => |token| secret = token.reveal(),
                    .jira_basic => |basic| {
                        secret = basic.token.reveal();
                        username = basic.username;
                    },
                    else => unreachable,
                }
            },
        }

        var headers: [4]http.Header = undefined;
        var len: usize = 0;
        headers[len] = .{ .name = "Accept", .value = if (self.kind == .github) "application/vnd.github+json" else "application/json" };
        len += 1;
        if (self.kind == .github) {
            headers[len] = .{ .name = "X-GitHub-Api-Version", .value = "2022-11-28" };
            len += 1;
        }
        if (payload != null) {
            headers[len] = .{ .name = "Content-Type", .value = "application/json" };
            len += 1;
        }
        var auth_value: []u8 = &.{};
        defer {
            std.crypto.secureZero(u8, auth_value);
            allocator.free(auth_value);
        }
        if (self.auth != .anonymous) {
            if (secret.len == 0) return failed(diagnostic, .invalid_request);
            for (secret) |c| if (!std.ascii.isGraphical(c)) return failed(diagnostic, .invalid_request);
            if (username) |user| {
                if (self.kind != .jira or user.len == 0 or std.mem.findScalar(u8, user, ':') != null)
                    return failed(diagnostic, .invalid_request);
                for (user) |c| if (std.ascii.isControl(c)) return failed(diagnostic, .invalid_request);
            }
            const basic_user = if (self.kind == .azdo) @as(?[]const u8, "") else username;
            if (basic_user) |user| {
                auth_value = basicAuthorization(allocator, user, secret) catch return failed(diagnostic, .resource_exhausted);
            } else if (self.kind != .gitlab) {
                auth_value = std.fmt.allocPrint(allocator, "Bearer {s}", .{secret}) catch return failed(diagnostic, .resource_exhausted);
            }
            headers[len] = if (self.kind == .gitlab)
                .{ .name = "PRIVATE-TOKEN", .value = secret }
            else
                .{ .name = "Authorization", .value = auth_value };
            len += 1;
        }
        assert(len <= headers.len);
        assert(len != 0);
        const id_names: []const []const u8 = switch (self.kind) {
            .azdo => &.{ "x-ms-request-id", "x-vss-e2eid", "x-tfs-session" },
            .github => &.{"x-github-request-id"},
            .gitlab => &.{},
            .jira => &.{ "atl-traceid", "x-arequestid" },
        };
        const response = self.transport.fetch_fn(self.transport.context, allocator, .{
            .url = url,
            .method = method,
            .operation = operation,
            .headers = headers[0..len],
            .payload = payload,
            .max_body_bytes = self.max_body_bytes,
            .max_redirect_hops = 0, // A provider endpoint may not delegate to another URL.
            .extra_request_id_headers = id_names,
            .extra_sensitive_headers = &.{"PRIVATE-TOKEN"},
        }, &diagnostic) catch |err| {
            if (diagnostic.category == null) switch (err) {
                error.InvalidRequest, error.ConnectFailed => {},
                // A backend that supplies no metadata cannot certify that a
                // request with any other failure had no effect.
                else => diagnostic.effect = .unknown,
            };
            redactRequestId(&diagnostic, secret, auth_value);
            return failed(diagnostic, diagnostic.category orelse switch (err) {
                error.InvalidRequest => .invalid_request,
                error.OutOfMemory => .resource_exhausted,
                error.Canceled => .canceled,
                error.BodyTooLarge => .body_too_large,
                error.HttpStatus => .http_status,
                error.ReadFailed => .response_body,
                error.UnsupportedEncoding => .unsupported_encoding,
                error.InvalidRedirect, error.InsecureRedirect, error.RedirectLocationTooLong, error.TooManyRedirects, error.CrossOriginPayload => .redirect,
                else => .transport,
            });
        };
        diagnostic.effect = .unknown;
        diagnostic.http_status = response.status;
        if (response.headers) |received| {
            diagnostic.request_id = null;
            // net.fetch does the equivalent validation as it streams raw headers.
            if (net.extractRequestId(received, id_names)) |value| {
                var id: net.RequestId = .{};
                assert(value.len <= id.bytes.len);
                @memcpy(id.bytes[0..value.len], value);
                id.len = @intCast(value.len);
                diagnostic.request_id = id;
            }
        }
        redactRequestId(&diagnostic, secret, auth_value);
        if (response.status.class() != .success or response.body.len > self.max_body_bytes) {
            allocator.free(response.body);
            return failed(diagnostic, switch (response.status.class()) {
                .success => .body_too_large,
                .redirect => .redirect,
                else => .http_status,
            });
        }
        return .{ .success = .{ .status = response.status, .body = response.body, .request_id = diagnostic.request_id } };
    }

    fn failed(diagnostic: net.RequestDiagnostic, category: net.Category) ResponseResult {
        var copy = diagnostic;
        copy.category = category;
        return .{ .failure = copy };
    }
};

fn validRequestUrl(url: []const u8) bool {
    var i: usize = 0;
    while (i < url.len) : (i += 1) {
        const c = url[i];
        if (!std.ascii.isGraphical(c) or c == '#' or c == '\\') return false;
        if (c == '%') {
            if (url.len - i < 3 or !std.ascii.isHex(url[i + 1]) or !std.ascii.isHex(url[i + 2])) return false;
            i += 2;
        }
    }
    return url.len != 0;
}

fn basicAuthorization(allocator: Allocator, username: []const u8, token: []const u8) Allocator.Error![]u8 {
    assert(token.len != 0);
    const plain = try std.fmt.allocPrint(allocator, "{s}:{s}", .{ username, token });
    defer {
        std.crypto.secureZero(u8, plain);
        allocator.free(plain);
    }
    const prefix = "Basic ";
    const encoder = std.base64.standard.Encoder;
    const value = try allocator.alloc(u8, prefix.len + encoder.calcSize(plain.len));
    @memcpy(value[0..prefix.len], prefix);
    const encoded = encoder.encode(value[prefix.len..], plain);
    assert(prefix.len + encoded.len == value.len);
    return value;
}

fn redactRequestId(diagnostic: *net.RequestDiagnostic, secret: []const u8, auth_value: []const u8) void {
    if (diagnostic.request_id) |id| {
        // Request IDs are untrusted; even syntax-valid values may reflect a token.
        const wire_token = if (std.mem.startsWith(u8, auth_value, "Basic ")) auth_value["Basic ".len..] else secret;
        if (id.len > id.bytes.len or containsSecret(id.slice(), secret) or containsSecret(id.slice(), wire_token))
            diagnostic.request_id = null;
    }
}

fn containsSecret(haystack: []const u8, secret: []const u8) bool {
    return secret.len != 0 and std.mem.find(u8, haystack, secret) != null;
}

pub const PageOptions = struct {
    // Azure WIQL uses page_size * max_pages as its ID cap, then retrieves those
    // IDs in batches of at most 200; it does not expose a WIQL page cursor.
    page_size: u16 = 100,
    max_pages: u16 = 10,

    fn validate(self: PageOptions) Err!void {
        if (self.page_size == 0 or self.page_size > 100 or self.max_pages == 0 or self.max_pages > 100)
            return error.InvalidRequest;
    }
};

pub fn Page(comptime T: type) type {
    return struct {
        items: []const T,
        /// The bound was hit and the last page may not have been the last one.
        truncated: bool,
    };
}

pub fn Result(comptime T: type) type {
    return union(enum) {
        success: struct {
            value: T,
            arena: std.heap.ArenaAllocator,
        },
        failure: net.RequestDiagnostic,

        pub fn deinit(self: *@This()) void {
            if (self.* == .success) self.success.arena.deinit();
            self.* = undefined;
        }
    };
}

pub const Scope = union(ProviderKind) {
    /// `configured_origin` includes the server's organization/collection path.
    azdo: struct { project: []const u8, repository: []const u8 = "" },
    /// Use https://api.github.com or https://HOST/api/v3 for Enterprise Server.
    github: struct { owner: []const u8, repository: []const u8 },
    /// `configured_origin` is GitLab's installation URL, without /api/v4.
    gitlab: struct { project: []const u8 },
    /// `configured_origin` is the Jira installation URL, without /rest/api/3.
    jira,
};

pub const WorkItemQuery = struct {
    /// Flat WIQL (AzDO) or JQL (Jira). Jira defaults to issues updated within
    /// the last year because Jira Cloud rejects unbounded JQL searches.
    query: []const u8 = "",
    pages: PageOptions = .{},
};

pub const NewPullRequest = struct {
    title: []const u8,
    source_branch: []const u8,
    target_branch: []const u8,
    description: []const u8 = "",
};

pub const Provider = struct {
    http_client: ProviderHttp,
    scope: Scope,

    pub fn listWorkItems(self: Provider, allocator: Allocator, options: WorkItemQuery) Result(Page(WorkItem)) {
        const method: http.Method = switch (self.scope) {
            .azdo, .jira => .POST,
            else => .GET,
        };
        return self.run(allocator, Page(WorkItem), method, .list, listItems, .{options});
    }

    pub fn getWorkItem(self: Provider, allocator: Allocator, id: []const u8) Result(WorkItem) {
        return self.run(allocator, WorkItem, .GET, .read, getItem, .{id});
    }

    pub fn listComments(self: Provider, allocator: Allocator, id: []const u8, pages: PageOptions) Result(Page(Comment)) {
        return self.run(allocator, Page(Comment), .GET, .list, comments, .{ id, pages });
    }

    pub fn listPullRequests(self: Provider, allocator: Allocator, pages: PageOptions) Result(Page(PullRequest)) {
        return self.run(allocator, Page(PullRequest), .GET, .list, pullRequests, .{pages});
    }

    pub fn createPullRequest(self: Provider, allocator: Allocator, input: NewPullRequest) Result(PullRequest) {
        return self.run(allocator, PullRequest, .POST, .create, createPr, .{input});
    }

    pub fn batchWorkItems(self: Provider, allocator: Allocator, ids: []const []const u8) Result([]const WorkItem) {
        return self.run(allocator, []const WorkItem, .GET, .read, batchItems, .{ids});
    }

    pub fn listRevisions(self: Provider, allocator: Allocator, id: []const u8, pages: PageOptions) Result(Page(Revision)) {
        return self.run(allocator, Page(Revision), .GET, .list, revisions, .{ id, pages });
    }

    pub fn listRelations(self: Provider, allocator: Allocator, id: []const u8) Result([]const Relation) {
        return self.run(allocator, []const Relation, .GET, .read, relations, .{id});
    }

    pub fn discoverProjects(self: Provider, allocator: Allocator, pages: PageOptions) Result(Page(Project)) {
        return self.run(allocator, Page(Project), .GET, .list, projects, .{pages});
    }

    fn run(self: Provider, allocator: Allocator, comptime T: type, method: http.Method, operation: net.Operation, comptime func: anytype, args: anytype) Result(T) {
        var arena = std.heap.ArenaAllocator.init(allocator);
        var session: Session = .{
            .provider = self,
            .allocator = allocator,
            .out = arena.allocator(),
            .diagnostic = .{ .method = method, .operation = operation },
        };
        const value = @call(.auto, func, .{&session} ++ args) catch |err| {
            arena.deinit();
            const category: net.Category = switch (err) {
                error.InvalidRequest => .invalid_request,
                error.MalformedResponse => .response_body,
                error.OutOfMemory => .resource_exhausted,
                error.RequestFailed => session.diagnostic.category orelse unreachable,
            };
            session.diagnostic.category = category;
            return .{ .failure = session.diagnostic };
        };
        assert(session.diagnostic.category == null);
        return .{ .success = .{ .value = value, .arena = arena } };
    }
};

const Err = error{ InvalidRequest, MalformedResponse, RequestFailed, OutOfMemory };

const Session = struct {
    provider: Provider,
    allocator: Allocator,
    out: Allocator,
    diagnostic: net.RequestDiagnostic,

    fn base(self: *const Session) Err![]const u8 {
        const configured = self.provider.http_client.configured_origin;
        if (self.provider.http_client.kind != std.meta.activeTag(self.provider.scope) or
            std.mem.findAny(u8, configured, "?#") != null) return error.InvalidRequest;
        _ = cred.normalizeOrigin(configured) catch return error.InvalidRequest;
        const trimmed = std.mem.trimEnd(u8, configured, "/");
        assert(trimmed.len != 0);
        return trimmed;
    }

    fn repo(self: *const Session) Err![]const u8 {
        const origin = try self.base();
        return switch (self.provider.scope) {
            .azdo => |az| self.fmt("{s}/{s}/_apis/git/repositories/{s}", .{ origin, try self.segment(az.project), try self.segment(az.repository) }),
            .github => |gh| self.fmt("{s}/repos/{s}/{s}", .{ origin, try self.segment(gh.owner), try self.segment(gh.repository) }),
            .gitlab => |gl| self.fmt("{s}/api/v4/projects/{s}", .{ origin, try self.segment(gl.project) }),
            .jira => error.InvalidRequest,
        };
    }

    fn wit(self: *const Session) Err![]const u8 {
        const origin = try self.base();
        return switch (self.provider.scope) {
            .azdo => |az| self.fmt("{s}/{s}/_apis/wit", .{ origin, try self.segment(az.project) }),
            .github, .gitlab => self.repo(),
            .jira => self.fmt("{s}/rest/api/3", .{origin}),
        };
    }

    fn item(self: *const Session, id: []const u8) Err![]const u8 {
        const kind = std.meta.activeTag(self.provider.scope);
        if (kind == .jira) {
            if (!jiraKey(id)) return error.InvalidRequest;
        } else if (!positiveId(id)) return error.InvalidRequest;
        const path: []const u8 = switch (kind) {
            .azdo => "workitems",
            .github, .gitlab => "issues",
            .jira => "issue",
        };
        return self.fmt("{s}/{s}/{s}", .{ try self.wit(), path, try self.segment(id) });
    }

    fn segment(self: *const Session, value: []const u8) Err![]const u8 {
        var components = std.mem.splitScalar(u8, value, '/');
        while (components.next()) |component| {
            if (component.len == 0 or eql(component, ".") or eql(component, "..")) return error.InvalidRequest;
        }
        for (value) |c| if (std.ascii.isControl(c) or c == '\\') return error.InvalidRequest;
        return escape(self.out, value);
    }

    fn fmt(self: *const Session, comptime format: []const u8, args: anytype) Err![]const u8 {
        return std.fmt.allocPrint(self.out, format, args);
    }

    fn read(self: *Session, method: http.Method, url: []const u8, payload: ?[]const u8) Err!std.json.Parsed(Json) {
        const operation = self.diagnostic.operation;
        switch (self.provider.http_client.request(self.allocator, method, operation, url, payload)) {
            .success => |fetched| {
                var response = fetched;
                defer response.deinit(self.allocator);
                self.diagnostic = .{
                    .method = method,
                    .operation = operation,
                    .http_status = response.status,
                    .request_id = response.request_id,
                    .effect = .unknown,
                };
                assert(response.status.class() == .success);
                return std.json.parseFromSlice(Json, self.allocator, response.body, .{ .allocate = .alloc_always }) catch |err| switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                    else => error.MalformedResponse,
                };
            },
            .failure => |diagnostic| {
                assert(diagnostic.category != null);
                self.diagnostic = diagnostic;
                return error.RequestFailed;
            },
        }
    }

    fn copy(self: *const Session, value: []const u8) Err![]const u8 {
        if (value.len == 0) return "";
        return self.out.dupe(u8, value);
    }
};

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn positiveId(id: []const u8) bool {
    if (id.len == 0 or id[0] == '0') return false;
    for (id) |byte| if (!std.ascii.isDigit(byte)) return false;
    return (std.fmt.parseInt(u64, id, 10) catch return false) != 0;
}

fn unreserved(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or switch (byte) {
        '-', '.', '_', '~' => true,
        else => false,
    };
}

fn escape(allocator: Allocator, value: []const u8) Err![]const u8 {
    var len = value.len;
    for (value) |byte| if (!unreserved(byte)) {
        len += 2;
    };
    if (len == value.len) return value;
    const encoded = try allocator.alloc(u8, len);
    const hex = "0123456789ABCDEF";
    var index: usize = 0;
    for (value) |byte| {
        assert(index < encoded.len);
        if (unreserved(byte)) {
            encoded[index] = byte;
            index += 1;
        } else {
            encoded[index..][0..3].* = .{ '%', hex[byte >> 4], hex[byte & 15] };
            index += 3;
        }
    }
    assert(index == encoded.len);
    return encoded;
}

fn field(value: Json, name: []const u8) Json {
    return if (value == .object) value.object.get(name) orelse .null else .null;
}

fn text(value: Json) []const u8 {
    return if (value == .string) value.string else "";
}

fn requiredText(value: Json, name: []const u8) Err![]const u8 {
    const member = field(value, name);
    if (member != .string) return error.MalformedResponse;
    return member.string;
}

fn items(value: Json) Err![]const Json {
    return if (value == .array) value.array.items else error.MalformedResponse;
}

fn firstText(a: []const u8, b: []const u8) []const u8 {
    return if (a.len == 0) b else a;
}

fn userName(value: Json, primary: []const u8, fallback: []const u8) []const u8 {
    if (value == .string) return value.string;
    return firstText(text(field(value, primary)), text(field(value, fallback)));
}

fn idString(s: *const Session, value: Json) Err![]const u8 {
    switch (value) {
        .integer => |n| if (n > 0) return s.fmt("{d}", .{n}),
        .string, .number_string => |id| if (positiveId(id)) return s.copy(id),
        else => {},
    }
    return error.MalformedResponse;
}

fn parseUnsigned(comptime T: type, value: Json) ?T {
    return switch (value) {
        .integer => |n| std.math.cast(T, n),
        .string => |str| std.fmt.parseInt(T, str, 10) catch null,
        else => null,
    };
}

fn parseTags(s: *const Session, value: Json) Err![]const []const u8 {
    if (value == .null) return &.{};
    var result: std.ArrayList([]const u8) = .empty;
    if (value == .string) {
        var parts = std.mem.splitScalar(u8, value.string, ';');
        while (parts.next()) |part| {
            const tag = std.mem.trim(u8, part, " \t");
            if (tag.len != 0) try result.append(s.out, try s.copy(tag));
        }
    } else {
        for (try items(value)) |label| {
            const tag = if (label == .object) try requiredText(label, "name") else text(label);
            if (tag.len == 0) return error.MalformedResponse;
            try result.append(s.out, try s.copy(tag));
        }
    }
    return result.toOwnedSlice(s.out);
}

fn richText(s: *const Session, value: Json) Err![]const u8 {
    if (value == .string) return s.copy(value.string);
    if (value == .null) return "";
    if (value != .object or !eql(text(field(value, "type")), "doc")) return error.MalformedResponse;
    var buffer: std.ArrayList(u8) = .empty;
    try appendRichText(s.out, &buffer, value, 0);
    return std.mem.trimEnd(u8, try buffer.toOwnedSlice(s.out), "\n");
}

fn appendRichText(allocator: Allocator, buffer: *std.ArrayList(u8), node: Json, depth: u8) Err!void {
    if (depth == 64 or node != .object) return error.MalformedResponse;
    const kind = try requiredText(node, "type");
    if (eql(kind, "text")) {
        try buffer.appendSlice(allocator, try requiredText(node, "text"));
    } else if (eql(kind, "hardBreak")) {
        try buffer.append(allocator, '\n');
    } else if (eql(kind, "mention") or eql(kind, "emoji")) {
        const attrs = field(node, "attrs");
        try buffer.appendSlice(allocator, firstText(text(field(attrs, "text")), text(field(attrs, "shortName"))));
    } else if (field(node, "content") != .null) {
        const start = buffer.items.len;
        for (try items(field(node, "content"))) |child| try appendRichText(allocator, buffer, child, depth + 1);
        if (buffer.items.len != start and (eql(kind, "paragraph") or eql(kind, "heading") or eql(kind, "codeBlock")) and
            buffer.items[buffer.items.len - 1] != '\n') try buffer.append(allocator, '\n');
        assert(buffer.items.len >= start);
    }
}

fn jiraPriority(value: Json) ?u32 {
    const name = text(field(value, "name"));
    const order = [_][]const u8{ "Highest", "High", "Medium", "Low", "Lowest" };
    for (order, 1..) |known, rank| if (std.ascii.eqlIgnoreCase(known, name)) return @intCast(rank);
    return null;
}

fn jiraKey(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    return true;
}

fn parseWorkItem(s: *const Session, value: Json) Err!WorkItem {
    return switch (s.provider.scope) {
        .azdo => blk: {
            const fields = field(value, "fields");
            const id = try idString(s, field(value, "id"));
            const html_url = text(field(field(field(value, "_links"), "html"), "href"));
            break :blk .{
                .id = id,
                .title = try s.copy(try requiredText(fields, "System.Title")),
                .state = try s.copy(text(field(fields, "System.State"))),
                .kind = try s.copy(text(field(fields, "System.WorkItemType"))),
                .assigned_to = try s.copy(userName(field(fields, "System.AssignedTo"), "displayName", "uniqueName")),
                .area_path = try s.copy(text(field(fields, "System.AreaPath"))),
                .priority = parseUnsigned(u32, field(fields, "Microsoft.VSTS.Common.Priority")),
                .url = if (html_url.len != 0) try s.copy(html_url) else try s.fmt("{s}/_workitems/edit/{s}", .{ try s.base(), id }),
                .updated_at = try s.copy(text(field(fields, "System.ChangedDate"))),
                .description = try s.copy(text(field(fields, "System.Description"))),
                .tags = try parseTags(s, field(fields, "System.Tags")),
            };
        },
        .github, .gitlab => blk: {
            const is_gh = s.provider.scope == .github;
            const assignee = field(value, "assignee");
            const assignees = field(value, "assignees");
            const assigned_to = if (assignee != .null) assignee else if (assignees == .array and assignees.array.items.len != 0)
                assignees.array.items[0]
            else
                .null;
            break :blk .{
                .id = try idString(s, field(value, if (is_gh) "number" else "iid")),
                .title = try s.copy(try requiredText(value, "title")),
                .state = try s.copy(text(field(value, "state"))),
                .kind = try s.copy(if (is_gh)
                    (if (field(value, "pull_request") != .null) "pull_request" else "issue")
                else
                    firstText(text(field(value, "issue_type")), "issue")),
                .assigned_to = try s.copy(userName(assigned_to, if (is_gh) "login" else "name", "username")),
                .url = try s.copy(text(field(value, if (is_gh) "html_url" else "web_url"))),
                .updated_at = try s.copy(text(field(value, "updated_at"))),
                .description = try s.copy(text(field(value, if (is_gh) "body" else "description"))),
                .tags = try parseTags(s, field(value, "labels")),
            };
        },
        .jira => blk: {
            const key = try requiredText(value, "key");
            if (!jiraKey(key)) return error.MalformedResponse;
            const fields = field(value, "fields");
            break :blk .{
                .id = try s.copy(key),
                .title = try s.copy(try requiredText(fields, "summary")),
                .state = try s.copy(text(field(field(fields, "status"), "name"))),
                .kind = try s.copy(text(field(field(fields, "issuetype"), "name"))),
                .assigned_to = try s.copy(userName(field(fields, "assignee"), "displayName", "accountId")),
                .area_path = try s.copy(text(field(field(fields, "project"), "key"))),
                .priority = jiraPriority(field(fields, "priority")),
                .url = try s.fmt("{s}/browse/{s}", .{ try s.base(), key }),
                .updated_at = try s.copy(text(field(fields, "updated"))),
                .description = try richText(s, field(fields, "description")),
                .tags = try parseTags(s, field(fields, "labels")),
            };
        },
    };
}

fn parseComment(s: *const Session, value: Json) Err!Comment {
    const id = try idString(s, field(value, "id"));
    return switch (s.provider.scope) {
        .azdo => .{
            .id = id,
            .author = try s.copy(userName(field(value, "createdBy"), "displayName", "uniqueName")),
            .body = try s.copy(try requiredText(value, "text")),
            .created_at = try s.copy(text(field(value, "createdDate"))),
            .updated_at = try s.copy(text(field(value, "modifiedDate"))),
        },
        .github, .gitlab => .{
            .id = id,
            .author = try s.copy(if (s.provider.scope == .github)
                userName(field(value, "user"), "login", "name")
            else
                userName(field(value, "author"), "name", "username")),
            .body = try s.copy(try requiredText(value, "body")),
            .created_at = try s.copy(text(field(value, "created_at"))),
            .updated_at = try s.copy(text(field(value, "updated_at"))),
        },
        .jira => blk: {
            const body = field(value, "body");
            if (body == .null) return error.MalformedResponse;
            break :blk .{
                .id = id,
                .author = try s.copy(userName(field(value, "author"), "displayName", "accountId")),
                .body = try richText(s, body),
                .created_at = try s.copy(text(field(value, "created"))),
                .updated_at = try s.copy(text(field(value, "updated"))),
            };
        },
    };
}

fn branchName(ref: []const u8) []const u8 {
    const prefix = "refs/heads/";
    return if (std.mem.startsWith(u8, ref, prefix)) ref[prefix.len..] else ref;
}

fn parsePr(s: *const Session, value: Json) Err!PullRequest {
    const title = try s.copy(try requiredText(value, "title"));
    return switch (s.provider.scope) {
        .azdo => .{
            .id = try idString(s, field(value, "pullRequestId")),
            .title = title,
            .state = try s.copy(text(field(value, "status"))),
            .source_branch = try s.copy(branchName(text(field(value, "sourceRefName")))),
            .target_branch = try s.copy(branchName(text(field(value, "targetRefName")))),
            .author = try s.copy(userName(field(value, "createdBy"), "displayName", "uniqueName")),
            .url = try s.copy(firstText(text(field(field(field(value, "_links"), "web"), "href")), text(field(value, "url")))),
            .created_at = try s.copy(text(field(value, "creationDate"))),
        },
        .github => .{
            .id = try idString(s, field(value, "number")),
            .title = title,
            .state = try s.copy(text(field(value, "state"))),
            .source_branch = try s.copy(text(field(field(value, "head"), "ref"))),
            .target_branch = try s.copy(text(field(field(value, "base"), "ref"))),
            .author = try s.copy(userName(field(value, "user"), "login", "name")),
            .url = try s.copy(text(field(value, "html_url"))),
            .created_at = try s.copy(text(field(value, "created_at"))),
        },
        .gitlab => .{
            .id = try idString(s, field(value, "iid")),
            .title = title,
            .state = try s.copy(text(field(value, "state"))),
            .source_branch = try s.copy(text(field(value, "source_branch"))),
            .target_branch = try s.copy(text(field(value, "target_branch"))),
            .author = try s.copy(userName(field(value, "author"), "name", "username")),
            .url = try s.copy(text(field(value, "web_url"))),
            .created_at = try s.copy(text(field(value, "created_at"))),
        },
        .jira => unreachable,
    };
}

fn parseRevision(s: *const Session, value: Json) Err!Revision {
    const rev = parseUnsigned(u32, field(value, "rev")) orelse return error.MalformedResponse;
    if (rev == 0) return error.MalformedResponse;
    const fields = field(value, "fields");
    if (fields != .null and fields != .object) return error.MalformedResponse;
    // Stringify recurses and has a fixed nesting check in safe builds.
    if (!boundedJson(fields, 64)) return error.MalformedResponse;
    return .{
        .rev = rev,
        .changed_by = try s.copy(userName(field(value, "revisedBy"), "displayName", "uniqueName")),
        .changed_at = try s.copy(firstText(text(field(field(fields, "System.ChangedDate"), "newValue")), text(field(value, "revisedDate")))),
        .field_changes_json = if (fields == .null) "{}" else try std.json.Stringify.valueAlloc(s.out, fields, .{}),
    };
}

fn boundedJson(value: Json, remaining: u8) bool {
    if (remaining == 0) return false;
    switch (value) {
        .array => |array| for (array.items) |child| {
            if (!boundedJson(child, remaining - 1)) return false;
        },
        .object => |object| for (object.values()) |child| {
            if (!boundedJson(child, remaining - 1)) return false;
        },
        else => {},
    }
    return true;
}

fn parseProject(s: *const Session, value: Json) Err!Project {
    const id = try requiredText(value, "id");
    const name = try requiredText(value, "name");
    if (id.len == 0 or name.len == 0) return error.MalformedResponse;
    return .{
        .id = try s.copy(id),
        .name = try s.copy(name),
        .description = try s.copy(text(field(value, "description"))),
        .url = try s.copy(text(field(value, "url"))),
    };
}

const Pagination = enum { numbered_array, azure_value, azure_comments, jira_comments, jira_search };
const jira_fields = [_][]const u8{ "summary", "status", "issuetype", "assignee", "project", "priority", "updated", "description", "labels" };

fn nextCursor(s: *const Session, value: Json, previous: []const u8) Err![]const u8 {
    if (value == .null) return "";
    if (value != .string or value.string.len > 4096) return error.MalformedResponse;
    if (value.string.len != 0 and eql(value.string, previous)) return error.MalformedResponse;
    return s.copy(value.string);
}

fn collect(
    comptime T: type,
    comptime parse: fn (*const Session, Json) Err!T,
    s: *Session,
    pagination: Pagination,
    url_prefix: []const u8,
    options: PageOptions,
    query: []const u8,
    filter_pulls: bool,
) Err!Page(T) {
    try options.validate();
    var result: std.ArrayList(T) = .empty;
    var cursor: []const u8 = "";
    var skip: usize = 0;
    var more = true;
    for (1..@as(usize, options.max_pages) + 1) |page| {
        assert(skip <= @as(usize, options.max_pages) * options.page_size);
        assert(more);
        const url = switch (pagination) {
            .numbered_array => try s.fmt("{s}per_page={d}&page={d}", .{ url_prefix, options.page_size, page }),
            .azure_value => try s.fmt("{s}$top={d}&$skip={d}", .{ url_prefix, options.page_size, skip }),
            .azure_comments => if (cursor.len == 0)
                try s.fmt("{s}$top={d}", .{ url_prefix, options.page_size })
            else
                try s.fmt("{s}$top={d}&continuationToken={s}", .{ url_prefix, options.page_size, try escape(s.out, cursor) }),
            .jira_comments => try s.fmt("{s}maxResults={d}&startAt={d}", .{ url_prefix, options.page_size, skip }),
            .jira_search => url_prefix,
        };
        const body = if (pagination == .jira_search) try std.json.Stringify.valueAlloc(s.out, .{
            .jql = query,
            .maxResults = options.page_size,
            .fields = jira_fields,
            .nextPageToken = if (cursor.len != 0) @as(?[]const u8, cursor) else null,
        }, .{ .emit_null_optional_fields = false }) else null;
        const response = try s.read(if (body == null) .GET else .POST, url, body);
        defer response.deinit();
        const rows = try items(switch (pagination) {
            .numbered_array => response.value,
            .azure_value => field(response.value, "value"),
            .azure_comments, .jira_comments => field(response.value, "comments"),
            .jira_search => field(response.value, "issues"),
        });
        if (rows.len > options.page_size) return error.MalformedResponse;
        for (rows) |row| {
            if (filter_pulls and field(row, "pull_request") != .null) continue;
            try result.append(s.out, try parse(s, row));
        }
        switch (pagination) {
            .numbered_array, .azure_value => more = rows.len == options.page_size,
            .azure_comments => {
                cursor = try nextCursor(s, field(response.value, "continuationToken"), cursor);
                more = cursor.len != 0;
            },
            .jira_comments => {
                const start = parseUnsigned(usize, field(response.value, "startAt")) orelse return error.MalformedResponse;
                const total = parseUnsigned(usize, field(response.value, "total")) orelse return error.MalformedResponse;
                if (start != skip) return error.MalformedResponse;
                more = skip + rows.len < total;
                if (more and rows.len == 0) return error.MalformedResponse;
            },
            .jira_search => {
                cursor = try nextCursor(s, field(response.value, "nextPageToken"), cursor);
                more = cursor.len != 0;
                const last = field(response.value, "isLast");
                if (last != .null and (last != .bool or last.bool == more)) return error.MalformedResponse;
            },
        }
        if (!more) break;
        skip += rows.len;
    }
    assert(result.items.len <= @as(usize, options.page_size) * options.max_pages);
    return .{ .items = try result.toOwnedSlice(s.out), .truncated = more };
}

fn listItems(s: *Session, options: WorkItemQuery) Err!Page(WorkItem) {
    try options.pages.validate();
    if (!std.unicode.utf8ValidateSlice(options.query)) return error.InvalidRequest;
    const base = try s.wit();
    switch (s.provider.scope) {
        .azdo => {
            // WIQL has a result cap rather than page numbers. Fetch that
            // bounded set once, then hydrate it in GET batches of at most 200.
            const top = @as(usize, options.pages.page_size) * options.pages.max_pages;
            const url = try s.fmt("{s}/wiql?$top={d}&api-version=7.1", .{ base, top });
            const query = firstText(options.query, "SELECT [System.Id] FROM WorkItems WHERE [System.TeamProject] = @project ORDER BY [System.Id]");
            const payload = try std.json.Stringify.valueAlloc(s.out, .{ .query = query }, .{});
            const response = try s.read(.POST, url, payload);
            defer response.deinit();
            const found = try items(field(response.value, "workItems"));
            if (found.len > top) return error.MalformedResponse;
            const ids = try s.out.alloc([]const u8, found.len);
            for (found, ids) |row, *id| id.* = try idString(s, field(row, "id"));
            return .{ .items = try batchItems(s, ids), .truncated = found.len == top };
        },
        .github, .gitlab => {
            if (options.query.len != 0) return error.InvalidRequest;
            const github = s.provider.scope == .github;
            const suffix = if (github) "/issues?state=all&" else "/issues?scope=all&";
            return collect(WorkItem, parseWorkItem, s, .numbered_array, try s.fmt("{s}{s}", .{ base, suffix }), options.pages, "", github);
        },
        .jira => return collect(WorkItem, parseWorkItem, s, .jira_search, try s.fmt("{s}/search/jql", .{base}), options.pages, firstText(options.query, "updated >= -365d ORDER BY updated DESC"), false),
    }
}

fn getItem(s: *Session, id: []const u8) Err!WorkItem {
    const path = try s.item(id);
    const url = if (s.provider.scope == .azdo) try s.fmt("{s}?api-version=7.1", .{path}) else path;
    const response = try s.read(.GET, url, null);
    defer response.deinit();
    const item = try parseWorkItem(s, response.value);
    if (s.provider.scope != .jira and !eql(item.id, id)) return error.MalformedResponse;
    return item;
}

fn batchItems(s: *Session, ids: []const []const u8) Err![]const WorkItem {
    if (s.provider.scope != .azdo or ids.len > 20_000) return error.InvalidRequest;
    const base = try s.wit();
    // Validate the entire input before dispatching even the first batch.
    var unique: std.StringHashMapUnmanaged(void) = .empty;
    defer unique.deinit(s.allocator);
    for (ids) |id| {
        if (!positiveId(id)) return error.InvalidRequest;
        const entry = try unique.getOrPut(s.allocator, id);
        if (entry.found_existing) return error.InvalidRequest;
    }
    const result = try s.out.alloc(WorkItem, ids.len);
    var start: usize = 0;
    while (start < ids.len) {
        const size = @min(200, ids.len - start);
        const chunk = ids[start..][0..size];
        const joined = try std.mem.join(s.out, ",", chunk);
        const url = try s.fmt("{s}/workitems?ids={s}&errorPolicy=Fail&api-version=7.1", .{ base, joined });
        const response = try s.read(.GET, url, null);
        defer response.deinit();
        const found = try items(field(response.value, "value"));
        if (found.len != size) return error.MalformedResponse;
        var seen: std.StaticBitSet(200) = .empty;
        for (found) |row| {
            const item = try parseWorkItem(s, row);
            const index = for (chunk, 0..) |id, i| {
                if (eql(id, item.id)) break i;
            } else return error.MalformedResponse;
            if (seen.isSet(index)) return error.MalformedResponse;
            seen.set(index);
            result[start + index] = item;
        }
        assert(seen.count() == size);
        start += size;
    }
    assert(start == result.len);
    return result;
}

fn comments(s: *Session, id: []const u8, pages: PageOptions) Err!Page(Comment) {
    const base = try s.item(id);
    return switch (s.provider.scope) {
        .azdo => collect(Comment, parseComment, s, .azure_comments, try s.fmt("{s}/comments?api-version=7.1-preview.4&", .{base}), pages, "", false),
        .github => collect(Comment, parseComment, s, .numbered_array, try s.fmt("{s}/comments?", .{base}), pages, "", false),
        .gitlab => collect(Comment, parseComment, s, .numbered_array, try s.fmt("{s}/notes?", .{base}), pages, "", false),
        .jira => collect(Comment, parseComment, s, .jira_comments, try s.fmt("{s}/comment?", .{base}), pages, "", false),
    };
}

fn pullRequests(s: *Session, pages: PageOptions) Err!Page(PullRequest) {
    const base = try s.repo();
    return switch (s.provider.scope) {
        .azdo => collect(PullRequest, parsePr, s, .azure_value, try s.fmt("{s}/pullrequests?api-version=7.1&searchCriteria.status=all&", .{base}), pages, "", false),
        .github => collect(PullRequest, parsePr, s, .numbered_array, try s.fmt("{s}/pulls?state=all&", .{base}), pages, "", false),
        .gitlab => collect(PullRequest, parsePr, s, .numbered_array, try s.fmt("{s}/merge_requests?scope=all&", .{base}), pages, "", false),
        .jira => unreachable,
    };
}

fn createPr(s: *Session, input: NewPullRequest) Err!PullRequest {
    if (input.title.len == 0 or input.source_branch.len == 0 or input.target_branch.len == 0) return error.InvalidRequest;
    for ([_][]const u8{ input.title, input.source_branch, input.target_branch, input.description }) |value| {
        if (!std.unicode.utf8ValidateSlice(value)) return error.InvalidRequest;
    }
    const base = try s.repo();
    const suffix: []const u8 = switch (s.provider.scope) {
        .azdo => "/pullrequests?api-version=7.1",
        .github => "/pulls",
        .gitlab => "/merge_requests",
        .jira => unreachable,
    };
    const payload = switch (s.provider.scope) {
        .azdo => blk: {
            const head = branchName(input.source_branch);
            const target = branchName(input.target_branch);
            if (head.len == 0 or target.len == 0) return error.InvalidRequest;
            break :blk try std.json.Stringify.valueAlloc(s.out, .{
                .title = input.title,
                .sourceRefName = try s.fmt("refs/heads/{s}", .{head}),
                .targetRefName = try s.fmt("refs/heads/{s}", .{target}),
                .description = input.description,
            }, .{});
        },
        .github => try std.json.Stringify.valueAlloc(s.out, .{
            .title = input.title,
            .head = input.source_branch,
            .base = input.target_branch,
            .body = input.description,
        }, .{}),
        .gitlab => try std.json.Stringify.valueAlloc(s.out, .{
            .title = input.title,
            .source_branch = input.source_branch,
            .target_branch = input.target_branch,
            .description = input.description,
        }, .{}),
        .jira => unreachable,
    };
    const response = try s.read(.POST, try s.fmt("{s}{s}", .{ base, suffix }), payload);
    defer response.deinit();
    return parsePr(s, response.value);
}

fn revisions(s: *Session, id: []const u8, pages: PageOptions) Err!Page(Revision) {
    if (s.provider.scope != .azdo) return error.InvalidRequest;
    const prefix = try s.fmt("{s}/updates?api-version=7.1&", .{try s.item(id)});
    return collect(Revision, parseRevision, s, .azure_value, prefix, pages, "", false);
}

fn projects(s: *Session, pages: PageOptions) Err!Page(Project) {
    if (s.provider.scope != .azdo) return error.InvalidRequest;
    const prefix = try s.fmt("{s}/_apis/projects?api-version=7.1&", .{try s.base()});
    return collect(Project, parseProject, s, .azure_value, prefix, pages, "", false);
}

fn relations(s: *Session, id: []const u8) Err![]const Relation {
    if (s.provider.scope != .azdo) return error.InvalidRequest;
    const url = try s.fmt("{s}?$expand=relations&api-version=7.1", .{try s.item(id)});
    const response = try s.read(.GET, url, null);
    defer response.deinit();
    if (!eql(try idString(s, field(response.value, "id")), id)) return error.MalformedResponse;
    const links = field(response.value, "relations");
    if (links == .null) return &.{};
    const rows = try items(links);
    const output = try s.out.alloc(Relation, rows.len);
    const base = try s.base();
    for (rows, output) |row, *result| {
        const kind = try requiredText(row, "rel");
        const target = try requiredText(row, "url");
        const uri = std.Uri.parse(target) catch null;
        const link = if (uri) |parsed| parseWorkItemLink(parsed) else null;
        result.* = .{
            .rel_type = try s.copy(kind),
            .target_id = try s.copy(if (link) |work_item| work_item.id else ""),
            .target_url = try s.copy(target),
            .resolved_local = if (link) |work_item| localWorkItemLink(base, target, work_item.prefix) else false,
        };
    }
    assert(output.len == rows.len);
    return output;
}

fn parseWorkItemLink(uri: std.Uri) ?struct { prefix: []const u8, id: []const u8 } {
    const path = switch (uri.path) {
        inline else => |bytes| bytes,
    };
    const needle = "/_apis/wit/workitems/";
    if (path.len <= needle.len) return null;
    for (0..path.len - needle.len) |i| {
        if (!std.ascii.eqlIgnoreCase(path[i..][0..needle.len], needle)) continue;
        const id = path[i + needle.len ..];
        if (!positiveId(id)) return null;
        return .{ .prefix = path[0..i], .id = id };
    }
    return null;
}

fn localWorkItemLink(base: []const u8, target: []const u8, prefix: []const u8) bool {
    cred.validateCredentialOrigin(base, target) catch return false;
    const uri = std.Uri.parse(base) catch return false;
    const org_path = switch (uri.path) {
        inline else => |bytes| bytes,
    };
    if (!std.mem.startsWith(u8, prefix, org_path)) return false;
    const suffix = prefix[org_path.len..];
    // An organization-scoped item URL may also carry one project segment.
    if (suffix.len == 0) return true;
    if (suffix[0] != '/' or suffix.len == 1) return false;
    const segment = suffix[1..];
    for (segment) |byte| if (byte == '/' or byte == '%') return false;
    return !eql(segment, ".") and !eql(segment, "..");
}

const testing = std.testing;

const TestStep = struct {
    url: []const u8,
    method: http.Method = .GET,
    operation: net.Operation = .list,
    payload: ?[]const u8 = null,
    body: []const u8 = "[]",
    status: http.Status = .ok,
    headers: []const http.Header = &.{},
};

const Script = struct {
    steps: []const TestStep,
    token_header: ?http.Header = null,
    request_id_names: []const []const u8 = &.{},
    next: usize = 0,
    mismatch: ?anyerror = null,

    fn transport(self: *Script) Transport {
        return .{ .context = self, .fetch_fn = fetch };
    }

    fn check(self: *const Script, step: TestStep, options: net.FetchOptions) !void {
        try testing.expectEqualStrings(step.url, options.url);
        try testing.expectEqual(step.method, options.method.?);
        try testing.expectEqual(step.operation, options.operation);
        try testing.expectEqual(@as(u8, 0), options.max_redirect_hops);
        try testing.expectEqual(self.request_id_names.len, options.extra_request_id_headers.len);
        for (self.request_id_names, options.extra_request_id_headers) |expected, actual| try testing.expectEqualStrings(expected, actual);
        try testing.expectEqualStrings("PRIVATE-TOKEN", options.extra_sensitive_headers[0]);
        if (step.payload) |expected| {
            try testing.expectEqualStrings(expected, options.payload.?);
        } else try testing.expectEqual(null, options.payload);
        var found: usize = 0;
        var json_content_type = false;
        for (options.headers) |header| {
            if (eql(header.name, "Content-Type")) json_content_type = eql(header.value, "application/json");
            if (!eql(header.name, "Authorization") and !eql(header.name, "PRIVATE-TOKEN")) continue;
            const auth = self.token_header orelse return error.UnexpectedCredential;
            try testing.expectEqualStrings(auth.name, header.name);
            try testing.expectEqualStrings(auth.value, header.value);
            found += 1;
        }
        try testing.expectEqual(@as(usize, @intFromBool(self.token_header != null)), found);
        try testing.expectEqual(step.payload != null, json_content_type);
    }

    fn fetch(context: *anyopaque, allocator: Allocator, options: net.FetchOptions, _: *net.RequestDiagnostic) net.FetchError!Transport.Response {
        const self: *Script = @ptrCast(@alignCast(context));
        if (self.next == self.steps.len) {
            self.mismatch = error.UnexpectedRequest;
            return error.SendFailed;
        }
        const step = self.steps[self.next];
        self.next += 1;
        self.check(step, options) catch |err| {
            self.mismatch = err;
            return error.SendFailed;
        };
        return .{ .status = step.status, .body = try allocator.dupe(u8, step.body), .headers = step.headers };
    }

    fn done(self: *const Script) !void {
        if (self.mismatch) |err| return err;
        try testing.expectEqual(self.steps.len, self.next);
    }
};

const az_item =
    \\{"id":42,"fields":{"System.Title":"Repair API","System.State":"Active","System.WorkItemType":"Bug",
    \\"System.AssignedTo":{"displayName":"Ada"},"System.AreaPath":"Web\\Backend","System.ChangedDate":"2026-03-01",
    \\"System.Description":"<p>Repair</p>","System.Tags":"bug; api;","Microsoft.VSTS.Common.Priority":2}}
;
const az_pr =
    \\{"pullRequestId":5,"title":"Ship it","status":"active","sourceRefName":"refs/heads/topic","targetRefName":"refs/heads/main",
    \\"createdBy":{"displayName":"Ada"},"creationDate":"2026-03-01","_links":{"web":{"href":"https://dev.azure.com/org/pr/5"}}}
;
const az_base = "https://dev.azure.com/org";
const az_wit = az_base ++ "/My%20Project/_apis/wit";
const az_repo = az_base ++ "/My%20Project/_apis/git/repositories/repo%201";

fn assertPr(pr: PullRequest, id: []const u8, author: []const u8, state: []const u8, url: []const u8) !void {
    try testing.expectEqualStrings(id, pr.id);
    try testing.expectEqualStrings("Ship it", pr.title);
    try testing.expectEqualStrings(state, pr.state);
    try testing.expectEqualStrings("topic", pr.source_branch);
    try testing.expectEqualStrings("main", pr.target_branch);
    try testing.expectEqualStrings(author, pr.author);
    try testing.expectEqualStrings(url, pr.url);
    try testing.expectEqualStrings("2026-03-01", pr.created_at);
}

const new_pr: NewPullRequest = .{
    .title = "Ship it",
    .source_branch = "topic",
    .target_branch = "main",
    .description = "Includes \"API\"",
};

test "Azure WIQL and batch GET, comments continuation, updates, relations, PRs and projects" {
    const allocator = testing.allocator;
    var token = try cred.SecretString.init(allocator, "pat-1234");
    defer token.deinit();
    var script: Script = .{
        .token_header = .{ .name = "Authorization", .value = "Basic OnBhdC0xMjM0" },
        .request_id_names = &.{ "x-ms-request-id", "x-vss-e2eid", "x-tfs-session" },
        .steps = &.{
            .{ .url = az_wit ++ "/wiql?$top=2&api-version=7.1", .method = .POST, .payload =
            \\{"query":"SELECT [System.Id] FROM WorkItems WHERE [System.Title] = 'quote\"'"}
            , .body = "{\"workItems\":[{\"id\":42},{\"id\":43}]}" },
            .{ .url = az_wit ++ "/workitems?ids=42,43&errorPolicy=Fail&api-version=7.1", .body = "{\"value\":[{\"id\":43,\"fields\":{\"System.Title\":\"Other\"}}," ++ az_item ++ "]}" },
            .{ .url = az_wit ++ "/workitems/42?api-version=7.1", .operation = .read, .body = az_item },
            .{ .url = az_wit ++ "/workitems/42/comments?api-version=7.1-preview.4&$top=1", .body =
            \\{"comments":[{"id":10,"text":"Hello","createdBy":{"displayName":"A"},"createdDate":"now","modifiedDate":"later"}],"continuationToken":"a+/="}
            },
            .{ .url = az_wit ++ "/workitems/42/comments?api-version=7.1-preview.4&$top=1&continuationToken=a%2B%2F%3D", .body = "{\"comments\":[{\"id\":11,\"text\":\"Bye\"}]}" },
            .{ .url = az_wit ++ "/workitems/42/updates?api-version=7.1&$top=100&$skip=0", .body =
            \\{"value":[{"rev":2,"revisedBy":{"displayName":"A"},"revisedDate":"sentinel","fields":{"System.ChangedDate":{"newValue":"now"},"System.State":{"oldValue":"New","newValue":"Active"}}}]}
            },
            .{ .url = az_wit ++ "/workitems/42?$expand=relations&api-version=7.1", .operation = .read, .body =
            \\{"id":42,"relations":[{"rel":"System.LinkTypes.Related","url":"https://dev.azure.com/org/_apis/wit/workItems/43"},
            \\{"rel":"System.LinkTypes.Related","url":"https://dev.azure.com/org-other/_apis/wit/workItems/44"},
            \\{"rel":"Hyperlink","url":"https://elsewhere.test/wiki"}]}
            },
            .{ .url = az_repo ++ "/pullrequests?api-version=7.1&searchCriteria.status=all&$top=100&$skip=0", .body = "{\"value\":[" ++ az_pr ++ "]}" },
            .{ .url = az_repo ++ "/pullrequests?api-version=7.1", .method = .POST, .operation = .create, .payload =
            \\{"title":"Ship it","sourceRefName":"refs/heads/topic","targetRefName":"refs/heads/main","description":"Includes \"API\""}
            , .status = .created, .body = az_pr },
            .{ .url = az_base ++ "/_apis/projects?api-version=7.1&$top=1&$skip=0", .body =
            \\{"value":[{"id":"uuid","name":"My Project","description":"described","url":"https://dev.azure.com/org/project"}]}
            },
            .{ .url = az_base ++ "/_apis/projects?api-version=7.1&$top=1&$skip=1", .body = "{\"value\":[]}" },
        },
    };
    const provider: Provider = .{
        .scope = .{ .azdo = .{ .project = "My Project", .repository = "repo 1" } },
        .http_client = .{ .kind = .azdo, .configured_origin = az_base ++ "/", .transport = script.transport(), .auth = .{ .token = &token } },
    };
    var listed = provider.listWorkItems(allocator, .{
        .query = "SELECT [System.Id] FROM WorkItems WHERE [System.Title] = 'quote\"'",
        .pages = .{ .page_size = 2, .max_pages = 1 },
    });
    defer listed.deinit();
    try testing.expect(listed == .success);
    const page = listed.success.value;
    try testing.expect(page.truncated);
    try testing.expectEqual(@as(usize, 2), page.items.len);
    const item = page.items[0];
    try testing.expectEqualStrings("42", item.id);
    try testing.expectEqualStrings("Repair API", item.title);
    try testing.expectEqualStrings("Active", item.state);
    try testing.expectEqualStrings("Bug", item.kind);
    try testing.expectEqualStrings("Ada", item.assigned_to);
    try testing.expectEqualStrings("Web\\Backend", item.area_path);
    try testing.expectEqual(@as(?u32, 2), item.priority);
    try testing.expectEqualStrings(az_base ++ "/_workitems/edit/42", item.url);
    try testing.expectEqualStrings("2026-03-01", item.updated_at);
    try testing.expectEqualStrings("<p>Repair</p>", item.description);
    try testing.expectEqual(@as(usize, 2), item.tags.len);
    try testing.expectEqualStrings("bug", item.tags[0]);
    try testing.expectEqualStrings("api", item.tags[1]);
    try testing.expectEqualStrings("43", page.items[1].id);

    var get = provider.getWorkItem(allocator, "42");
    defer get.deinit();
    try testing.expect(get == .success);
    try testing.expectEqualStrings(item.title, get.success.value.title);

    var notes = provider.listComments(allocator, "42", .{ .page_size = 1, .max_pages = 2 });
    defer notes.deinit();
    try testing.expect(notes == .success);
    try testing.expect(!notes.success.value.truncated);
    try testing.expectEqual(@as(usize, 2), notes.success.value.items.len);
    const note = notes.success.value.items[0];
    try testing.expectEqualStrings("10", note.id);
    try testing.expectEqualStrings("A", note.author);
    try testing.expectEqualStrings("Hello", note.body);
    try testing.expectEqualStrings("now", note.created_at);
    try testing.expectEqualStrings("later", note.updated_at);
    try testing.expectEqualStrings("11", notes.success.value.items[1].id);

    var rev = provider.listRevisions(allocator, "42", .{});
    defer rev.deinit();
    try testing.expect(rev == .success);
    try testing.expectEqual(@as(usize, 1), rev.success.value.items.len);
    const revision = rev.success.value.items[0];
    try testing.expectEqual(@as(u32, 2), revision.rev);
    try testing.expectEqualStrings("A", revision.changed_by);
    try testing.expectEqualStrings("now", revision.changed_at);
    try testing.expectEqualStrings("{\"System.ChangedDate\":{\"newValue\":\"now\"},\"System.State\":{\"oldValue\":\"New\",\"newValue\":\"Active\"}}", revision.field_changes_json);

    var links = provider.listRelations(allocator, "42");
    defer links.deinit();
    try testing.expect(links == .success);
    try testing.expectEqual(@as(usize, 3), links.success.value.len);
    try testing.expect(links.success.value[0].resolved_local);
    try testing.expectEqualStrings("System.LinkTypes.Related", links.success.value[0].rel_type);
    try testing.expectEqualStrings("43", links.success.value[0].target_id);
    try testing.expectEqualStrings(az_base ++ "/_apis/wit/workItems/43", links.success.value[0].target_url);
    try testing.expect(!links.success.value[1].resolved_local);
    try testing.expectEqualStrings("44", links.success.value[1].target_id);
    try testing.expect(!links.success.value[2].resolved_local);
    try testing.expectEqualStrings("", links.success.value[2].target_id);

    var pulls = provider.listPullRequests(allocator, .{});
    defer pulls.deinit();
    try testing.expect(pulls == .success);
    try testing.expectEqual(@as(usize, 1), pulls.success.value.items.len);
    try assertPr(pulls.success.value.items[0], "5", "Ada", "active", az_base ++ "/pr/5");
    var created = provider.createPullRequest(allocator, new_pr);
    defer created.deinit();
    try testing.expect(created == .success);
    try assertPr(created.success.value, "5", "Ada", "active", az_base ++ "/pr/5");

    var discovered = provider.discoverProjects(allocator, .{ .page_size = 1, .max_pages = 2 });
    defer discovered.deinit();
    try testing.expect(discovered == .success);
    try testing.expect(!discovered.success.value.truncated);
    try testing.expectEqual(@as(usize, 1), discovered.success.value.items.len);
    const project = discovered.success.value.items[0];
    try testing.expectEqualStrings("uuid", project.id);
    try testing.expectEqualStrings("My Project", project.name);
    try testing.expectEqualStrings("described", project.description);
    try testing.expectEqualStrings(az_base ++ "/project", project.url);
    try script.done();
}

test "Azure batch GET uses at most 200 IDs and rejects duplicate input before dispatch" {
    const allocator = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const fixture = arena.allocator();
    var ids: [201][]const u8 = undefined;
    const WireItem = struct { id: usize, fields: struct { @"System.Title": []const u8 } };
    var wire_items: [201]WireItem = undefined;
    for (&ids, &wire_items, 1..) |*id, *row, n| {
        id.* = try std.fmt.allocPrint(fixture, "{d}", .{n});
        row.* = .{ .id = n, .fields = .{ .@"System.Title" = id.* } };
    }
    var script: Script = .{
        .request_id_names = &.{ "x-ms-request-id", "x-vss-e2eid", "x-tfs-session" },
        .steps = &.{
            .{
                .url = try std.fmt.allocPrint(fixture, az_wit ++ "/workitems?ids={s}&errorPolicy=Fail&api-version=7.1", .{try std.mem.join(fixture, ",", ids[0..200])}),
                .operation = .read,
                .body = try std.json.Stringify.valueAlloc(fixture, .{ .value = wire_items[0..200] }, .{}),
            },
            .{
                .url = az_wit ++ "/workitems?ids=201&errorPolicy=Fail&api-version=7.1",
                .operation = .read,
                .body = try std.json.Stringify.valueAlloc(fixture, .{ .value = wire_items[200..] }, .{}),
            },
        },
    };
    const provider: Provider = .{
        .scope = .{ .azdo = .{ .project = "My Project" } },
        .http_client = .{ .kind = .azdo, .configured_origin = az_base, .transport = script.transport() },
    };
    var ambiguous = provider.batchWorkItems(allocator, &.{ "101", "101" });
    defer ambiguous.deinit();
    try testing.expect(ambiguous == .failure);
    try assertFailure(ambiguous.failure, .GET, .read, null, .invalid_request, .not_sent);
    try testing.expectEqual(@as(usize, 0), script.next);
    var result = provider.batchWorkItems(allocator, &ids);
    defer result.deinit();
    try testing.expect(result == .success);
    try testing.expectEqual(ids.len, result.success.value.len);
    for (ids, result.success.value) |id, actual| {
        try testing.expectEqualStrings(id, actual.id);
        try testing.expectEqualStrings(id, actual.title);
    }
    try script.done();
}

const gh_base = "https://api.github.com";
const gh_repo = gh_base ++ "/repos/ana/engine";
const gh_item =
    \\{"id":55555,"number":7,"title":"Issue title","state":"closed","assignee":{"login":"ana"},
    \\"html_url":"https://github.com/ana/engine/issues/7","updated_at":"later","body":"Issue text","labels":[{"name":"bug"}]}
;
const gh_pr =
    \\{"number":8,"title":"Ship it","state":"open","head":{"ref":"topic"},"base":{"ref":"main"},
    \\"user":{"login":"ana"},"html_url":"https://github.com/ana/engine/pull/8","created_at":"2026-03-01"}
;

test "GitHub issues exclude pull requests without starving pagination, plus issue comments and PRs" {
    const allocator = testing.allocator;
    var token = try cred.SecretString.init(allocator, "ghp-1234");
    defer token.deinit();
    var script: Script = .{
        .token_header = .{ .name = "Authorization", .value = "Bearer ghp-1234" },
        .request_id_names = &.{"x-github-request-id"},
        .steps = &.{
            .{ .url = gh_repo ++ "/issues?state=all&per_page=1&page=1", .body = "[{\"number\":2,\"pull_request\":{}}]" },
            .{ .url = gh_repo ++ "/issues?state=all&per_page=1&page=2", .body = "[" ++ gh_item ++ "]" },
            .{ .url = gh_repo ++ "/issues/7", .operation = .read, .body = gh_item },
            .{ .url = gh_repo ++ "/issues/7/comments?per_page=100&page=1", .body =
            \\[{"id":9,"body":"Comment text","user":{"login":"ana"},"created_at":"now","updated_at":"later"}]
            },
            .{ .url = gh_repo ++ "/pulls?state=all&per_page=100&page=1", .body = "[" ++ gh_pr ++ "]" },
            .{ .url = gh_repo ++ "/pulls", .method = .POST, .operation = .create, .payload =
            \\{"title":"Ship it","head":"topic","base":"main","body":"Includes \"API\""}
            , .status = .created, .body = gh_pr },
        },
    };
    const provider: Provider = .{
        .scope = .{ .github = .{ .owner = "ana", .repository = "engine" } },
        .http_client = .{ .kind = .github, .configured_origin = gh_base, .transport = script.transport(), .auth = .{ .token = &token } },
    };
    var listed = provider.listWorkItems(allocator, .{ .pages = .{ .page_size = 1, .max_pages = 2 } });
    defer listed.deinit();
    try testing.expect(listed == .success);
    try testing.expect(listed.success.value.truncated);
    try testing.expectEqual(@as(usize, 1), listed.success.value.items.len);
    const item = listed.success.value.items[0];
    try testing.expectEqualStrings("7", item.id);
    try testing.expectEqualStrings("Issue title", item.title);
    try testing.expectEqualStrings("closed", item.state);
    try testing.expectEqualStrings("issue", item.kind);
    try testing.expectEqualStrings("ana", item.assigned_to);
    try testing.expectEqualStrings("https://github.com/ana/engine/issues/7", item.url);
    try testing.expectEqualStrings("Issue text", item.description);
    try testing.expectEqualStrings("later", item.updated_at);
    try testing.expectEqualStrings("bug", item.tags[0]);

    var get = provider.getWorkItem(allocator, "7");
    defer get.deinit();
    try testing.expect(get == .success);
    try testing.expectEqualStrings(item.title, get.success.value.title);

    var notes = provider.listComments(allocator, "7", .{});
    defer notes.deinit();
    try testing.expect(notes == .success);
    try testing.expect(!notes.success.value.truncated);
    try testing.expectEqual(@as(usize, 1), notes.success.value.items.len);
    const note = notes.success.value.items[0];
    try testing.expectEqualStrings("9", note.id);
    try testing.expectEqualStrings("ana", note.author);
    try testing.expectEqualStrings("Comment text", note.body);
    try testing.expectEqualStrings("now", note.created_at);
    try testing.expectEqualStrings("later", note.updated_at);

    var pulls = provider.listPullRequests(allocator, .{});
    defer pulls.deinit();
    try testing.expect(pulls == .success);
    try testing.expectEqual(@as(usize, 1), pulls.success.value.items.len);
    try assertPr(pulls.success.value.items[0], "8", "ana", "open", "https://github.com/ana/engine/pull/8");
    var created = provider.createPullRequest(allocator, new_pr);
    defer created.deinit();
    try testing.expect(created == .success);
    try assertPr(created.success.value, "8", "ana", "open", "https://github.com/ana/engine/pull/8");
    try script.done();
}

const gl_base = "https://gitlab.example/gitlab";
const gl_repo = gl_base ++ "/api/v4/projects/team%2Ftools%2Fengine";
const gl_item =
    \\{"id":555,"iid":3,"title":"Plan release","state":"opened","issue_type":"task","assignees":[{"name":"Hana","username":"hana"}],
    \\"web_url":"https://gitlab.example/gitlab/team/tools/engine/-/issues/3","updated_at":"now","description":"Release plan","labels":["release"]}
;
const gl_pr =
    \\{"iid":9,"title":"Ship it","state":"opened","source_branch":"topic","target_branch":"main",
    \\"author":{"name":"Hana"},"web_url":"https://gitlab.example/gitlab/team/tools/engine/-/merge_requests/9","created_at":"2026-03-01"}
;

test "GitLab uses scoped issue and MR IIDs, encoded namespaced project, and PRIVATE-TOKEN" {
    const allocator = testing.allocator;
    var token = try cred.SecretString.init(allocator, "glpat-1234");
    defer token.deinit();
    var script: Script = .{
        .token_header = .{ .name = "PRIVATE-TOKEN", .value = "glpat-1234" },
        .steps = &.{
            .{ .url = gl_repo ++ "/issues?scope=all&per_page=100&page=1", .body = "[" ++ gl_item ++ "]" },
            .{ .url = gl_repo ++ "/issues/3", .operation = .read, .body = gl_item },
            .{ .url = gl_repo ++ "/issues/3/notes?per_page=1&page=1", .body =
            \\[{"id":555,"body":"A note","author":{"name":"Hana"},"created_at":"now","updated_at":"later"}]
            },
            .{ .url = gl_repo ++ "/merge_requests?scope=all&per_page=100&page=1", .body = "[" ++ gl_pr ++ "]" },
            .{ .url = gl_repo ++ "/merge_requests", .method = .POST, .operation = .create, .payload =
            \\{"title":"Ship it","source_branch":"topic","target_branch":"main","description":"Includes \"API\""}
            , .status = .created, .body = gl_pr },
        },
    };
    const provider: Provider = .{
        .scope = .{ .gitlab = .{ .project = "team/tools/engine" } },
        .http_client = .{ .kind = .gitlab, .configured_origin = gl_base, .transport = script.transport(), .auth = .{ .token = &token } },
    };
    var listed = provider.listWorkItems(allocator, .{});
    defer listed.deinit();
    try testing.expect(listed == .success);
    try testing.expect(!listed.success.value.truncated);
    try testing.expectEqual(@as(usize, 1), listed.success.value.items.len);
    const item = listed.success.value.items[0];
    try testing.expectEqualStrings("3", item.id);
    try testing.expectEqualStrings("Plan release", item.title);
    try testing.expectEqualStrings("opened", item.state);
    try testing.expectEqualStrings("task", item.kind);
    try testing.expectEqualStrings("Hana", item.assigned_to);
    try testing.expectEqualStrings("https://gitlab.example/gitlab/team/tools/engine/-/issues/3", item.url);
    try testing.expectEqualStrings("Release plan", item.description);
    try testing.expectEqualStrings("now", item.updated_at);
    try testing.expectEqualStrings("release", item.tags[0]);

    var get = provider.getWorkItem(allocator, "3");
    defer get.deinit();
    try testing.expect(get == .success);
    try testing.expectEqualStrings(item.title, get.success.value.title);

    var notes = provider.listComments(allocator, "3", .{ .page_size = 1, .max_pages = 1 });
    defer notes.deinit();
    try testing.expect(notes == .success);
    try testing.expect(notes.success.value.truncated);
    try testing.expectEqual(@as(usize, 1), notes.success.value.items.len);
    const note = notes.success.value.items[0];
    try testing.expectEqualStrings("555", note.id);
    try testing.expectEqualStrings("Hana", note.author);
    try testing.expectEqualStrings("A note", note.body);
    try testing.expectEqualStrings("now", note.created_at);
    try testing.expectEqualStrings("later", note.updated_at);

    var pulls = provider.listPullRequests(allocator, .{});
    defer pulls.deinit();
    try testing.expect(pulls == .success);
    try testing.expectEqual(@as(usize, 1), pulls.success.value.items.len);
    try assertPr(pulls.success.value.items[0], "9", "Hana", "opened", gl_base ++ "/team/tools/engine/-/merge_requests/9");
    var created = provider.createPullRequest(allocator, new_pr);
    defer created.deinit();
    try testing.expect(created == .success);
    try assertPr(created.success.value, "9", "Hana", "opened", gl_base ++ "/team/tools/engine/-/merge_requests/9");
    try script.done();
}

const jira_base = "https://acme.atlassian.net";
const jira_rest = jira_base ++ "/rest/api/3";
const jira_adf =
    \\{"type":"doc","version":1,"content":[{"type":"paragraph","content":[{"type":"text","text":"First"}]},
    \\{"type":"paragraph","content":[{"type":"text","text":"Second "},{"type":"mention","attrs":{"text":"@Ada"}},
    \\{"type":"hardBreak"},{"type":"text","text":"Third"}]}]}
;
const jira_item =
    \\{"key":"OPS-12","fields":{"summary":"Recover service","status":{"name":"To Do"},"issuetype":{"name":"Task"},
    \\"assignee":{"displayName":"Ada"},"project":{"key":"OPS"},"priority":{"name":"High"},"updated":"now","labels":["ops"],"description":
++ jira_adf ++ "}}";
const jira_search_payload =
    \\{"jql":"project = \"OPS\"","maxResults":2,"fields":["summary","status","issuetype","assignee","project","priority","updated","description","labels"]
;

test "Jira JQL cursor, issue get, comments by offset and ADF text" {
    const allocator = testing.allocator;
    var token = try cred.SecretString.init(allocator, "jira-1234");
    defer token.deinit();
    var script: Script = .{
        .token_header = .{ .name = "Authorization", .value = "Basic bWU6amlyYS0xMjM0" },
        .request_id_names = &.{ "atl-traceid", "x-arequestid" },
        .steps = &.{
            .{ .url = jira_rest ++ "/search/jql", .method = .POST, .payload = jira_search_payload ++ "}", .body = "{\"issues\":[" ++ jira_item ++ "],\"nextPageToken\":\"token+/=\",\"isLast\":false}" },
            .{ .url = jira_rest ++ "/search/jql", .method = .POST, .payload = jira_search_payload ++ ",\"nextPageToken\":\"token+/=\"}", .body = "{\"issues\":[],\"isLast\":true}" },
            .{ .url = jira_rest ++ "/issue/OPS-12", .operation = .read, .body = jira_item },
            .{ .url = jira_rest ++ "/issue/OPS-12/comment?maxResults=2&startAt=0", .body = "{\"startAt\":0,\"total\":2,\"comments\":[{\"id\":\"1234\",\"author\":{\"displayName\":\"Ada\"},\"created\":\"now\",\"updated\":\"later\",\"body\":" ++ jira_adf ++ "}]}" },
            .{ .url = jira_rest ++ "/issue/OPS-12/comment?maxResults=2&startAt=1", .body = "{\"startAt\":1,\"total\":2,\"comments\":[{\"id\":\"1235\",\"body\":\"Second comment\"}]}" },
        },
    };
    const provider: Provider = .{
        .scope = .jira,
        .http_client = .{ .kind = .jira, .configured_origin = jira_base, .transport = script.transport(), .auth = .{ .jira_basic = .{ .username = "me", .token = &token } } },
    };
    var listed = provider.listWorkItems(allocator, .{ .query = "project = \"OPS\"", .pages = .{ .page_size = 2, .max_pages = 2 } });
    defer listed.deinit();
    try testing.expect(listed == .success);
    try testing.expect(!listed.success.value.truncated);
    try testing.expectEqual(@as(usize, 1), listed.success.value.items.len);
    const item = listed.success.value.items[0];
    try testing.expectEqualStrings("OPS-12", item.id);
    try testing.expectEqualStrings("Recover service", item.title);
    try testing.expectEqualStrings("To Do", item.state);
    try testing.expectEqualStrings("Task", item.kind);
    try testing.expectEqualStrings("Ada", item.assigned_to);
    try testing.expectEqualStrings("OPS", item.area_path);
    try testing.expectEqual(@as(?u32, 2), item.priority);
    try testing.expectEqualStrings(jira_base ++ "/browse/OPS-12", item.url);
    try testing.expectEqualStrings("now", item.updated_at);
    try testing.expectEqualStrings("First\nSecond @Ada\nThird", item.description);
    try testing.expectEqualStrings("ops", item.tags[0]);

    var get = provider.getWorkItem(allocator, "OPS-12");
    defer get.deinit();
    try testing.expect(get == .success);
    try testing.expectEqualStrings(item.description, get.success.value.description);

    var notes = provider.listComments(allocator, "OPS-12", .{ .page_size = 2, .max_pages = 2 });
    defer notes.deinit();
    try testing.expect(notes == .success);
    try testing.expect(!notes.success.value.truncated);
    try testing.expectEqual(@as(usize, 2), notes.success.value.items.len);
    const note = notes.success.value.items[0];
    try testing.expectEqualStrings("1234", note.id);
    try testing.expectEqualStrings("Ada", note.author);
    try testing.expectEqualStrings(item.description, note.body);
    try testing.expectEqualStrings("now", note.created_at);
    try testing.expectEqualStrings("later", note.updated_at);
    try testing.expectEqualStrings("1235", notes.success.value.items[1].id);

    var unsupported = provider.createPullRequest(allocator, new_pr);
    defer unsupported.deinit();
    try testing.expect(unsupported == .failure);
    try testing.expectEqual(net.Category.invalid_request, unsupported.failure.category.?);
    try testing.expectEqual(net.Effect.not_sent, unsupported.failure.effect);
    try script.done();
}

fn assertFailure(diagnostic: net.RequestDiagnostic, method: http.Method, operation: net.Operation, status: ?http.Status, category: net.Category, effect: net.Effect) !void {
    try testing.expectEqual(method, diagnostic.method);
    try testing.expectEqual(operation, diagnostic.operation);
    try testing.expectEqual(status, diagnostic.http_status);
    try testing.expectEqual(@as(?net.Category, category), diagnostic.category);
    try testing.expectEqual(effect, diagnostic.effect);
}

test "credential guard refuses origin aliases, scheme downgrades, ports and header injection before transport" {
    const allocator = testing.allocator;
    var token = try cred.SecretString.init(allocator, "private1234");
    defer token.deinit();
    var injected = try cred.SecretString.init(allocator, "bad\r\nAuthorization: nope");
    defer injected.deinit();
    var script: Script = .{ .steps = &.{} };
    const transport = script.transport();
    for ([_]ProviderKind{ .azdo, .github, .gitlab, .jira }) |kind| {
        var client: ProviderHttp = .{ .kind = kind, .configured_origin = "https://example.com/tenant", .transport = transport, .auth = .{ .token = &token } };
        for ([_][]const u8{
            "https://example.com.evil.test/list",
            "https://other.example.com/list",
            "https://example.com:444/list",
            "http://example.com:443/list",
            "https://example.com@evil.test/list",
            "https://%65xample.com/list",
            "https://example.com\\@evil.test/list",
            "https://example.com/list%2",
            "https://example.com/list#fragment",
        }) |target| {
            const rejected = client.request(allocator, .GET, .read, target, null);
            try testing.expect(rejected == .failure);
            try assertFailure(rejected.failure, .GET, .read, null, .invalid_request, .not_sent);
            try testing.expectEqual(null, rejected.failure.request_id);
        }
        client.auth = .{ .token = &injected };
        const rejected = client.request(allocator, .GET, .read, "https://example.com/list", null);
        try testing.expect(rejected == .failure);
        try assertFailure(rejected.failure, .GET, .read, null, .invalid_request, .not_sent);
    }
    const anonymous: ProviderHttp = .{ .kind = .github, .configured_origin = "http://127.0.0.1:8080", .transport = transport };
    const different_port = anonymous.request(allocator, .GET, .read, "http://127.0.0.1:8081/", null);
    try testing.expect(different_port == .failure);
    try assertFailure(different_port.failure, .GET, .read, null, .invalid_request, .not_sent);
    try script.done();
}

const AuditState = struct {
    access: usize = 0,
    denied: usize = 0,
    failed: usize = 0,

    fn observe(context: ?*anyopaque, event: cred.AuditEvent) void {
        const self: *AuditState = @ptrCast(@alignCast(context.?));
        switch (event) {
            .access => self.access += 1,
            .denied => self.denied += 1,
            .lookup_failed => self.failed += 1,
        }
    }
};

test "origin-bound store and Jira bearer authentication" {
    const allocator = testing.allocator;
    var store = cred.MemoryStore.init(allocator);
    defer store.deinit();
    try store.set("jira-account", "secret-4321");
    var audit: AuditState = .{};
    var script: Script = .{
        .token_header = .{ .name = "Authorization", .value = "Bearer secret-4321" },
        .request_id_names = &.{ "atl-traceid", "x-arequestid" },
        .steps = &.{.{ .url = jira_base ++ "/test", .operation = .read, .body = "{}" }},
    };
    var client: ProviderHttp = .{
        .kind = .jira,
        .configured_origin = jira_base,
        .transport = script.transport(),
        .auth = .{ .stored = .{ .store = store.asStore(), .account = "absent", .audit = .{ .context = &audit, .callback = AuditState.observe } } },
    };
    const denied = client.request(allocator, .GET, .read, "https://other.atlassian.net/test", null);
    try testing.expect(denied == .failure);
    try assertFailure(denied.failure, .GET, .read, null, .invalid_request, .not_sent);
    try testing.expectEqual(@as(usize, 1), audit.denied);
    try testing.expectEqual(@as(usize, 0), audit.failed);
    const missing = client.request(allocator, .GET, .read, jira_base ++ "/test", null);
    try testing.expect(missing == .failure);
    try assertFailure(missing.failure, .GET, .read, null, .invalid_request, .not_sent);
    try testing.expectEqual(@as(usize, 1), audit.failed);
    try testing.expectEqual(@as(usize, 0), audit.access);
    client.auth.stored.account = "jira-account";
    const fetched = client.request(allocator, .GET, .read, jira_base ++ "/test", null);
    try testing.expect(fetched == .success);
    var response = fetched.success;
    defer response.deinit(allocator);
    try testing.expectEqualStrings("{}", response.body);
    try testing.expectEqual(@as(usize, 1), audit.access);
    try script.done();
}

test "every provider returns safe 403, 404 and 500 diagnostics, without bodies or reflected credentials" {
    const allocator = testing.allocator;
    var token = try cred.SecretString.init(allocator, "secret-1234");
    defer token.deinit();
    const body = "raw-error-body secret-1234 https://diagnostics.example/private";
    const cases = [_]struct { kind: ProviderKind, auth: http.Header, ids: []const []const u8, id_name: []const u8 }{
        .{ .kind = .azdo, .auth = .{ .name = "Authorization", .value = "Basic OnNlY3JldC0xMjM0" }, .ids = &.{ "x-ms-request-id", "x-vss-e2eid", "x-tfs-session" }, .id_name = "x-vss-e2eid" },
        .{ .kind = .github, .auth = .{ .name = "Authorization", .value = "Bearer secret-1234" }, .ids = &.{"x-github-request-id"}, .id_name = "X-GitHub-Request-Id" },
        .{ .kind = .gitlab, .auth = .{ .name = "PRIVATE-TOKEN", .value = "secret-1234" }, .ids = &.{}, .id_name = "x-request-id" },
        .{ .kind = .jira, .auth = .{ .name = "Authorization", .value = "Bearer secret-1234" }, .ids = &.{ "atl-traceid", "x-arequestid" }, .id_name = "x-arequestid" },
    };
    for (cases) |case| {
        const url = "https://diagnostics.example/private";
        const steps = [_]TestStep{
            .{ .url = url, .method = .POST, .operation = .create, .payload = "{}", .status = .forbidden, .body = body, .headers = &.{.{ .name = case.id_name, .value = "A12:B34" }} },
            .{ .url = url, .method = .POST, .operation = .create, .payload = "{}", .status = .not_found, .body = body, .headers = &.{.{ .name = case.id_name, .value = "reflect-secret-1234" }} },
            .{ .url = url, .method = .POST, .operation = .create, .payload = "{}", .status = .internal_server_error, .body = body, .headers = &.{.{ .name = case.id_name, .value = if (case.kind == .azdo) "OnNlY3JldC0xMjM0" else "secret-1234" }} },
        };
        var script: Script = .{ .steps = &steps, .token_header = case.auth, .request_id_names = case.ids };
        const client: ProviderHttp = .{ .kind = case.kind, .configured_origin = url, .transport = script.transport(), .auth = .{ .token = &token }, .max_body_bytes = 1 };
        for (steps) |step| {
            const denied = client.request(allocator, .POST, .create, url, "{}");
            try testing.expect(denied == .failure);
            try assertFailure(denied.failure, .POST, .create, step.status, .http_status, .unknown);
            if (step.status == .forbidden) {
                try testing.expectEqualStrings("A12:B34", denied.failure.request_id.?.slice());
            } else try testing.expectEqual(null, denied.failure.request_id);
            var actual: [256]u8 = undefined;
            var expected: [128]u8 = undefined;
            try testing.expectEqualStrings(
                try std.fmt.bufPrint(&expected, "HTTP POST create: http_status (effect=unknown, status={d})", .{@backingInt(step.status)}),
                try std.fmt.bufPrint(&actual, "{f}", .{denied.failure}),
            );
        }
        try script.done();
    }
}

test "validation, malformed and oversized JSON, and stalled cursors are diagnosed" {
    const allocator = testing.allocator;
    var gh_script: Script = .{
        .request_id_names = &.{"x-github-request-id"},
        .steps = &.{.{ .url = gh_repo ++ "/issues/7", .operation = .read, .body = "not-json", .headers = &.{.{ .name = "x-github-request-id", .value = "ABCD:1234" }} }},
    };
    const github: Provider = .{
        .scope = .{ .github = .{ .owner = "ana", .repository = "engine" } },
        .http_client = .{ .kind = .github, .configured_origin = gh_base, .transport = gh_script.transport() },
    };
    for ([_]PageOptions{ .{ .max_pages = 0 }, .{ .max_pages = 101 }, .{ .page_size = 0 }, .{ .page_size = 101 } }) |options| {
        var bad_limit = github.listWorkItems(allocator, .{ .pages = options });
        defer bad_limit.deinit();
        try testing.expect(bad_limit == .failure);
        try assertFailure(bad_limit.failure, .GET, .list, null, .invalid_request, .not_sent);
    }
    var invalid_id = github.getWorkItem(allocator, "../issues?secret=1");
    defer invalid_id.deinit();
    try testing.expect(invalid_id == .failure);
    try assertFailure(invalid_id.failure, .GET, .read, null, .invalid_request, .not_sent);
    var malformed = github.getWorkItem(allocator, "7");
    defer malformed.deinit();
    try testing.expect(malformed == .failure);
    try assertFailure(malformed.failure, .GET, .read, .ok, .response_body, .unknown);
    try testing.expectEqualStrings("ABCD:1234", malformed.failure.request_id.?.slice());
    try gh_script.done();

    var az_script: Script = .{
        .request_id_names = &.{ "x-ms-request-id", "x-vss-e2eid", "x-tfs-session" },
        .steps = &.{
            .{ .url = az_wit ++ "/workitems/42/comments?api-version=7.1-preview.4&$top=1", .body = "{\"comments\":[],\"continuationToken\":\"same\"}" },
            .{ .url = az_wit ++ "/workitems/42/comments?api-version=7.1-preview.4&$top=1&continuationToken=same", .body = "{\"comments\":[],\"continuationToken\":\"same\"}" },
        },
    };
    const azdo: Provider = .{
        .scope = .{ .azdo = .{ .project = "My Project" } },
        .http_client = .{ .kind = .azdo, .configured_origin = az_base, .transport = az_script.transport() },
    };
    var bad_cursor = azdo.listComments(allocator, "42", .{ .page_size = 1, .max_pages = 10 });
    defer bad_cursor.deinit();
    try testing.expect(bad_cursor == .failure);
    try assertFailure(bad_cursor.failure, .GET, .list, .ok, .response_body, .unknown);
    try az_script.done();

    var size_script: Script = .{ .steps = &.{.{ .url = gl_repo ++ "/issues/3", .operation = .read, .body = gl_item }} };
    const gitlab: Provider = .{
        .scope = .{ .gitlab = .{ .project = "team/tools/engine" } },
        .http_client = .{ .kind = .gitlab, .configured_origin = gl_base, .transport = size_script.transport(), .max_body_bytes = gl_item.len - 1 },
    };
    var too_large = gitlab.getWorkItem(allocator, "3");
    defer too_large.deinit();
    try testing.expect(too_large == .failure);
    try assertFailure(too_large.failure, .GET, .read, .ok, .body_too_large, .unknown);
    try size_script.done();
}

fn serveLoopback(listener: *std.Io.net.Server) !void {
    const io = testing.io;
    const steps = [_]struct { request: []const u8, response: []const u8 }{
        .{ .request = "GET /repos/ana/engine/issues/7 HTTP/1.1\r\n", .response = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n" ++ gh_item },
        .{ .request = "GET /repos/ana/engine/issues/8 HTTP/1.1\r\n", .response = "HTTP/1.1 403 Forbidden\r\nX-GitHub-Request-Id: ABCD:1234\r\nConnection: close\r\n\r\nprivate server error body" },
    };
    for (steps) |step| {
        const stream = try listener.accept(io);
        defer stream.close(io);
        var read_buffer: [8192]u8 = undefined;
        var reader = stream.reader(io, &read_buffer);
        try testing.expectEqualStrings(step.request, try reader.interface.takeDelimiterInclusive('\n'));
        var accept = false;
        var version = false;
        while (true) {
            const line = try reader.interface.takeDelimiterInclusive('\n');
            if (eql(line, "\r\n")) break;
            try testing.expect(!std.ascii.startsWithIgnoreCase(line, "Authorization:"));
            try testing.expect(!std.ascii.startsWithIgnoreCase(line, "PRIVATE-TOKEN:"));
            accept = accept or std.ascii.eqlIgnoreCase(line, "Accept: application/vnd.github+json\r\n");
            version = version or std.ascii.eqlIgnoreCase(line, "X-GitHub-Api-Version: 2022-11-28\r\n");
        }
        try testing.expect(accept);
        try testing.expect(version);
        var write_buffer: [3072]u8 = undefined;
        var writer = stream.writer(io, &write_buffer);
        try writer.interface.writeAll(step.response);
        try writer.interface.flush();
    }
}

test "real loopback HTTP reads JSON and returns a body-free HTTP denial with provider request ID" {
    const allocator = testing.allocator;
    const io = testing.io;
    const loopback = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var listener = try loopback.listen(io, .{});
    defer listener.deinit(io);
    var peer = try io.concurrent(serveLoopback, .{&listener});
    defer peer.cancel(io) catch {};
    var client: http.Client = .{ .allocator = allocator, .io = io };
    defer client.deinit();
    var url: [80]u8 = undefined;
    const origin = try std.fmt.bufPrint(&url, "http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    const provider: Provider = .{
        .scope = .{ .github = .{ .owner = "ana", .repository = "engine" } },
        .http_client = .{ .kind = .github, .configured_origin = origin, .transport = .fromHttpClient(&client) },
    };
    var found = provider.getWorkItem(allocator, "7");
    defer found.deinit();
    try testing.expect(found == .success);
    try testing.expectEqualStrings("7", found.success.value.id);
    try testing.expectEqualStrings("Issue title", found.success.value.title);
    try testing.expectEqualStrings("Issue text", found.success.value.description);
    var forbidden = provider.getWorkItem(allocator, "8");
    defer forbidden.deinit();
    try testing.expect(forbidden == .failure);
    try assertFailure(forbidden.failure, .GET, .read, .forbidden, .http_status, .unknown);
    try testing.expectEqualStrings("ABCD:1234", forbidden.failure.request_id.?.slice());
    var diagnostic: [256]u8 = undefined;
    try testing.expectEqualStrings("HTTP GET read: http_status (effect=unknown, status=403)", try std.fmt.bufPrint(&diagnostic, "{f}", .{forbidden.failure}));
    try peer.await(io);
}
