//! Local ticket publication and queries. A namespace is one provider installation
//! and project/repository. Callers serialize use of a connection and do not
//! start their own transaction around these entry points.
const std = @import("std");
const sqlite = @import("sqlite.zig");
const providers = @import("providers.zig");
const cred = @import("cred.zig");
const net = @import("net");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const assert = std.debug.assert;
const eql = std.mem.eql;

pub const Namespace = struct {
    provider: providers.ProviderKind,
    scope: []const u8,
};

/// The returned scope string belongs to the caller. JSON tuple encoding avoids
/// ambiguous separators in repository names, project names, and server paths.
pub fn providerNamespace(allocator: Allocator, client: providers.Provider) !Namespace {
    const kind = std.meta.activeTag(client.scope);
    const configured = std.mem.trimEnd(u8, client.http_client.configured_origin, "/");
    if (client.http_client.kind != kind or !std.unicode.utf8ValidateSlice(configured) or
        std.mem.findAny(u8, configured, "?#") != null) return error.InvalidScope;
    // Reuse the provider's absolute authority validation. In particular never
    // store credentials that were accidentally placed in URL userinfo.
    const authority = cred.normalizeOrigin(configured) catch return error.InvalidScope;
    const scheme_end = std.mem.find(u8, configured, "://") orelse unreachable;
    const path = if (std.mem.findScalarPos(u8, configured, scheme_end + 3, '/')) |at| configured[at..] else "";
    const origin = try std.fmt.allocPrint(allocator, "{f}{s}", .{ authority, path });
    defer allocator.free(origin);
    // Azure work items belong to a project, not to its selected Git repository.
    const parts: []const []const u8 = switch (client.scope) {
        .azdo => |az| &.{ origin, az.project },
        .github => |gh| &.{ origin, gh.owner, gh.repository },
        .gitlab => |gl| &.{ origin, gl.project },
        .jira => &.{origin},
    };
    for (parts) |part| {
        if (part.len == 0 or !std.unicode.utf8ValidateSlice(part) or std.mem.findScalar(u8, part, 0) != null)
            return error.InvalidScope;
    }
    return .{ .provider = kind, .scope = try std.json.Stringify.valueAlloc(allocator, parts, .{}) };
}

/// Query results own their strings and slices, independent of the DB lifetime.
pub fn Owned(comptime T: type) type {
    return struct {
        value: T,
        arena: std.heap.ArenaAllocator,

        pub fn deinit(self: *@This()) void {
            self.arena.deinit();
            self.* = undefined;
        }
    };
}

pub const Ticket = struct {
    id: []const u8,
    title: []const u8,
    description: []const u8,
    kind: []const u8,
    state: []const u8,
    assignee: []const u8,
    area_path: []const u8,
    priority: ?u32,
    url: []const u8,
    created_at: ?[]const u8,
    updated_at: ?[]const u8,
    tags: []const []const u8,
};

pub const Filters = struct {
    state: ?[]const u8 = null,
    assignee: ?[]const u8 = null,
    area_path: ?[]const u8 = null,
    kind: ?[]const u8 = null,
    /// Null means no limit; zero intentionally returns no rows.
    limit: ?u32 = null,
};

pub const FieldChange = struct {
    field: []const u8,
    /// A missing operand is distinct from an explicitly null JSON value.
    old_value: ?Json,
    new_value: ?Json,

    pub fn jsonStringify(self: FieldChange, jw: *std.json.Stringify) !void {
        try jw.beginObject();
        try jw.objectField("field");
        try jw.write(self.field);
        if (self.old_value) |value| {
            try jw.objectField("old_value");
            try jw.write(value);
        }
        if (self.new_value) |value| {
            try jw.objectField("new_value");
            try jw.write(value);
        }
        try jw.endObject();
    }
};

pub const Revision = struct {
    position: u32,
    rev: u32,
    changed_by: []const u8,
    changed_at: ?[]const u8,
    changes: []const FieldChange,
};

pub const Relation = struct {
    direction: enum { outgoing, incoming },
    kind: []const u8,
    target_id: []const u8,
    target_url: []const u8,
    target_title: ?[]const u8,
    target_state: ?[]const u8,
    target_kind: ?[]const u8,
    /// Provider locality is evidence of organization membership, not of a
    /// locally stored item. Only a scoped DB match is `resolved_local`.
    provenance: enum { resolved_local, unresolved },
    evidence: enum { cached_ticket, not_in_cache, not_proven_local, legacy },
};

pub const TicketInfo = struct {
    ticket: Ticket,
    comments: []const providers.Comment,
    relations: []const Relation,
    recent_history: []const Revision,
    history_supported: bool,
    publication_complete: bool,
};

pub const Snapshot = struct {
    until: []const u8,
    status: enum { reconstructed, not_yet_created, incomplete, unsupported },
    /// Raw provider field names and typed values, never filled from today's
    /// ticket row. Null values represent removals; absent fields are unknown.
    fields: Json,
};

pub const History = struct {
    ticket_id: []const u8,
    revisions: []const Revision,
    history_supported: bool,
    publication_complete: bool,
    snapshot: ?Snapshot,
};

pub const Stats = struct {
    tickets: i64,
    comments: i64,
    revisions: i64,
    relations: i64,
    publication_complete: bool,
    checkpoint: ?[]const u8,
};

pub const SyncOptions = struct {
    full: bool = false,
    pages: providers.PageOptions = .{},
    detail_pages: providers.PageOptions = .{},
    diagnostic: ?*?net.RequestDiagnostic = null,
};

pub const SyncResult = struct {
    full: bool,
    listed: usize,
    synced: usize,
    skipped: usize,
};

// Keep ticket-specific migration here so databases created by sqlite.initSchema
// (including existing ones) acquire these columns without losing ticket rows.
// A provider update position has its own identity: Azure can repeat a rev.
pub fn initSchema(db: *const sqlite.Db) !void {
    if (try hasTicketSchema(db)) return;
    try db.initSchema();
    try db.exec("BEGIN IMMEDIATE");
    errdefer db.rollback() catch {};
    if (!(try hasTicketSchema(db))) try db.exec(
        \\ALTER TABLE tickets ADD COLUMN area_path TEXT NOT NULL DEFAULT '';
        \\ALTER TABLE tickets ADD COLUMN priority INTEGER CHECK (priority BETWEEN 0 AND 4294967295);
        \\ALTER TABLE tickets ADD COLUMN tags TEXT NOT NULL DEFAULT '[]';
        \\ALTER TABLE ticket_links ADD COLUMN target_id TEXT NOT NULL DEFAULT '';
        \\ALTER TABLE ticket_links ADD COLUMN local_hint INTEGER CHECK (local_hint IN (0, 1));
        \\CREATE INDEX tickets_link_lookup ON ticket_links(target_id) WHERE local_hint = 1;
        \\ALTER TABLE ticket_revisions RENAME TO ticket_revisions_before_positions;
        \\CREATE TABLE ticket_revisions (
        \\    ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON UPDATE CASCADE ON DELETE CASCADE,
        \\    position INTEGER NOT NULL CHECK (position BETWEEN 1 AND 4294967295),
        \\    revision INTEGER NOT NULL CHECK (revision BETWEEN 0 AND 4294967295),
        \\    author TEXT NOT NULL DEFAULT '', changed_at TEXT, payload TEXT NOT NULL,
        \\    PRIMARY KEY (ticket_id, position)
        \\);
        \\INSERT INTO ticket_revisions(ticket_id, position, revision, author, changed_at, payload)
        \\    SELECT ticket_id, row_number() OVER (PARTITION BY ticket_id ORDER BY revision), revision,
        \\           author, changed_at, payload FROM ticket_revisions_before_positions;
        \\DROP TABLE ticket_revisions_before_positions;
        \\ALTER TABLE sync_state ADD COLUMN publication_complete INTEGER NOT NULL DEFAULT 0 CHECK (publication_complete IN (0, 1));
        \\ALTER TABLE sync_state ADD COLUMN attempt INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0);
    );
    const installed = try hasTicketSchema(db);
    assert(installed);
    try db.commit();
}

fn hasTicketSchema(db: *const sqlite.Db) !bool {
    var stmt = try db.prepare("SELECT 1 FROM pragma_table_info('sync_state') WHERE name = 'attempt'");
    defer stmt.finalize();
    return (try stmt.step()) == .row;
}

fn prepare(db: *const sqlite.Db, sql: []const u8, params: anytype) !sqlite.Stmt {
    var stmt = try db.prepare(sql);
    errdefer stmt.finalize();
    inline for (params, 1..) |param, index| try bind(&stmt, index, param);
    return stmt;
}

fn bind(stmt: *const sqlite.Stmt, index: c_int, value: anytype) sqlite.Error!void {
    return switch (@typeInfo(@TypeOf(value))) {
        .optional => if (value) |v| bind(stmt, index, v) else stmt.bindNull(index),
        .int, .comptime_int => stmt.bindInt(index, @intCast(value)),
        else => stmt.bindText(index, value),
    };
}

fn execute(db: *const sqlite.Db, sql: []const u8, params: anytype) !void {
    var stmt = try prepare(db, sql, params);
    defer stmt.finalize();
    if (try stmt.step() != .done) return error.UnexpectedRow;
}

fn nullable(text: []const u8) ?[]const u8 {
    return if (text.len == 0) null else text;
}

fn copyText(a: Allocator, stmt: *const sqlite.Stmt, col: c_int) ![]const u8 {
    return a.dupe(u8, try stmt.columnText(col));
}

fn copyOptional(a: Allocator, stmt: *const sqlite.Stmt, col: c_int) !?[]const u8 {
    return if (stmt.columnIsNull(col)) null else try copyText(a, stmt, col);
}

const State = struct { checkpoint: ?[]const u8 = null, complete: bool = false, attempt: i64 = 0 };

fn readState(a: Allocator, db: *const sqlite.Db, ns: Namespace) !State {
    var stmt = try prepare(db, "SELECT cursor, publication_complete, attempt FROM sync_state WHERE provider=? AND scope=?", .{ @tagName(ns.provider), ns.scope });
    defer stmt.finalize();
    if (try stmt.step() == .done) return .{};
    const result: State = .{
        .checkpoint = if ((try stmt.columnText(0)).len > 0) try copyText(a, &stmt, 0) else null,
        .complete = stmt.columnInt(1) != 0,
        .attempt = stmt.columnInt(2),
    };
    assert(result.attempt >= 0);
    if (try stmt.step() != .done) return error.UnexpectedRow;
    return result;
}

fn markPending(a: Allocator, db: *const sqlite.Db, ns: Namespace) !State {
    try db.exec("BEGIN IMMEDIATE");
    errdefer db.rollback() catch {};
    try execute(db,
        \\INSERT INTO sync_state(provider, scope, cursor, publication_complete, attempt) VALUES (?, ?, '', 0, 1)
        \\ON CONFLICT(provider, scope) DO UPDATE SET publication_complete=0, attempt=attempt+1
    , .{ @tagName(ns.provider), ns.scope });
    assert(db.changes() == 1);
    const pending = try readState(a, db, ns);
    assert(!pending.complete and pending.attempt > 0);
    try db.commit();
    return pending;
}

/// The committed checkpoint is an inclusive provider-timestamp high water
/// mark. Listing is bounded by the provider client; a truncated list or any
/// truncated detail stream is an error, never a successful publication.
/// Full refreshes are non-destructive for unlisted tickets (absence is not
/// proof of deletion); complete comment/link lists reconcile visited owners.
/// An initial or failed refresh leaves an explicit durable incomplete marker;
/// on failure nothing else changes, including the last successful checkpoint.
pub fn syncTickets(allocator: Allocator, db: *const sqlite.Db, provider_client: providers.Provider, opts: SyncOptions) !SyncResult {
    if (opts.diagnostic) |out| out.* = null;
    for ([_]providers.PageOptions{ opts.pages, opts.detail_pages }) |pages| {
        if (pages.page_size == 0 or pages.page_size > 100 or pages.max_pages == 0 or pages.max_pages > 100)
            return error.InvalidPagination;
    }
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ns = try providerNamespace(a, provider_client);
    try initSchema(db);
    const pending = try markPending(a, db, ns);
    const prior_time = if (pending.checkpoint) |time| parseTimestamp(time, false) else null;
    const full = opts.full or prior_time == null;

    // List all pages even for incremental sync; the provider interface has no
    // general since filter. Never apply the local time filter to unseen IDs.
    var items = provider_client.listWorkItems(allocator, .{
        .pages = opts.pages,
        .query = if (ns.provider == .jira) "updated >= \"1970-01-01\" ORDER BY updated ASC, key ASC" else "",
    });
    defer items.deinit();
    const page = try providerValue(providers.Page(providers.WorkItem), &items, opts);
    if (page.truncated) return error.TruncatedWorkItems;

    try db.exec("BEGIN IMMEDIATE");
    errdefer db.rollback() catch {};
    const active = try readState(a, db, ns);
    if (active.attempt != pending.attempt) return error.SupersededSync;
    assert(!active.complete);
    var result: SyncResult = .{ .full = full, .listed = page.items.len, .synced = 0, .skipped = 0 };
    var latest = prior_time;
    var checkpoint = if (prior_time == null) "" else pending.checkpoint.?;
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    for (page.items) |item| {
        if (item.id.len == 0 or (try seen.getOrPut(a, item.id)).found_existing) return error.InvalidWorkItem;
        if (parseTimestamp(item.updated_at, false)) |changed| {
            if (!full and item.updated_at.len > 10 and changed < prior_time.?) {
                // Compare with the cached timestamp as well, so previously
                // unknown or stale rows are not hidden by another item's time.
                if (try matchesCachedTime(db, ns, item.id, changed)) {
                    result.skipped += 1;
                    continue;
                }
            }
            if (latest == null or changed > latest.?) {
                checkpoint = item.updated_at;
                latest = changed;
            }
        }
        try persistItem(allocator, db, ns, provider_client, item, opts);
        result.synced += 1;
    }
    assert(result.synced + result.skipped == result.listed);
    try execute(db,
        \\UPDATE sync_state SET cursor=?, publication_complete=1, updated_at=CURRENT_TIMESTAMP
        \\WHERE provider=? AND scope=? AND attempt=? AND publication_complete=0
    , .{ checkpoint, @tagName(ns.provider), ns.scope, pending.attempt });
    assert(db.changes() == 1);
    try db.commit();
    return result;
}

fn providerValue(comptime T: type, result: *const providers.Result(T), opts: SyncOptions) !T {
    return switch (result.*) {
        .success => |success| success.value,
        .failure => |diagnostic| {
            if (opts.diagnostic) |out| out.* = diagnostic;
            return error.ProviderFailure;
        },
    };
}

fn matchesCachedTime(db: *const sqlite.Db, ns: Namespace, id: []const u8, timestamp: i128) !bool {
    var stmt = try prepare(db, "SELECT updated_at FROM tickets WHERE provider=? AND scope=? AND external_id=?", .{ @tagName(ns.provider), ns.scope, id });
    defer stmt.finalize();
    if (try stmt.step() != .row) return false;
    const text = try stmt.columnText(0);
    if (text.len <= 10) return false;
    const cached = parseTimestamp(text, false) orelse return false;
    return cached == timestamp;
}

fn persistItem(allocator: Allocator, db: *const sqlite.Db, ns: Namespace, client: providers.Provider, item: providers.WorkItem, opts: SyncOptions) !void {
    assert(item.id.len > 0);
    const tags = try std.json.Stringify.valueAlloc(allocator, item.tags, .{});
    defer allocator.free(tags);
    // sqlite.zig owns FTS maintenance through its ticket triggers. In
    // particular this UPDATE always deletes the old FTS row before insertion.
    const owner = blk: {
        var stmt = try prepare(db,
            \\INSERT INTO tickets(provider, scope, external_id, title, description, type, state, assignee, url, updated_at, area_path, priority, tags)
            \\VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            \\ON CONFLICT(provider, scope, external_id) DO UPDATE SET title=excluded.title,
            \\description=excluded.description, type=excluded.type, state=excluded.state, assignee=excluded.assignee,
            \\url=excluded.url, updated_at=excluded.updated_at, area_path=excluded.area_path, priority=excluded.priority, tags=excluded.tags
            \\RETURNING id
        , .{ @tagName(ns.provider), ns.scope, item.id, item.title, item.description, item.kind, item.state, item.assigned_to, item.url, nullable(item.updated_at), item.area_path, item.priority, tags });
        defer stmt.finalize();
        if (try stmt.step() != .row) return error.MissingRow;
        const rowid = stmt.columnInt(0);
        if (try stmt.step() != .done) return error.UnexpectedRow;
        break :blk rowid;
    };
    {
        var fetched = client.listComments(allocator, item.id, opts.detail_pages);
        defer fetched.deinit();
        const comments = try providerValue(providers.Page(providers.Comment), &fetched, opts);
        if (comments.truncated) return error.TruncatedComments;
        try persistComments(allocator, db, owner, comments.items);
    }
    if (ns.provider == .azdo) {
        var revisions = client.listRevisions(allocator, item.id, opts.detail_pages);
        defer revisions.deinit();
        const history = try providerValue(providers.Page(providers.Revision), &revisions, opts);
        if (history.truncated) return error.TruncatedRevisions;
        try persistRevisions(allocator, db, owner, history.items);
        var relations = client.listRelations(allocator, item.id);
        defer relations.deinit();
        try persistRelations(db, owner, try providerValue([]const providers.Relation, &relations, opts));
    }
}

fn persistComments(a: Allocator, db: *const sqlite.Db, owner: i64, comments: []const providers.Comment) !void {
    var ids: std.StringHashMapUnmanaged(void) = .empty;
    defer ids.deinit(a);
    const keys = try a.alloc([]const u8, comments.len);
    defer a.free(keys);
    var stmt = try db.prepare(
        \\INSERT INTO ticket_comments(ticket_id, external_id, author, body, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)
        \\ON CONFLICT(ticket_id, external_id) DO UPDATE SET author=excluded.author, body=excluded.body,
        \\created_at=excluded.created_at, updated_at=excluded.updated_at
    );
    defer stmt.finalize();
    for (comments, keys) |comment, *key| {
        // The provider emits canonical comment IDs. The owning ticket is part
        // of the primary key, so another owner's equal ID is never overwritten.
        if (comment.id.len == 0 or (try ids.getOrPut(a, comment.id)).found_existing) return error.InvalidComment;
        key.* = comment.id;
        try stmt.bindInt(1, owner);
        try stmt.bindText(2, comment.id);
        try stmt.bindText(3, comment.author);
        try stmt.bindText(4, comment.body);
        try bind(&stmt, 5, nullable(comment.created_at));
        try bind(&stmt, 6, nullable(comment.updated_at));
        if (try stmt.step() != .done) return error.UnexpectedRow;
        assert(db.changes() == 1);
        try stmt.reset();
    }
    const json = try std.json.Stringify.valueAlloc(a, keys, .{});
    defer a.free(json);
    try execute(db, "DELETE FROM ticket_comments WHERE ticket_id=? AND external_id NOT IN (SELECT value FROM json_each(?))", .{ owner, json });
}

fn object(a: Allocator, json: []const u8) !Json {
    const parsed = std.json.parseFromSliceLeaky(Json, a, json, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidHistory,
    };
    if (parsed != .object or !boundedValue(parsed, 64)) return error.InvalidHistory;
    return parsed;
}

fn boundedValue(value: Json, depth: u8) bool {
    if (depth == 0) return false;
    switch (value) {
        .object => |map| for (map.values()) |child| {
            if (!boundedValue(child, depth - 1)) return false;
        },
        .array => |array| for (array.items) |child| {
            if (!boundedValue(child, depth - 1)) return false;
        },
        else => {},
    }
    return true;
}

fn changes(a: Allocator, json: []const u8) ![]const FieldChange {
    const parsed = try object(a, json);
    const result = try a.alloc(FieldChange, parsed.object.count());
    var fields = parsed.object.iterator();
    var i: usize = 0;
    while (fields.next()) |field| : (i += 1) {
        const value = field.value_ptr.*;
        if (field.key_ptr.len == 0 or value != .object) return error.InvalidHistory;
        const old = value.object.get("oldValue");
        const new = value.object.get("newValue");
        if (old == null and new == null) return error.InvalidHistory;
        result[i] = .{ .field = field.key_ptr.*, .old_value = old, .new_value = new };
    }
    assert(i == result.len);
    return result;
}

fn persistRevisions(allocator: Allocator, db: *const sqlite.Db, owner: i64, revisions: []const providers.Revision) !void {
    var created_at: ?[]const u8 = null;
    defer if (created_at) |date| allocator.free(date);
    for (revisions, 1..) |revision, position| {
        assert(revision.rev != 0);
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const fields = try changes(arena.allocator(), revision.field_changes_json);
        if (created_at == null) for (fields) |change| {
            const value = change.new_value orelse continue;
            if (eql(u8, change.field, "System.CreatedDate") and value == .string and parseTimestamp(value.string, false) != null) {
                created_at = try allocator.dupe(u8, value.string);
                break;
            }
        };
        try execute(db,
            \\INSERT INTO ticket_revisions(ticket_id, position, revision, author, changed_at, payload) VALUES (?, ?, ?, ?, ?, ?)
            \\ON CONFLICT(ticket_id, position) DO UPDATE SET revision=excluded.revision, author=excluded.author,
            \\changed_at=excluded.changed_at, payload=excluded.payload
        , .{ owner, position, revision.rev, revision.changed_by, nullable(revision.changed_at), revision.field_changes_json });
        assert(db.changes() == 1);
    }
    try execute(db, "DELETE FROM ticket_revisions WHERE ticket_id=? AND position>?", .{ owner, revisions.len });
    if (created_at) |date| try execute(db, "UPDATE tickets SET created_at=? WHERE id=?", .{ date, owner });
}

fn persistRelations(db: *const sqlite.Db, owner: i64, links: []const providers.Relation) !void {
    try execute(db, "DELETE FROM ticket_links WHERE ticket_id=?", .{owner});
    for (links) |link| {
        if (link.rel_type.len == 0 or link.target_url.len == 0 or (link.resolved_local and link.target_id.len == 0))
            return error.InvalidRelation;
        try execute(db,
            \\INSERT INTO ticket_links(ticket_id, kind, target, target_id, local_hint) VALUES (?, ?, ?, ?, ?)
            \\ON CONFLICT(ticket_id, kind, target) DO UPDATE SET target_id=excluded.target_id, local_hint=excluded.local_hint
        , .{ owner, link.rel_type, link.target_url, link.target_id, @intFromBool(link.resolved_local) });
        assert(db.changes() == 1);
    }
}

fn digits(value: []const u8) ?u32 {
    assert(value.len > 0 and value.len <= 9);
    var number: u32 = 0;
    for (value) |c| {
        if (!std.ascii.isDigit(c)) return null;
        number = number * 10 + c - '0';
    }
    return number;
}

/// Exact nanosecond comparison for ISO dates and timestamps, including UTC
/// offsets; SQLite date functions round away sub-millisecond distinctions.
fn parseTimestamp(input: []const u8, end_of_day: bool) ?i128 {
    if (input.len < 10 or input[4] != '-' or input[7] != '-') return null;
    const year = digits(input[0..4]) orelse return null;
    const month = digits(input[5..7]) orelse return null;
    const day = digits(input[8..10]) orelse return null;
    if (year == 0 or month < 1 or month > 12 or day < 1) return null;
    const epoch = std.time.epoch;
    const date_month: epoch.Month = @fromBackingInt(@as(u4, @intCast(month)));
    if (day > epoch.getDaysInMonth(@intCast(year), date_month)) return null;
    const y: i128 = year - 1;
    var days = y * 365 + @divFloor(y, 4) - @divFloor(y, 100) + @divFloor(y, 400) + day - 1;
    for (1..month) |m| days += epoch.getDaysInMonth(@intCast(year), @fromBackingInt(@as(u4, @intCast(m))));
    const ns_per_s = 1_000_000_000;
    const midnight = days * 86_400 * ns_per_s;
    if (input.len == 10) return midnight + if (end_of_day) @as(i128, 86_400 * ns_per_s - 1) else 0;
    if (input.len < 20 or (input[10] != 'T' and input[10] != 't' and input[10] != ' ') or input[13] != ':' or input[16] != ':') return null;
    const hour = digits(input[11..13]) orelse return null;
    const minute = digits(input[14..16]) orelse return null;
    const second = digits(input[17..19]) orelse return null;
    if (hour >= 24 or minute >= 60 or second >= 60) return null;
    var tail = input[19..];
    var fraction: u32 = 0;
    if (tail[0] == '.') {
        tail = tail[1..];
        var count: usize = 0;
        while (count < tail.len and std.ascii.isDigit(tail[count])) : (count += 1) {}
        if (count == 0 or count > 9) return null;
        fraction = digits(tail[0..count]) orelse unreachable;
        for (count..9) |_| fraction *= 10;
        tail = tail[count..];
    }
    var offset_seconds: i64 = 0;
    if (!eql(u8, tail, "Z") and !eql(u8, tail, "z")) {
        if ((tail.len != 5 and tail.len != 6) or (tail[0] != '+' and tail[0] != '-') or (tail.len == 6 and tail[3] != ':')) return null;
        const oh = digits(tail[1..3]) orelse return null;
        const om = digits(tail[tail.len - 2 ..]) orelse return null;
        if (oh >= 24 or om >= 60) return null;
        offset_seconds = oh * 3600 + om * 60;
        if (tail[0] == '-') offset_seconds = -offset_seconds;
    }
    return midnight + (@as(i128, hour * 3600 + minute * 60 + second) - offset_seconds) * ns_per_s + fraction;
}

const ticket_columns = "t.external_id, t.title, t.description, t.type, t.state, t.assignee, t.area_path, " ++
    "t.priority, t.url, t.created_at, t.updated_at, t.tags";
const ticket_filters =
    \\ WHERE t.provider=?1 AND t.scope=?2
    \\   AND (?3 IS NULL OR t.state=?3 COLLATE NOCASE)
    \\   AND (?4 IS NULL OR t.assignee=?4 COLLATE NOCASE)
    \\   AND (?5 IS NULL OR instr(lower(t.area_path), lower(?5))>0)
    \\   AND (?6 IS NULL OR t.type=?6 COLLATE NOCASE)
;

fn decodeTicket(a: Allocator, stmt: *const sqlite.Stmt) !Ticket {
    const tags = std.json.parseFromSliceLeaky([]const []const u8, a, try stmt.columnText(11), .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidTags,
    };
    return .{
        .id = try copyText(a, stmt, 0),
        .title = try copyText(a, stmt, 1),
        .description = try copyText(a, stmt, 2),
        .kind = try copyText(a, stmt, 3),
        .state = try copyText(a, stmt, 4),
        .assignee = try copyText(a, stmt, 5),
        .area_path = try copyText(a, stmt, 6),
        .priority = if (stmt.columnIsNull(7)) null else std.math.cast(u32, stmt.columnInt(7)) orelse return error.InvalidPriority,
        .url = try copyText(a, stmt, 8),
        .created_at = try copyOptional(a, stmt, 9),
        .updated_at = try copyOptional(a, stmt, 10),
        .tags = tags,
    };
}

pub fn listTickets(a: Allocator, db: *const sqlite.Db, ns: Namespace, filters: Filters) !Owned([]const Ticket) {
    return selectTickets(a, db, ns, filters, null);
}

/// The query is a bound FTS5 MATCH expression (phrases, prefixes, and Boolean
/// operators are accepted). Results are in FTS5 relevance order.
pub fn searchTickets(a: Allocator, db: *const sqlite.Db, ns: Namespace, query: []const u8, filters: Filters) !Owned([]const Ticket) {
    if (std.mem.trim(u8, query, " \r\n\t").len == 0 or std.mem.findScalar(u8, query, 0) != null or !std.unicode.utf8ValidateSlice(query))
        return error.InvalidSearch;
    return selectTickets(a, db, ns, filters, query);
}

fn selectTickets(a: Allocator, db: *const sqlite.Db, ns: Namespace, filters: Filters, query: ?[]const u8) !Owned([]const Ticket) {
    try initSchema(db);
    var result: Owned([]const Ticket) = .{ .arena = std.heap.ArenaAllocator.init(a), .value = undefined };
    errdefer result.arena.deinit();
    const out = result.arena.allocator();
    const order = " ORDER BY julianday(t.updated_at) DESC, t.external_id LIMIT ?7";
    const prefix = "SELECT " ++ ticket_columns ++ " FROM tickets t";
    const n: i64 = if (filters.limit) |limit| limit else -1;
    const params = .{ @tagName(ns.provider), ns.scope, filters.state, filters.assignee, filters.area_path, filters.kind, n };
    var stmt = if (query) |match| try prepare(db, prefix ++ " JOIN tickets_fts ON tickets_fts.rowid=t.id" ++ ticket_filters ++
        " AND tickets_fts MATCH ?8 ORDER BY bm25(tickets_fts), t.external_id LIMIT ?7", params ++ .{match}) else try prepare(db, prefix ++ ticket_filters ++ order, params);
    defer stmt.finalize();
    var tickets: std.ArrayList(Ticket) = .empty;
    while (try stmt.step() == .row) try tickets.append(out, try decodeTicket(out, &stmt));
    assert(filters.limit == null or tickets.items.len <= filters.limit.?);
    result.value = try tickets.toOwnedSlice(out);
    return result;
}

fn getOne(a: Allocator, db: *const sqlite.Db, ns: Namespace, id: []const u8) !struct { owner: i64, ticket: Ticket } {
    if (id.len == 0) return error.InvalidTicketId;
    var stmt = try prepare(db, "SELECT " ++ ticket_columns ++ ", t.id FROM tickets t WHERE t.provider=? AND t.scope=? AND t.external_id=?", .{ @tagName(ns.provider), ns.scope, id });
    defer stmt.finalize();
    if (try stmt.step() != .row) return error.TicketNotFound;
    const ticket = try decodeTicket(a, &stmt);
    const owner = stmt.columnInt(12);
    assert(eql(u8, ticket.id, id));
    if (try stmt.step() != .done) return error.UnexpectedRow;
    return .{ .owner = owner, .ticket = ticket };
}

fn ownerId(db: *const sqlite.Db, ns: Namespace, id: []const u8) !i64 {
    if (id.len == 0) return error.InvalidTicketId;
    var stmt = try prepare(db, "SELECT id FROM tickets WHERE provider=? AND scope=? AND external_id=?", .{ @tagName(ns.provider), ns.scope, id });
    defer stmt.finalize();
    if (try stmt.step() != .row) return error.TicketNotFound;
    const owner = stmt.columnInt(0);
    if (try stmt.step() != .done) return error.UnexpectedRow;
    return owner;
}

fn loadComments(a: Allocator, db: *const sqlite.Db, owner: i64) ![]const providers.Comment {
    var stmt = try prepare(db,
        \\SELECT external_id, author, body, created_at, updated_at FROM ticket_comments
        \\WHERE ticket_id=? ORDER BY julianday(created_at), external_id
    , .{owner});
    defer stmt.finalize();
    var result: std.ArrayList(providers.Comment) = .empty;
    while (try stmt.step() == .row) try result.append(a, .{
        .id = try copyText(a, &stmt, 0),
        .author = try copyText(a, &stmt, 1),
        .body = try copyText(a, &stmt, 2),
        .created_at = try copyText(a, &stmt, 3),
        .updated_at = try copyText(a, &stmt, 4),
    });
    return result.toOwnedSlice(a);
}

fn loadRelations(a: Allocator, db: *const sqlite.Db, ns: Namespace, owner: i64, id: []const u8) ![]const Relation {
    var stmt = try prepare(db,
        \\SELECT 0 AS incoming, l.kind, l.target_id, l.target,
        \\  CASE WHEN dest.id IS NOT NULL THEN 0 WHEN l.local_hint=1 THEN 1 WHEN l.local_hint=0 THEN 2 ELSE 3 END,
        \\  dest.title, dest.state, dest.type
        \\FROM ticket_links l LEFT JOIN tickets dest
        \\  ON l.local_hint=1 AND dest.provider=?1 AND dest.scope=?2 AND dest.external_id=l.target_id
        \\WHERE l.ticket_id=?3
        \\UNION ALL
        \\SELECT 1, l.kind, src.external_id, src.url, 0, src.title, src.state, src.type
        \\FROM ticket_links l JOIN tickets src ON src.id=l.ticket_id
        \\WHERE l.local_hint=1 AND l.target_id=?4 AND src.id<>?3 AND src.provider=?1 AND src.scope=?2
        \\ORDER BY 1, 2, 3, 4
    , .{ @tagName(ns.provider), ns.scope, owner, id });
    defer stmt.finalize();
    var result: std.ArrayList(Relation) = .empty;
    while (try stmt.step() == .row) {
        const evidence = stmt.columnInt(4);
        try result.append(a, .{
            .direction = if (stmt.columnInt(0) == 1) .incoming else .outgoing,
            .kind = try copyText(a, &stmt, 1),
            .target_id = try copyText(a, &stmt, 2),
            .target_url = try copyText(a, &stmt, 3),
            .target_title = try copyOptional(a, &stmt, 5),
            .target_state = try copyOptional(a, &stmt, 6),
            .target_kind = try copyOptional(a, &stmt, 7),
            .provenance = if (evidence == 0) .resolved_local else .unresolved,
            .evidence = switch (evidence) {
                0 => .cached_ticket,
                1 => .not_in_cache,
                2 => .not_proven_local,
                3 => .legacy,
                else => unreachable,
            },
        });
    }
    return result.toOwnedSlice(a);
}

pub fn getRelatedTickets(a: Allocator, db: *const sqlite.Db, ns: Namespace, id: []const u8) !Owned([]const Relation) {
    try initSchema(db);
    try db.begin();
    errdefer db.rollback() catch {};
    var result: Owned([]const Relation) = .{ .arena = std.heap.ArenaAllocator.init(a), .value = undefined };
    errdefer result.arena.deinit();
    result.value = try loadRelations(result.arena.allocator(), db, ns, try ownerId(db, ns, id), id);
    try db.commit();
    return result;
}

fn loadRevisions(a: Allocator, db: *const sqlite.Db, owner: i64, newest_limit: ?u32) ![]Revision {
    const select = "SELECT position, revision, author, changed_at, payload FROM ticket_revisions WHERE ticket_id=?";
    var stmt = if (newest_limit) |limit|
        try prepare(db, select ++ " ORDER BY position DESC LIMIT ?", .{ owner, limit })
    else
        try prepare(db, select ++ " ORDER BY position", .{owner});
    defer stmt.finalize();
    var result: std.ArrayList(Revision) = .empty;
    while (try stmt.step() == .row) try result.append(a, .{
        .position = @intCast(stmt.columnInt(0)),
        .rev = @intCast(stmt.columnInt(1)),
        .changed_by = try copyText(a, &stmt, 2),
        .changed_at = try copyOptional(a, &stmt, 3),
        .changes = try changes(a, try stmt.columnText(4)),
    });
    return result.toOwnedSlice(a);
}

pub fn getTicketInfo(a: Allocator, db: *const sqlite.Db, ns: Namespace, id: []const u8) !Owned(TicketInfo) {
    try initSchema(db);
    try db.begin();
    errdefer db.rollback() catch {};
    var result: Owned(TicketInfo) = .{ .arena = std.heap.ArenaAllocator.init(a), .value = undefined };
    errdefer result.arena.deinit();
    const out = result.arena.allocator();
    const stored = try getOne(out, db, ns, id);
    result.value = .{
        .ticket = stored.ticket,
        .comments = try loadComments(out, db, stored.owner),
        .relations = try loadRelations(out, db, ns, stored.owner, id),
        .recent_history = try loadRevisions(out, db, stored.owner, 10),
        .history_supported = ns.provider == .azdo,
        .publication_complete = (try readState(out, db, ns)).complete,
    };
    try db.commit();
    return result;
}

fn revisionTime(revision: Revision) ?i128 {
    return if (revision.changed_at) |date| parseTimestamp(date, false) else null;
}

fn replay(a: Allocator, revisions: []const Revision, until: []const u8, cutoff: i128, complete: bool) !Snapshot {
    var snapshot: Snapshot = .{ .until = try a.dupe(u8, until), .status = .incomplete, .fields = .{ .object = .empty } };
    var previous_time: ?i128 = null;
    var previous_rev: u32 = 0;
    var stopped = false;
    var applied = false;
    var creation: ?i128 = null;
    // Replay only the timestamp-proven chronological prefix. A later old
    // timestamp does not authorize applying a change after a future change.
    for (revisions, 1..) |revision, position| {
        const when = revisionTime(revision) orelse return snapshot;
        if (previous_time != null and when < previous_time.?) return snapshot;
        if (revision.position != position or revision.rev == 0 or revision.rev < previous_rev or revision.rev - previous_rev > 1)
            return snapshot;
        previous_time = when;
        previous_rev = revision.rev;
        if (revision.rev == 1 and creation == null) for (revision.changes) |change| {
            const value = change.new_value orelse continue;
            if (eql(u8, change.field, "System.CreatedDate") and value == .string) {
                creation = parseTimestamp(value.string, false);
                break;
            }
        };
        if (when > cutoff) {
            stopped = true;
            continue;
        }
        assert(!stopped);
        for (revision.changes) |change| try snapshot.fields.object.put(a, change.field, change.new_value orelse .null);
        applied = true;
    }
    if (complete) {
        if (applied) snapshot.status = .reconstructed else if (creation != null and creation.? > cutoff) snapshot.status = .not_yet_created;
    }
    return snapshot;
}

/// `until` is inclusive (a bare date means the entire UTC calendar day).
/// Returned revisions are newest first; snapshots replay provider order and
/// visibly mark missing, out-of-order, or unsupported history.
pub fn getTicketHistory(a: Allocator, db: *const sqlite.Db, ns: Namespace, id: []const u8, until: ?[]const u8) !Owned(History) {
    const cutoff = if (until) |text| parseTimestamp(text, true) orelse return error.InvalidTimestamp else null;
    try initSchema(db);
    try db.begin();
    errdefer db.rollback() catch {};
    var result: Owned(History) = .{ .arena = std.heap.ArenaAllocator.init(a), .value = undefined };
    errdefer result.arena.deinit();
    const out = result.arena.allocator();
    const owner = try ownerId(db, ns, id);
    const state = try readState(out, db, ns);
    const supported = ns.provider == .azdo;
    var revisions = try loadRevisions(out, db, owner, null);
    const snapshot: ?Snapshot = if (cutoff) |timestamp| blk: {
        if (!supported) break :blk .{ .until = try out.dupe(u8, until.?), .status = .unsupported, .fields = .{ .object = .empty } };
        const reconstruction = try replay(out, revisions, until.?, timestamp, state.complete);
        // Date-filter the audit rows independently so a gap in history cannot
        // hide individually provable revisions from an investigation.
        var eligible: usize = 0;
        for (revisions) |revision| {
            const when = revisionTime(revision) orelse continue;
            if (when > timestamp) continue;
            revisions[eligible] = revision;
            eligible += 1;
        }
        revisions = revisions[0..eligible];
        break :blk reconstruction;
    } else null;
    std.mem.reverse(Revision, revisions);
    result.value = .{
        .ticket_id = try out.dupe(u8, id),
        .revisions = revisions,
        .history_supported = supported,
        .publication_complete = state.complete,
        .snapshot = snapshot,
    };
    try db.commit();
    return result;
}

pub fn getStats(a: Allocator, db: *const sqlite.Db, ns: Namespace) !Owned(Stats) {
    try initSchema(db);
    var result: Owned(Stats) = .{ .arena = std.heap.ArenaAllocator.init(a), .value = undefined };
    errdefer result.arena.deinit();
    var stmt = try prepare(db,
        \\WITH scoped AS (SELECT id FROM tickets WHERE provider=?1 AND scope=?2)
        \\SELECT (SELECT count(*) FROM scoped),
        \\  (SELECT count(*) FROM ticket_comments JOIN scoped ON scoped.id=ticket_id),
        \\  (SELECT count(*) FROM ticket_revisions JOIN scoped ON scoped.id=ticket_id),
        \\  (SELECT count(*) FROM ticket_links JOIN scoped ON scoped.id=ticket_id),
        \\  (SELECT publication_complete FROM sync_state WHERE provider=?1 AND scope=?2),
        \\  (SELECT nullif(cursor, '') FROM sync_state WHERE provider=?1 AND scope=?2)
    , .{ @tagName(ns.provider), ns.scope });
    defer stmt.finalize();
    if (try stmt.step() != .row) return error.MissingRow;
    result.value = .{
        .tickets = stmt.columnInt(0),
        .comments = stmt.columnInt(1),
        .revisions = stmt.columnInt(2),
        .relations = stmt.columnInt(3),
        .publication_complete = stmt.columnInt(4) != 0,
        .checkpoint = try copyOptional(result.arena.allocator(), &stmt, 5),
    };
    assert(result.value.tickets >= 0 and result.value.comments >= 0 and result.value.revisions >= 0 and result.value.relations >= 0);
    if (try stmt.step() != .done) return error.UnexpectedRow;
    return result;
}

const Writer = std.Io.Writer;
const json_options: std.json.Stringify.Options = .{ .escape_unicode = true };

/// Works for every public result's `.value`, including slices and typed history.
/// Caller owns all formatted strings returned by this module.
pub fn formatJson(a: Allocator, value: anytype) ![]u8 {
    return std.json.Stringify.valueAlloc(a, value, json_options);
}

fn terminalText(w: *Writer, text: []const u8, multiline: bool, markdown: bool) Writer.Error!void {
    var i: usize = 0;
    while (i < text.len) {
        const len = std.unicode.utf8ByteSequenceLength(text[i]) catch 0;
        const cp = if (len != 0 and text.len - i >= len) std.unicode.utf8Decode(text[i..][0..len]) catch null else null;
        if (cp) |c| {
            const bytes = text[i..][0..len];
            i += len;
            if ((c <= 0x1f and !(multiline and (c == '\n' or c == '\t'))) or (c >= 0x7f and c <= 0x9f) or
                c == 0x061c or c == 0x200e or c == 0x200f or (c >= 0x2028 and c <= 0x202e) or (c >= 0x2066 and c <= 0x2069))
            {
                try w.print("\\u{{{x}}}", .{c});
                continue;
            }
            if (markdown and c < 128 and std.ascii.isPunctuation(@intCast(c))) try w.writeByte('\\');
            try w.writeAll(bytes);
        } else {
            try w.writeAll("\xef\xbf\xbd");
            i += 1;
        }
    }
}

fn textField(w: *Writer, label: []const u8, value: []const u8, markdown: bool) Writer.Error!void {
    try w.print("{s}: ", .{label});
    try terminalText(w, value, false, markdown);
    try w.writeByte('\n');
}

fn ticketHeading(w: *Writer, ticket: Ticket, markdown: bool) Writer.Error!void {
    if (markdown) try w.writeAll("## ");
    try w.writeByte('#');
    try terminalText(w, ticket.id, false, markdown);
    try w.writeByte(' ');
    try terminalText(w, ticket.title, false, markdown);
    try w.writeByte('\n');
}

fn ticketDetails(w: *Writer, ticket: Ticket, markdown: bool) Writer.Error!void {
    if (markdown) try w.writeByte('\n');
    if (ticket.state.len != 0) try textField(w, "State", ticket.state, markdown);
    if (ticket.kind.len != 0) try textField(w, "Kind", ticket.kind, markdown);
    if (ticket.assignee.len != 0) try textField(w, "Assignee", ticket.assignee, markdown);
    if (ticket.area_path.len != 0) try textField(w, "Area", ticket.area_path, markdown);
    if (ticket.priority) |priority| try w.print("Priority: {d}\n", .{priority});
    if (ticket.url.len != 0) try textField(w, "URL", ticket.url, markdown);
    if (ticket.created_at) |date| try textField(w, "Created", date, markdown);
    if (ticket.updated_at) |date| try textField(w, "Updated", date, markdown);
    if (ticket.tags.len > 0) {
        try w.writeAll("Tags: ");
        for (ticket.tags, 0..) |tag, i| {
            if (i > 0) try w.writeAll(", ");
            try terminalText(w, tag, false, markdown);
        }
        try w.writeByte('\n');
    }
}

fn markdownBody(w: *Writer, body: []const u8) Writer.Error!void {
    // Provider content is data, not Markdown/HTML that can create active links
    // or load external images. A fence longer than any run cannot be closed by it.
    var run: usize = 0;
    var fence: usize = 3;
    for (body) |c| {
        run = if (c == '`') run + 1 else 0;
        fence = @max(fence, run + 1);
    }
    try w.writeByte('\n');
    for (0..fence) |_| try w.writeByte('`');
    try w.writeAll("text\n");
    try terminalText(w, body, true, false);
    try w.writeByte('\n');
    for (0..fence) |_| try w.writeByte('`');
    try w.writeAll("\n\n");
}

fn writeComments(w: *Writer, comments: []const providers.Comment, markdown: bool) Writer.Error!void {
    if (comments.len == 0) return;
    try w.writeAll(if (markdown) "\n### Comments\n\n" else "\nComments\n");
    for (comments) |comment| {
        try w.writeAll("- #");
        try terminalText(w, comment.id, false, markdown);
        if (comment.author.len != 0) {
            try w.writeAll(" by ");
            try terminalText(w, comment.author, false, markdown);
        }
        if (comment.created_at.len != 0) {
            try w.writeAll(" on ");
            try terminalText(w, comment.created_at, false, markdown);
        }
        try w.writeByte('\n');
        if (markdown) {
            if (comment.body.len != 0) try markdownBody(w, comment.body);
        } else {
            try terminalText(w, comment.body, true, false);
            try w.writeByte('\n');
        }
    }
}

fn writeRelations(w: *Writer, links: []const Relation, markdown: bool) Writer.Error!void {
    for (links) |link| {
        try w.print("- {s} ", .{@tagName(link.direction)});
        try terminalText(w, link.kind, false, markdown);
        if (link.target_id.len != 0) {
            try w.writeAll(" #");
            try terminalText(w, link.target_id, false, markdown);
        }
        if (link.target_title) |title| {
            try w.writeByte(' ');
            try terminalText(w, title, false, markdown);
        }
        if (link.target_url.len != 0) {
            try w.writeByte(' ');
            try terminalText(w, link.target_url, false, markdown);
        }
        try w.print(" ({s}: {s})\n", .{ @tagName(link.provenance), @tagName(link.evidence) });
    }
}

fn writeRevisions(w: *Writer, revisions: []const Revision) Writer.Error!void {
    for (revisions) |revision| {
        try w.print("- rev {d} (update {d})", .{ revision.rev, revision.position });
        if (revision.changed_by.len != 0) {
            try w.writeAll(" by ");
            try terminalText(w, revision.changed_by, false, false);
        }
        if (revision.changed_at) |date| {
            try w.writeAll(" on ");
            try terminalText(w, date, false, false);
        }
        try w.writeByte('\n');
        for (revision.changes) |change| {
            try w.writeAll("    ");
            try terminalText(w, change.field, false, false);
            try w.writeAll(": ");
            if (change.old_value) |value| try std.json.Stringify.value(value, json_options, w) else try w.writeAll("(absent)");
            try w.writeAll(" -> ");
            if (change.new_value) |value| try std.json.Stringify.value(value, json_options, w) else try w.writeAll("(absent)");
            try w.writeByte('\n');
        }
    }
}

pub fn formatTicketsText(a: Allocator, tickets: []const Ticket) ![]u8 {
    var output: Writer.Allocating = .init(a);
    defer output.deinit();
    if (tickets.len == 0) try output.writer.writeAll("No matching tickets.\n");
    for (tickets) |ticket| {
        try ticketHeading(&output.writer, ticket, false);
        try ticketDetails(&output.writer, ticket, false);
        try output.writer.writeByte('\n');
    }
    return output.toOwnedSlice();
}

pub fn formatTicketInfoText(a: Allocator, info: TicketInfo) ![]u8 {
    var output: Writer.Allocating = .init(a);
    defer output.deinit();
    const w = &output.writer;
    try ticketHeading(w, info.ticket, false);
    try ticketDetails(w, info.ticket, false);
    try w.print("Publication: {s}\n", .{publicationLabel(info.publication_complete)});
    if (info.ticket.description.len != 0) {
        try w.writeByte('\n');
        try terminalText(w, info.ticket.description, true, false);
        try w.writeByte('\n');
    }
    try writeComments(w, info.comments, false);
    if (info.relations.len > 0) {
        try w.writeAll("\nRelations\n");
        try writeRelations(w, info.relations, false);
    }
    if (info.history_supported) {
        try w.writeAll("\nRecent revisions\n");
        try writeRevisions(w, info.recent_history);
    } else try w.writeAll("\nRevision history unsupported.\n");
    return output.toOwnedSlice();
}

pub fn formatHistoryText(a: Allocator, history: History) ![]u8 {
    var output: Writer.Allocating = .init(a);
    defer output.deinit();
    const w = &output.writer;
    try textField(w, "Ticket", history.ticket_id, false);
    try w.print("Publication: {s}\n", .{publicationLabel(history.publication_complete)});
    if (!history.history_supported) try w.writeAll("Revision history unsupported.\n");
    if (history.snapshot) |snapshot| {
        try textField(w, "As of", snapshot.until, false);
        try w.print("Snapshot: {s}\n", .{@tagName(snapshot.status)});
        try std.json.Stringify.value(snapshot.fields, json_options, w);
        try w.writeByte('\n');
    }
    try writeRevisions(w, history.revisions);
    return output.toOwnedSlice();
}

pub fn formatRelatedText(a: Allocator, links: []const Relation) ![]u8 {
    var output: Writer.Allocating = .init(a);
    defer output.deinit();
    if (links.len == 0) try output.writer.writeAll("No cached relations.\n");
    try writeRelations(&output.writer, links, false);
    return output.toOwnedSlice();
}

fn publicationLabel(complete: bool) []const u8 {
    return if (complete) "complete" else "incomplete";
}

pub fn formatStatsText(a: Allocator, stats: Stats) ![]u8 {
    var output: Writer.Allocating = .init(a);
    defer output.deinit();
    const w = &output.writer;
    try w.print("Tickets: {d}\nComments: {d}\nRevisions: {d}\nRelations: {d}\nPublication: {s}\n", .{ stats.tickets, stats.comments, stats.revisions, stats.relations, publicationLabel(stats.publication_complete) });
    try textField(w, "Checkpoint", stats.checkpoint orelse "(none)", false);
    return output.toOwnedSlice();
}

pub fn formatSyncText(a: Allocator, sync: SyncResult) ![]u8 {
    return std.fmt.allocPrint(a, "{s} sync complete: {d} listed, {d} refreshed, {d} unchanged.\n", .{ if (sync.full) "Full" else "Incremental", sync.listed, sync.synced, sync.skipped });
}

/// Export matching tickets with comments and relations in one read snapshot.
pub fn exportMarkdown(a: Allocator, db: *const sqlite.Db, ns: Namespace, filters: Filters) ![]u8 {
    try initSchema(db);
    try db.begin();
    errdefer db.rollback() catch {};
    var list = try listTickets(a, db, ns, filters);
    defer list.deinit();
    var output: Writer.Allocating = .init(a);
    defer output.deinit();
    const w = &output.writer;
    const state = try readState(list.arena.allocator(), db, ns);
    try w.print("# Tickets\n\nPublication: {s}\n\n", .{publicationLabel(state.complete)});
    for (list.value) |ticket| {
        var temporary = std.heap.ArenaAllocator.init(a);
        defer temporary.deinit();
        const out = temporary.allocator();
        const owner = try ownerId(db, ns, ticket.id);
        try ticketHeading(w, ticket, true);
        try ticketDetails(w, ticket, true);
        if (ticket.description.len != 0) try markdownBody(w, ticket.description);
        try writeComments(w, try loadComments(out, db, owner), true);
        const links = try loadRelations(out, db, ns, owner, ticket.id);
        if (links.len > 0) {
            try w.writeAll("\n### Relations\n\n");
            try writeRelations(w, links, true);
        }
        try w.writeByte('\n');
    }
    const markdown = try output.toOwnedSlice();
    errdefer a.free(markdown);
    try db.commit();
    return markdown;
}

const testing = std.testing;
const ta = testing.allocator;
const az_origin = "https://dev.azure.com/ci";
const az_prefix = az_origin ++ "/Jarvinn/_apis/wit/";

const MockTransport = struct {
    calls: []const Call,
    next: usize = 0,
    mismatch: ?anyerror = null,

    const Call = struct {
        endpoint: []const u8,
        body: []const u8,
        method: std.http.Method = .GET,
        status: std.http.Status = .ok,
    };

    fn transport(self: *MockTransport) providers.Transport {
        return .{ .context = self, .fetch_fn = fetch };
    }

    fn azure(self: *MockTransport) providers.Provider {
        return .{
            .http_client = .{ .kind = .azdo, .configured_origin = az_origin, .transport = self.transport() },
            .scope = .{ .azdo = .{ .project = "Jarvinn" } },
        };
    }

    fn check(options: net.FetchOptions, expected: Call) !void {
        try testing.expectEqualStrings(expected.endpoint, options.url);
        try testing.expectEqual(expected.method, options.method.?);
        if (expected.method == .POST) try testing.expect(options.payload != null);
    }

    fn fetch(context: *anyopaque, a: Allocator, options: net.FetchOptions, _: *net.RequestDiagnostic) net.FetchError!providers.Transport.Response {
        const self: *MockTransport = @ptrCast(@alignCast(context));
        if (self.next == self.calls.len) {
            self.mismatch = error.UnexpectedRequest;
            return error.SendFailed;
        }
        const expected = self.calls[self.next];
        self.next += 1;
        check(options, expected) catch |err| {
            self.mismatch = err;
            return error.SendFailed;
        };
        return .{ .status = expected.status, .body = try a.dupe(u8, expected.body) };
    }

    fn done(self: *const MockTransport) !void {
        if (self.mismatch) |err| return err;
        try testing.expectEqual(self.calls.len, self.next);
    }
};

const wiql: MockTransport.Call = .{ .endpoint = az_prefix ++ "wiql?$top=1000&api-version=7.1", .body = "{\"workItems\":[{\"id\":1},{\"id\":2}]}", .method = .POST };
const hydration = az_prefix ++ "workitems?ids=1,2&errorPolicy=Fail&api-version=7.1";
const comment_suffix = "/comments?api-version=7.1-preview.4&$top=100";
const history_suffix = "/updates?api-version=7.1&$top=100&$skip=0";
const relations_suffix = "?$expand=relations&api-version=7.1";
const comments_1 = az_prefix ++ "workitems/1" ++ comment_suffix;
const comments_2 = az_prefix ++ "workitems/2" ++ comment_suffix;
const history_1 = az_prefix ++ "workitems/1" ++ history_suffix;
const history_2 = az_prefix ++ "workitems/2" ++ history_suffix;
const relations_1 = az_prefix ++ "workitems/1" ++ relations_suffix;
const relations_2 = az_prefix ++ "workitems/2" ++ relations_suffix;
const item_1 =
    \\{"id":1,"fields":{"System.Title":"Workbench","System.Description":"Owned by team one","System.State":"Active","System.WorkItemType":"Task","System.ChangedDate":"2026-04-01T10:00:00Z"}}
;
const item_2 =
    \\{"id":2,"fields":{"System.Title":"Nebula engine","System.Description":"Repairs documentation\n```\n<img src=x>","System.State":"New","System.WorkItemType":"Bug","System.AssignedTo":{"displayName":"Ada"},"System.AreaPath":"Jarvinn\\Backend","System.Tags":"bug; api","Microsoft.VSTS.Common.Priority":2,"System.ChangedDate":"2026-04-02T12:00:00Z"}}
;
const item_2_updated =
    \\{"id":2,"fields":{"System.Title":"Pulsar engine","System.Description":"Repairs documentation\n```\n<img src=x>","System.State":"Active","System.WorkItemType":"Bug","System.AssignedTo":{"displayName":"Ada"},"System.AreaPath":"Jarvinn\\Backend","System.Tags":"bug; api","Microsoft.VSTS.Common.Priority":0,"System.ChangedDate":"2026-04-03T12:00:00.123456789Z"}}
;
const item_2_fault =
    \\{"id":2,"fields":{"System.Title":"Supernova engine","System.State":"Closed","System.WorkItemType":"Bug","System.ChangedDate":"2026-04-04T12:00:00Z"}}
;
const rev_1_ticket_2 =
    \\{"rev":1,"revisedBy":{"displayName":"Ada"},"fields":{"System.ChangedDate":{"newValue":"2026-04-02T12:00:00Z"},"System.CreatedDate":{"newValue":"2026-04-02T12:00:00Z"},"System.Title":{"newValue":"Nebula engine"},"System.State":{"newValue":"New"},"Priority":{"newValue":2},"Transient":{"newValue":"initial"}}}
;
const rev_2_ticket_2 =
    \\{"rev":2,"revisedBy":{"displayName":"Lin"},"fields":{"System.ChangedDate":{"newValue":"2026-04-03T12:00:00.123456789Z"},"System.Title":{"oldValue":"Nebula engine","newValue":"Pulsar engine"},"System.State":{"oldValue":"New","newValue":"Active"},"Priority":{"oldValue":2,"newValue":0},"Transient":{"oldValue":"initial"},"Nullable":{"oldValue":null,"newValue":false},"Complex":{"newValue":{"items":["",0,null]}}}}
;
const rev_2_repeated =
    \\{"rev":2,"revisedDate":"2026-04-03T12:00:00.123456789Z","fields":{}}
;
const links_for_2 =
    \\{"id":2,"relations":[{"rel":"Parent","url":"https://dev.azure.com/ci/_apis/wit/workItems/1"},{"rel":"Related","url":"https://dev.azure.com/ci/Jarvinn/_apis/wit/workItems/99"},{"rel":"CrossOrg","url":"https://dev.azure.com/other/_apis/wit/workItems/1"},{"rel":"Hyperlink","url":"https://example.test/guide"}]}
;
const initial_calls = [_]MockTransport.Call{
    wiql,
    .{ .endpoint = hydration, .body = "{\"value\":[" ++ item_1 ++ "," ++ item_2 ++ "]}" },
    .{ .endpoint = comments_1, .body = "{\"comments\":[{\"id\":52,\"text\":\"Comment owned by one\"}]}" },
    .{ .endpoint = history_1, .body = "{\"value\":[]}" },
    .{ .endpoint = relations_1, .body = "{\"id\":1}" },
    .{ .endpoint = comments_2, .body = "{\"comments\":[{\"id\":52,\"text\":\"Comment owned by two\"},{\"id\":53,\"text\":\"To remove\"}]}" },
    .{ .endpoint = history_2, .body = "{\"value\":[" ++ rev_1_ticket_2 ++ "]}" },
    .{ .endpoint = relations_2, .body = links_for_2 },
};
const incremental_calls = [_]MockTransport.Call{
    wiql,
    .{ .endpoint = hydration, .body = "{\"value\":[" ++ item_1 ++ "," ++ item_2_updated ++ "]}" },
    .{ .endpoint = comments_2, .body = "{\"comments\":[{\"id\":52,\"text\":\"Edited by Lin\",\"createdBy\":{\"displayName\":\"Lin\"}}]}" },
    .{ .endpoint = history_2, .body = "{\"value\":[" ++ rev_1_ticket_2 ++ "," ++ rev_2_ticket_2 ++ "," ++ rev_2_repeated ++ "]}" },
    .{ .endpoint = relations_2, .body = links_for_2 },
};

fn assertContains(haystack: []const u8, needle: []const u8) !void {
    if (std.mem.find(u8, haystack, needle) != null) return;
    std.debug.print("missing {s} in {s}\n", .{ needle, haystack });
    return error.TestUnexpectedResult;
}

test "initial and incremental publication share persistence, exact comment ownership, FTS and scoped queries" {
    var db = try sqlite.Db.openMemory();
    defer db.close();
    try db.initSchema(); // installation upgrades the pre-ticket core schema
    var mock: MockTransport = .{ .calls = &initial_calls };
    const client = mock.azure();
    const ns = try providerNamespace(ta, client);
    defer ta.free(ns.scope);
    try testing.expectEqualStrings("[\"https://dev.azure.com/ci\",\"Jarvinn\"]", ns.scope);
    try testing.expectEqual(SyncResult{ .full = true, .listed = 2, .synced = 2, .skipped = 0 }, try syncTickets(ta, &db, client, .{}));
    try mock.done();
    var before = try searchTickets(ta, &db, ns, "nebula", .{});
    defer before.deinit();
    try testing.expectEqual(@as(usize, 1), before.value.len);
    try testing.expectEqualStrings("2", before.value[0].id);

    mock = .{ .calls = &incremental_calls };
    try testing.expectEqual(SyncResult{ .full = false, .listed = 2, .synced = 1, .skipped = 1 }, try syncTickets(ta, &db, client, .{}));
    try mock.done();

    var older = try searchTickets(ta, &db, ns, "nebula", .{});
    defer older.deinit();
    try testing.expectEqual(@as(usize, 0), older.value.len);
    var current = try searchTickets(ta, &db, ns, "puls* AND documentation", .{});
    defer current.deinit();
    try testing.expectEqual(@as(usize, 1), current.value.len);
    try testing.expectEqualStrings("Pulsar engine", current.value[0].title);
    try testing.expectEqualStrings("Nebula engine", before.value[0].title); // owned query snapshot

    var list = try listTickets(ta, &db, ns, .{ .state = "ACTIVE", .assignee = "ada", .kind = "bug", .area_path = "Backend", .limit = 1 });
    defer list.deinit();
    try testing.expectEqual(@as(usize, 1), list.value.len);
    try testing.expectEqual(@as(?u32, 0), list.value[0].priority);
    try testing.expectEqualSlices(u8, "api", list.value[0].tags[1]);
    var no_rows = try listTickets(ta, &db, ns, .{ .limit = 0 });
    defer no_rows.deinit();
    try testing.expectEqual(@as(usize, 0), no_rows.value.len);
    var stats = try getStats(ta, &db, ns);
    defer stats.deinit();
    try testing.expect(stats.value.publication_complete);
    try testing.expectEqual(@as(i64, 2), stats.value.tickets);
    try testing.expectEqual(@as(i64, 2), stats.value.comments);
    try testing.expectEqual(@as(i64, 3), stats.value.revisions);
    try testing.expectEqual(@as(i64, 4), stats.value.relations);
    try testing.expectEqualStrings("2026-04-03T12:00:00.123456789Z", stats.value.checkpoint.?);
    try testing.expectError(error.TicketNotFound, getTicketInfo(ta, &db, ns, "99"));
    var one = try getTicketInfo(ta, &db, ns, "1");
    defer one.deinit();
    try testing.expectEqualStrings("Comment owned by one", one.value.comments[0].body);
    var two = try getTicketInfo(ta, &db, ns, "2");
    defer two.deinit();
    try testing.expect(two.value.publication_complete);
    try testing.expect(two.value.history_supported);
    try testing.expectEqual(@as(usize, 1), two.value.comments.len);
    try testing.expectEqualStrings("Edited by Lin", two.value.comments[0].body);
    try testing.expectEqualStrings("2026-04-02T12:00:00Z", two.value.ticket.created_at.?);
    try testing.expectEqual(@as(u32, 3), two.value.recent_history[0].position);
    try testing.expectEqual(two.value.recent_history[0].rev, two.value.recent_history[1].rev);

    const text = try formatTicketInfoText(ta, two.value);
    defer ta.free(text);
    try assertContains(text, "Publication: complete");
    try assertContains(text, "Priority: 0");
    try assertContains(text, "Nullable: null -> false");
    const list_text = try formatTicketsText(ta, list.value);
    defer ta.free(list_text);
    try assertContains(list_text, "#2 Pulsar engine");
    const stats_text = try formatStatsText(ta, stats.value);
    defer ta.free(stats_text);
    try assertContains(stats_text, "Revisions: 3");
    const sync_text = try formatSyncText(ta, .{ .full = false, .listed = 2, .synced = 1, .skipped = 1 });
    defer ta.free(sync_text);
    try assertContains(sync_text, "Incremental sync complete");
}

test "failed refresh rolls back work, comment, history, relation and FTS changes but durably marks incomplete" {
    var db = try sqlite.Db.openMemory();
    defer db.close();
    var mock: MockTransport = .{ .calls = &initial_calls };
    const client = mock.azure();
    const ns = try providerNamespace(ta, client);
    defer ta.free(ns.scope);
    _ = try syncTickets(ta, &db, client, .{});
    try mock.done();

    const fail_calls = [_]MockTransport.Call{
        .{ .endpoint = wiql.endpoint, .body = "{\"workItems\":[{\"id\":2},{\"id\":1}]}", .method = .POST },
        .{ .endpoint = az_prefix ++ "workitems?ids=2,1&errorPolicy=Fail&api-version=7.1", .body = "{\"value\":[" ++ item_2_fault ++ "," ++ item_1 ++ "]}" },
        .{ .endpoint = comments_2, .body = "{\"comments\":[{\"id\":52,\"text\":\"Do not publish\"}]}" },
        .{ .endpoint = history_2, .body = "{\"value\":[]}" },
        .{ .endpoint = relations_2, .body = "{\"id\":2}" },
        .{ .endpoint = comments_1, .body = "{}", .status = .service_unavailable },
    };
    mock = .{ .calls = &fail_calls };
    var diagnostic: ?net.RequestDiagnostic = null;
    try testing.expectError(error.ProviderFailure, syncTickets(ta, &db, client, .{ .full = true, .diagnostic = &diagnostic }));
    try mock.done();
    try testing.expectEqual(std.http.Status.service_unavailable, diagnostic.?.http_status.?);
    var stats = try getStats(ta, &db, ns);
    defer stats.deinit();
    try testing.expect(!stats.value.publication_complete);
    try testing.expectEqualStrings("2026-04-02T12:00:00Z", stats.value.checkpoint.?);
    try testing.expectEqual(@as(i64, 3), stats.value.comments);
    try testing.expectEqual(@as(i64, 1), stats.value.revisions);
    try testing.expectEqual(@as(i64, 4), stats.value.relations);
    var info = try getTicketInfo(ta, &db, ns, "2");
    defer info.deinit();
    try testing.expect(!info.value.publication_complete);
    try testing.expectEqualStrings("Nebula engine", info.value.ticket.title);
    try testing.expectEqualStrings("Comment owned by two", info.value.comments[0].body);
    var old = try searchTickets(ta, &db, ns, "nebula", .{});
    defer old.deinit();
    try testing.expectEqual(@as(usize, 1), old.value.len);
    var failed = try searchTickets(ta, &db, ns, "supernova", .{});
    defer failed.deinit();
    try testing.expectEqual(@as(usize, 0), failed.value.len);

    mock = .{ .calls = &incremental_calls };
    try testing.expect(!(try syncTickets(ta, &db, client, .{})).full);
    try mock.done();
    var recovered = try getStats(ta, &db, ns);
    defer recovered.deinit();
    try testing.expect(recovered.value.publication_complete);
}

test "as-of history preserves typed values and excludes future data at nanosecond precision" {
    var db = try sqlite.Db.openMemory();
    defer db.close();
    var mock: MockTransport = .{ .calls = &initial_calls };
    const client = mock.azure();
    const ns = try providerNamespace(ta, client);
    defer ta.free(ns.scope);
    _ = try syncTickets(ta, &db, client, .{});
    try mock.done();
    mock = .{ .calls = &incremental_calls };
    _ = try syncTickets(ta, &db, client, .{});
    try mock.done();

    var older = try getTicketHistory(ta, &db, ns, "2", "2026-04-03T14:00:00.123456788+02:00");
    defer older.deinit();
    try testing.expectEqual(.reconstructed, older.value.snapshot.?.status);
    try testing.expectEqual(@as(usize, 1), older.value.revisions.len);
    try testing.expectEqualStrings("Nebula engine", older.value.snapshot.?.fields.object.get("System.Title").?.string);
    try testing.expectEqual(@as(i64, 2), older.value.snapshot.?.fields.object.get("Priority").?.integer);
    var inclusive = try getTicketHistory(ta, &db, ns, "2", "2026-04-03T12:00:00.123456789Z");
    defer inclusive.deinit();
    try testing.expectEqual(.reconstructed, inclusive.value.snapshot.?.status);
    try testing.expectEqual(@as(usize, 3), inclusive.value.revisions.len);
    try testing.expectEqual(@as(u32, 3), inclusive.value.revisions[0].position);
    const fields = inclusive.value.snapshot.?.fields.object;
    try testing.expectEqual(.null, fields.get("Transient").?);
    try testing.expectEqual(@as(i64, 0), fields.get("Priority").?.integer);
    try testing.expectEqual(false, fields.get("Nullable").?.bool);
    const json = try formatJson(ta, inclusive.value);
    defer ta.free(json);
    try assertContains(json, "\"field\":\"Transient\",\"old_value\":\"initial\"}");
    try assertContains(json, "\"field\":\"Nullable\",\"old_value\":null,\"new_value\":false");
    try assertContains(json, "\"items\":[\"\",0,null]");
    const text = try formatHistoryText(ta, inclusive.value);
    defer ta.free(text);
    try assertContains(text, "Snapshot: reconstructed");

    var unborn = try getTicketHistory(ta, &db, ns, "2", "2026-04-01");
    defer unborn.deinit();
    try testing.expectEqual(.not_yet_created, unborn.value.snapshot.?.status);
    try testing.expectEqual(@as(usize, 0), unborn.value.revisions.len);
    var full_day = try getTicketHistory(ta, &db, ns, "2", "2026-04-02");
    defer full_day.deinit();
    try testing.expectEqual(@as(usize, 1), full_day.value.revisions.len);
    try testing.expectError(error.InvalidTimestamp, getTicketHistory(ta, &db, ns, "2", "2026-02-29"));
    try testing.expectError(error.InvalidTimestamp, getTicketHistory(ta, &db, ns, "2", "2026-04-02T12:00:00."));
    var no_history = try getTicketHistory(ta, &db, ns, "1", "2026-04-02");
    defer no_history.deinit();
    try testing.expectEqual(.incomplete, no_history.value.snapshot.?.status);
}

test "relation provenance is scoped, incoming links resolve, and Markdown exports locally stored detail safely" {
    var db = try sqlite.Db.openMemory();
    defer db.close();
    var mock: MockTransport = .{ .calls = &initial_calls };
    const client = mock.azure();
    const ns = try providerNamespace(ta, client);
    defer ta.free(ns.scope);
    _ = try syncTickets(ta, &db, client, .{});
    try mock.done();
    try db.exec("INSERT INTO tickets (provider,scope,external_id,title) VALUES ('azdo','other-scope','99','Nebula elsewhere')");
    var relations = try getRelatedTickets(ta, &db, ns, "2");
    defer relations.deinit();
    try testing.expectEqual(@as(usize, 4), relations.value.len);
    try testing.expectEqualStrings("CrossOrg", relations.value[0].kind);
    try testing.expectEqualStrings("1", relations.value[0].target_id);
    try testing.expectEqual(.unresolved, relations.value[0].provenance);
    try testing.expectEqual(.not_proven_local, relations.value[0].evidence);
    try testing.expect(relations.value[0].target_title == null);
    try testing.expectEqual(.resolved_local, relations.value[2].provenance);
    try testing.expectEqualStrings("Workbench", relations.value[2].target_title.?);
    try testing.expectEqual(.not_in_cache, relations.value[3].evidence);
    var incoming = try getRelatedTickets(ta, &db, ns, "1");
    defer incoming.deinit();
    try testing.expectEqual(@as(usize, 1), incoming.value.len);
    try testing.expectEqual(.incoming, incoming.value[0].direction);
    try testing.expectEqualStrings("2", incoming.value[0].target_id);
    const relation_text = try formatRelatedText(ta, relations.value);
    defer ta.free(relation_text);
    try assertContains(relation_text, "unresolved: not_proven_local");
    var matches = try searchTickets(ta, &db, ns, "nebula", .{});
    defer matches.deinit();
    try testing.expectEqual(@as(usize, 1), matches.value.len);

    const markdown = try exportMarkdown(ta, &db, ns, .{ .kind = "Bug" });
    defer ta.free(markdown);
    try assertContains(markdown, "# Tickets\n\nPublication: complete");
    try assertContains(markdown, "## #2 Nebula engine");
    try assertContains(markdown, "````text\nRepairs documentation\n```\n<img src=x>\n````");
    try assertContains(markdown, "Comment owned by two");
    try assertContains(markdown, "(resolved_local: cached_ticket)");
    try testing.expect(std.mem.find(u8, markdown, "## #1 Workbench") == null);
}

test "pagination cannot publish a truncated initial sync, or unsupported history as reconstructed" {
    var db = try sqlite.Db.openMemory();
    defer db.close();
    const github = "https://api.github.com/repos/example/tickets/issues";
    const list_url = github ++ "?state=all&per_page=1&page=1";
    const issue = "{\"number\":2,\"title\":\"GitHub issue\",\"updated_at\":\"2026-04-02T12:00:00Z\"}";
    const partial = [_]MockTransport.Call{.{ .endpoint = list_url, .body = "[" ++ issue ++ "]" }};
    var mock: MockTransport = .{ .calls = &partial };
    const client: providers.Provider = .{
        .http_client = .{ .kind = .github, .configured_origin = "https://api.github.com", .transport = mock.transport() },
        .scope = .{ .github = .{ .owner = "example", .repository = "tickets" } },
    };
    const ns = try providerNamespace(ta, client);
    defer ta.free(ns.scope);
    try testing.expectError(error.TruncatedWorkItems, syncTickets(ta, &db, client, .{ .pages = .{ .page_size = 1, .max_pages = 1 } }));
    try mock.done();
    var incomplete = try getStats(ta, &db, ns);
    defer incomplete.deinit();
    try testing.expect(!incomplete.value.publication_complete);
    try testing.expectEqual(@as(i64, 0), incomplete.value.tickets);
    try testing.expectEqual(@as(?[]const u8, null), incomplete.value.checkpoint);

    const comment_partial = [_]MockTransport.Call{
        .{ .endpoint = github ++ "?state=all&per_page=100&page=1", .body = "[" ++ issue ++ "]" },
        .{ .endpoint = github ++ "/2/comments?per_page=1&page=1", .body = "[{\"id\":8,\"body\":\"First of many\"}]" },
    };
    mock = .{ .calls = &comment_partial };
    try testing.expectError(error.TruncatedComments, syncTickets(ta, &db, client, .{ .detail_pages = .{ .page_size = 1, .max_pages = 1 } }));
    try mock.done();
    try testing.expectError(error.TicketNotFound, getTicketInfo(ta, &db, ns, "2"));

    const complete = [_]MockTransport.Call{
        comment_partial[0],
        .{ .endpoint = github ++ "/2/comments?per_page=100&page=1", .body = "[]" },
    };
    mock = .{ .calls = &complete };
    try testing.expect((try syncTickets(ta, &db, client, .{})).full);
    try mock.done();
    var history = try getTicketHistory(ta, &db, ns, "2", "2026-04-03");
    defer history.deinit();
    try testing.expect(history.value.publication_complete);
    try testing.expect(!history.value.history_supported);
    try testing.expectEqual(.unsupported, history.value.snapshot.?.status);
}

test "legacy rows migrate without asserting relation or publication evidence, and revision gaps remain visible" {
    var db = try sqlite.Db.openMemory();
    defer db.close();
    try db.initSchema();
    try db.exec(
        \\INSERT INTO tickets(id,provider,scope,external_id,title) VALUES (10,'azdo','legacy','42','Legacy fixture');
        \\INSERT INTO ticket_links(ticket_id,kind,target) VALUES (10,'Relates','99');
        \\INSERT INTO ticket_revisions(ticket_id,revision,changed_at,payload) VALUES
        \\ (10,1,'2026-04-02T03:04:05Z','{"System.Title":{"newValue":"Initial"}}'),
        \\ (10,3,'2026-04-03T03:04:05Z','{"System.Title":{"newValue":"After gap"}}');
        \\INSERT INTO sync_state(provider,scope,cursor) VALUES ('azdo','legacy','2026-04-03T03:04:05Z');
    );
    const ns: Namespace = .{ .provider = .azdo, .scope = "legacy" };
    var info = try getTicketInfo(ta, &db, ns, "42");
    defer info.deinit();
    try testing.expect(!info.value.publication_complete);
    try testing.expectEqual(.unresolved, info.value.relations[0].provenance);
    try testing.expectEqual(.legacy, info.value.relations[0].evidence);
    try testing.expectEqual(@as(u32, 3), info.value.recent_history[0].rev);
    var history = try getTicketHistory(ta, &db, ns, "42", "2026-04-04");
    defer history.deinit();
    try testing.expectEqual(.incomplete, history.value.snapshot.?.status);
    try testing.expectEqualStrings("Initial", history.value.snapshot.?.fields.object.get("System.Title").?.string);
    try testing.expectEqual(@as(usize, 2), history.value.revisions.len);
    try testing.expectEqual(@as(u32, 3), history.value.revisions[0].rev);
}

test "scope keys normalize authority and reject URL userinfo" {
    var mock: MockTransport = .{ .calls = &.{} };
    var client = mock.azure();
    const expected = try providerNamespace(ta, client);
    defer ta.free(expected.scope);
    client.http_client.configured_origin = "HTTPS://Dev.Azure.COM:443/ci/";
    client.scope.azdo.repository = "another-repository";
    const normalized = try providerNamespace(ta, client);
    defer ta.free(normalized.scope);
    try testing.expectEqualStrings(expected.scope, normalized.scope);
    client.http_client.configured_origin = "https://someone:password@dev.azure.com/ci";
    try testing.expectError(error.InvalidScope, providerNamespace(ta, client));
    try mock.done();
}
