//! Azure DevOps CI investigation. Timeline indices identify particular records,
//! not a display name or a silently chosen latest attempt. Network results own
//! their data; pure comparison/silence reports borrow their input timelines.
const std = @import("std");
const providers = @import("providers.zig");
const net = @import("net");
const cred = @import("cred.zig");
const Allocator = std.mem.Allocator;
const Json = std.json.Value;
const Method = std.http.Method;
const assert = std.debug.assert;
const api_version = "7.1";
const timeline_byte_limit = 32 * 1024 * 1024;
const timeline_record_limit = 100_000;
const timeline_nested_limit = 250_000;

pub const Timestamp = struct {
    raw: []const u8 = "",
    epoch_ns: ?i64 = null,
};

pub const RecordKind = enum { stage, phase, job, task, checkpoint, other };
pub const State = enum { absent, pending, in_progress, completed, unrecognized };
pub const StepResult = enum { absent, none, succeeded, succeeded_with_issues, failed, canceled, skipped, abandoned, unrecognized };
pub const TimelineOrigin = enum { primary, previous_attempt, detail };
pub const Completeness = enum { complete, partial };

pub const IssueData = struct { key: []const u8, value: []const u8 };

pub const Issue = struct {
    issue_type: []const u8,
    category: []const u8,
    message: []const u8,
    log_line: ?u64,
    source_path: []const u8,
    source_line: ?u64,
    source_column: ?u64,
    data: []const IssueData,
};

pub const PreviousAttempt = struct {
    attempt: ?u32,
    timeline_id: []const u8,
    record_id: []const u8,
};

pub const TimelineRecord = struct {
    source_index: usize,
    timeline_id: []const u8,
    id: []const u8,
    parent_id: []const u8,
    record_type: []const u8,
    kind: RecordKind,
    name: []const u8,
    identifier: []const u8,
    ref_name: []const u8,
    task_id: []const u8,
    task_name: []const u8,
    task_version: []const u8,
    order: ?u32,
    attempt: ?u32,
    previous_attempts: []const PreviousAttempt,
    state: []const u8,
    result: []const u8,
    started_at: Timestamp,
    finished_at: Timestamp,
    log_id: ?u64,
    issues: []const Issue,
    details_timeline_id: ?[]const u8,
    /// A null job indicates no provable owner (missing/ambiguous/cyclic parent).
    job_record: ?usize = null,
    job_depth: usize = 0,

    pub fn isStep(self: TimelineRecord) bool {
        return switch (self.kind) {
            .stage, .phase, .job => false,
            else => true,
        };
    }

    pub fn durationNs(self: TimelineRecord) ?i64 {
        if (self.resultKind() == .skipped) return null;
        return positiveDelta(self.started_at.epoch_ns orelse return null, self.finished_at.epoch_ns orelse return null);
    }

    pub fn stateKind(self: TimelineRecord) State {
        return classify(State, self.state, &.{
            .{ "pending", .pending }, .{ "inProgress", .in_progress }, .{ "completed", .completed },
        });
    }

    pub fn resultKind(self: TimelineRecord) StepResult {
        return classify(StepResult, self.result, &.{
            .{ "none", .none },       .{ "succeeded", .succeeded }, .{ "succeededWithIssues", .succeeded_with_issues },
            .{ "failed", .failed },   .{ "canceled", .canceled },   .{ "cancelled", .canceled },
            .{ "skipped", .skipped }, .{ "abandoned", .abandoned },
        });
    }
};

pub const TimelineSource = struct {
    timeline_id: []const u8,
    origin: TimelineOrigin,
    referenced_by: ?usize,
    record_begin: usize,
    record_count: usize,
};

pub const HistoryGap = struct {
    origin: TimelineOrigin,
    referenced_by: usize,
    timeline_id: []const u8,
    record_id: []const u8 = "",
    attempt: ?u32 = null,
    reason: enum { not_loaded, invalid_reference, request_limit, byte_limit, record_limit, parse_limit, request_failed, malformed_response, record_missing },
    diagnostic: ?net.RequestDiagnostic = null,
};

pub const Timeline = struct {
    /// Set for network results; pass a build ID explicitly when fetching logs
    /// for a standalone timeline. A known build ID cannot be overridden.
    build_id: ?u64 = null,
    /// A snapshot with a known build ID is also pinned to its API scope.
    build_scope: ?BuildScope = null,
    records: []const TimelineRecord,
    sources: []const TimelineSource,
    gaps: []const HistoryGap,
    completeness: Completeness,
};

pub const TimelineParseError = Allocator.Error || error{ MalformedResponse, LimitExceeded };
const ParseError = TimelineParseError;

pub fn Owned(comptime T: type) type {
    return struct {
        arena: std.heap.ArenaAllocator,
        value: T,

        pub fn deinit(self: @This()) void {
            var arena = self.arena;
            arena.deinit();
        }
    };
}

/// Parses one document without collapsing duplicate record IDs or old attempts.
/// References not satisfied by this document become explicit history gaps.
pub fn parseAzdoTimeline(allocator: Allocator, body: []const u8) ParseError!Owned(Timeline) {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    var builder: TimelineBuilder = .{ .out = arena.allocator(), .scratch = allocator };
    defer builder.deinit();
    try builder.addDocument(body, "", .primary, null);
    builder.loadHistory(null, "", 0, body.len) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => unreachable, // No transport or request construction in standalone parsing.
    };
    const timeline = try builder.finish(null, null);
    return .{ .arena = arena, .value = timeline };
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn sameId(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(a, b);
}

fn classify(comptime E: type, raw: []const u8, values: []const struct { []const u8, E }) E {
    for (values) |entry| if (std.ascii.eqlIgnoreCase(raw, entry[0])) return entry[1];
    return if (raw.len == 0) .absent else .unrecognized;
}

fn classifyKind(raw: []const u8) RecordKind {
    inline for (@typeInfo(RecordKind).@"enum".field_names) |name| {
        if (std.ascii.eqlIgnoreCase(raw, name)) return @field(RecordKind, name);
    }
    return .other;
}

fn field(v: Json, name: []const u8) Json {
    return if (v == .object) v.object.get(name) orelse .null else .null;
}

fn items(v: Json) ParseError![]const Json {
    return if (v == .array) v.array.items else error.MalformedResponse;
}

fn optItems(v: Json) ParseError![]const Json {
    return if (v == .null) &.{} else items(v);
}

fn text(v: Json) ParseError![]const u8 {
    return switch (v) {
        .null => "",
        .string => if (std.unicode.utf8ValidateSlice(v.string)) v.string else error.MalformedResponse,
        else => error.MalformedResponse,
    };
}

fn copyText(out: Allocator, v: Json, name: []const u8) ParseError![]const u8 {
    const value = try text(field(v, name));
    return if (value.len == 0) "" else out.dupe(u8, value);
}

fn number(comptime T: type, v: Json) ParseError!?T {
    return switch (v) {
        .null => null,
        .integer => std.math.cast(T, v.integer) orelse error.MalformedResponse,
        .number_string, .string => |s| blk: {
            if (s.len == 0) return error.MalformedResponse;
            for (s) |c| if (!std.ascii.isDigit(c)) return error.MalformedResponse;
            break :blk std.fmt.parseInt(T, s, 10) catch return error.MalformedResponse;
        },
        else => error.MalformedResponse,
    };
}

fn positiveNumber(comptime T: type, v: Json) ParseError!?T {
    const value = (try number(T, v)) orelse return null;
    return if (value > 0) value else error.MalformedResponse;
}

fn objectOrNull(v: Json) ParseError!Json {
    return if (v == .object or v == .null) v else error.MalformedResponse;
}

fn parseJson(allocator: Allocator, body: []const u8) ParseError!std.json.Parsed(Json) {
    return std.json.parseFromSlice(Json, allocator, body, .{}) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.MalformedResponse,
    };
}

fn countDigits(bytes: []const u8) usize {
    for (bytes, 0..) |byte, i| if (!std.ascii.isDigit(byte)) return i;
    return bytes.len;
}

fn digits(bytes: []const u8) ?i64 {
    if (countDigits(bytes) != bytes.len) return null;
    return std.fmt.parseInt(i64, bytes, 10) catch null;
}

/// RFC3339 with nanosecond precision (Azure typically emits seven digits).
/// An unsupported/invalid time is unknown; the provider text is retained.
fn epochNs(raw: []const u8) ?i64 {
    if (raw.len < 20 or raw[4] != '-' or raw[7] != '-' or (raw[10] != 'T' and raw[10] != 't') or raw[13] != ':' or raw[16] != ':') return null;
    const year = digits(raw[0..4]) orelse return null;
    const month = digits(raw[5..7]) orelse return null;
    const day = digits(raw[8..10]) orelse return null;
    const hour = digits(raw[11..13]) orelse return null;
    const minute = digits(raw[14..16]) orelse return null;
    const second = digits(raw[17..19]) orelse return null;
    if (year == 0 or month < 1 or month > 12 or day < 1 or hour > 23 or minute > 59 or second > 59) return null;
    const epoch = std.time.epoch;
    const y: epoch.Year = @intCast(year);
    if (day > epoch.getDaysInMonth(y, @fromBackingInt(@intCast(month)))) return null;
    var rest = raw[19..];
    var fraction: i64 = 0;
    if (rest[0] == '.') {
        rest = rest[1..];
        const len = countDigits(rest);
        if (len == 0 or len > 9) return null;
        fraction = digits(rest[0..len]) orelse unreachable;
        for (len..9) |_| fraction *= 10;
        rest = rest[len..];
    }
    var offset_seconds: i64 = 0;
    if (rest.len == 6 and (rest[0] == '+' or rest[0] == '-') and rest[3] == ':') {
        const zone_hour = digits(rest[1..3]) orelse return null;
        const zone_minute = digits(rest[4..6]) orelse return null;
        if (zone_hour > 23 or zone_minute > 59) return null;
        offset_seconds = (if (rest[0] == '-') @as(i64, -1) else 1) * (zone_hour * 3600 + zone_minute * 60);
    } else if (!eql(rest, "Z") and !eql(rest, "z")) return null;

    const past = year - 1;
    const leap_days = @divFloor(past, 4) - @divFloor(past, 100) + @divFloor(past, 400);
    var day_number = (year - 1970) * 365 + leap_days - (492 - 19 + 4) + day - 1;
    for (1..@intCast(month)) |m| day_number += epoch.getDaysInMonth(y, @fromBackingInt(@intCast(m)));
    const seconds = day_number * 86400 + hour * 3600 + minute * 60 + second - offset_seconds;
    return std.math.cast(i64, @as(i128, seconds) * 1_000_000_000 + fraction);
}

fn readTime(out: Allocator, v: Json, key: []const u8) ParseError!Timestamp {
    const raw = try copyText(out, v, key);
    return .{ .raw = raw, .epoch_ns = epochNs(raw) };
}

fn positiveDelta(from: i64, to: i64) ?i64 {
    return if (to < from) null else std.math.sub(i64, to, from) catch null;
}

fn issueNumber(v: Json, key: []const u8) ?u64 {
    return number(u64, field(v, key)) catch null;
}

fn consumeNested(remaining: *usize, count: usize) ParseError!void {
    if (count > remaining.*) return error.LimitExceeded;
    remaining.* -= count;
}

fn retainIssueData(out: Allocator, v: Json, remaining: *usize) ParseError![]const IssueData {
    if (v == .null) return &.{};
    assert(v == .object);
    try consumeNested(remaining, v.object.count());
    const data = try out.alloc(IssueData, v.object.count());
    for (v.object.keys(), v.object.values(), data) |key, entry, *item| {
        const value = switch (entry) {
            .string, .null => try text(entry),
            // Some providers use numeric positions in the string dictionary.
            .integer, .float, .number_string, .bool => try std.json.Stringify.valueAlloc(out, entry, .{}),
            else => return error.MalformedResponse,
        };
        item.* = .{ .key = try out.dupe(u8, key), .value = try out.dupe(u8, value) };
    }
    return data;
}

fn parseRecord(out: Allocator, row: Json, source_index: usize, timeline_id: []const u8, remaining: *usize) ParseError!TimelineRecord {
    if (row != .object) return error.MalformedResponse;
    const id = try copyText(out, row, "id");
    const kind = try copyText(out, row, "type");
    if (id.len == 0 or id.len > 128 or kind.len == 0) return error.MalformedResponse;
    const prev = try optItems(field(row, "previousAttempts"));
    try consumeNested(remaining, prev.len);
    const previous_attempts = try out.alloc(PreviousAttempt, prev.len);
    for (prev, previous_attempts) |entry, *attempt| {
        if (entry != .object) return error.MalformedResponse;
        attempt.* = .{
            .attempt = try positiveNumber(u32, field(entry, "attempt")),
            .timeline_id = try copyText(out, entry, "timelineId"),
            .record_id = try copyText(out, entry, "recordId"),
        };
    }
    const issue_rows = try optItems(field(row, "issues"));
    try consumeNested(remaining, issue_rows.len);
    const issues = try out.alloc(Issue, issue_rows.len);
    for (issue_rows, issues) |entry, *issue| {
        if (entry != .object) return error.MalformedResponse;
        const data = try objectOrNull(field(entry, "data"));
        issue.* = .{
            .issue_type = try copyText(out, entry, "type"),
            .category = try copyText(out, entry, "category"),
            .message = try copyText(out, entry, "message"),
            .log_line = issueNumber(data, "logFileLineNumber"),
            .source_path = try copyText(out, data, "sourcepath"),
            .source_line = issueNumber(data, "linenumber"),
            .source_column = issueNumber(data, "columnnumber"),
            .data = try retainIssueData(out, data, remaining),
        };
    }
    const task = try objectOrNull(field(row, "task"));
    const log = try objectOrNull(field(row, "log"));
    const details = try objectOrNull(field(row, "details"));
    return .{
        .source_index = source_index,
        .timeline_id = timeline_id,
        .id = id,
        .parent_id = try copyText(out, row, "parentId"),
        .record_type = kind,
        .kind = classifyKind(kind),
        .name = try copyText(out, row, "name"),
        .identifier = try copyText(out, row, "identifier"),
        .ref_name = try copyText(out, row, "refName"),
        .task_id = try copyText(out, task, "id"),
        .task_name = try copyText(out, task, "name"),
        .task_version = try copyText(out, task, "version"),
        .order = try number(u32, field(row, "order")),
        .attempt = try positiveNumber(u32, field(row, "attempt")),
        .previous_attempts = previous_attempts,
        .state = try copyText(out, row, "state"),
        .result = try copyText(out, row, "result"),
        .started_at = try readTime(out, row, "startTime"),
        .finished_at = try readTime(out, row, "finishTime"),
        .log_id = try positiveNumber(u64, field(log, "id")),
        .issues = issues,
        .details_timeline_id = if (details != .null) try copyText(out, details, "id") else null,
    };
}

fn safeReference(id: []const u8) bool {
    if (id.len == 0 or id.len > 128) return false;
    for (id) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
    return true;
}

const HistoryTarget = union(enum) { source: usize, gap: struct { reason: @FieldType(HistoryGap, "reason"), diagnostic: ?net.RequestDiagnostic = null } };

const TimelineBuilder = struct {
    out: Allocator,
    scratch: Allocator,
    records: std.ArrayList(TimelineRecord) = .empty,
    sources: std.ArrayList(TimelineSource) = .empty,
    gaps: std.ArrayList(HistoryGap) = .empty,
    targets: std.HashMapUnmanaged([]const u8, HistoryTarget, FoldedContext, 80) = .empty,
    nested_remaining: usize = timeline_nested_limit,

    fn deinit(b: *TimelineBuilder) void {
        b.targets.deinit(b.scratch);
    }

    fn addDocument(b: *TimelineBuilder, body: []const u8, expected_id: []const u8, origin: TimelineOrigin, referenced_by: ?usize) ParseError!void {
        if (body.len > timeline_byte_limit) return error.LimitExceeded;
        const parsed = try parseJson(b.scratch, body);
        defer parsed.deinit();
        const rows = try items(field(parsed.value, "records"));
        if (rows.len > timeline_record_limit - b.records.items.len) return error.LimitExceeded;
        const received_id = try copyText(b.out, parsed.value, "id");
        if (received_id.len > 128) return error.MalformedResponse;
        if (expected_id.len != 0 and received_id.len != 0 and !sameId(expected_id, received_id)) return error.MalformedResponse;
        const id = if (received_id.len == 0) expected_id else received_id;
        const start = b.records.items.len;
        const source = b.sources.items.len;
        try b.records.ensureUnusedCapacity(b.out, rows.len);
        errdefer b.records.shrinkRetainingCapacity(start);
        for (rows) |row| b.records.appendAssumeCapacity(try parseRecord(b.out, row, source, id, &b.nested_remaining));
        try b.sources.append(b.out, .{
            .timeline_id = id,
            .origin = origin,
            .referenced_by = referenced_by,
            .record_begin = start,
            .record_count = rows.len,
        });
        if (id.len != 0) try b.targets.put(b.scratch, id, .{ .source = source });
        assert(b.records.items.len == start + rows.len);
    }

    fn loadHistory(b: *TimelineBuilder, session: ?*Session, base: []const u8, request_limit: usize, primary_bytes: usize) Err!void {
        var budget: HistoryBudget = .{ .requests = request_limit, .bytes = timeline_byte_limit - primary_bytes };
        var index: usize = 0;
        while (index < b.records.items.len) : (index += 1) {
            // Copy the row: resolving a reference may grow the record array.
            const row = b.records.items[index];
            for (row.previous_attempts) |ref| try b.resolveReference(session, base, &budget, .{
                .origin = .previous_attempt,
                .referenced_by = index,
                .timeline_id = ref.timeline_id,
                .record_id = ref.record_id,
                .attempt = ref.attempt,
                .reason = .not_loaded,
            });
            if (row.details_timeline_id) |id| try b.resolveReference(session, base, &budget, .{
                .origin = .detail,
                .referenced_by = index,
                .timeline_id = id,
                .reason = .not_loaded,
            });
        }
        assert(index == b.records.items.len);
    }

    const HistoryBudget = struct { requests: usize, bytes: usize };

    fn resolveReference(b: *TimelineBuilder, session: ?*Session, base: []const u8, budget: *HistoryBudget, ref: HistoryGap) Err!void {
        var gap = ref;
        if (!safeReference(ref.timeline_id) or (ref.origin == .previous_attempt and ref.record_id.len == 0)) {
            gap.reason = .invalid_reference;
        } else {
            const id = ref.timeline_id;
            const target = b.targets.get(id) orelse try b.loadTarget(session, base, budget, ref);
            switch (target) {
                .source => |source| {
                    if (ref.record_id.len == 0) return;
                    // Verified later against a record index built once for all sources.
                    gap.reason = .record_missing;
                    assert(source < b.sources.items.len);
                },
                .gap => |failed| {
                    gap.reason = failed.reason;
                    gap.diagnostic = failed.diagnostic;
                },
            }
        }
        try b.gaps.append(b.out, gap);
    }

    fn loadTarget(b: *TimelineBuilder, session: ?*Session, base: []const u8, budget: *HistoryBudget, ref: HistoryGap) Err!HistoryTarget {
        const target = try b.fetchTarget(session, base, budget, ref);
        try b.targets.put(b.scratch, ref.timeline_id, target);
        return target;
    }

    fn fetchTarget(b: *TimelineBuilder, session: ?*Session, base: []const u8, budget: *HistoryBudget, ref: HistoryGap) Err!HistoryTarget {
        const s = session orelse return .{ .gap = .{ .reason = .not_loaded } };
        if (budget.requests == 0) return .{ .gap = .{ .reason = .request_limit } };
        if (budget.bytes == 0) return .{ .gap = .{ .reason = .byte_limit } };
        if (b.records.items.len == timeline_record_limit) return .{ .gap = .{ .reason = .record_limit } };
        budget.requests -= 1;
        const url = try s.fmt("{s}/timeline/{s}?api-version=" ++ api_version, .{ base, ref.timeline_id });
        const allowance = @min(s.client.http_client.max_body_bytes, budget.bytes);
        var response = s.request(.GET, .read, url, null, allowance) catch |err| switch (err) {
            error.OutOfMemory => return err,
            error.RequestFailed => {
                if (s.diagnostic.effect == .unknown) budget.bytes -= allowance;
                return .{ .gap = .{ .reason = .request_failed, .diagnostic = s.diagnostic } };
            },
            else => unreachable,
        };
        defer response.deinit(s.gpa);
        budget.bytes -= response.body.len;
        const index = b.sources.items.len;
        b.addDocument(response.body, ref.timeline_id, ref.origin, ref.referenced_by) catch |err| {
            if (err == error.OutOfMemory) return err;
            return .{ .gap = .{
                .reason = if (err == error.LimitExceeded) .parse_limit else .malformed_response,
                .diagnostic = withCategory(s.diagnostic, if (err == error.LimitExceeded) .body_too_large else .response_body),
            } };
        };
        assert(b.sources.items.len == index + 1);
        return .{ .source = index };
    }

    fn finish(b: *TimelineBuilder, build_id: ?u64, scope: ?BuildScope) Allocator.Error!Timeline {
        var ids: RecordIndex = .empty;
        defer ids.deinit(b.scratch);
        const verify_attempts = for (b.gaps.items) |gap| {
            if (gap.reason == .record_missing and gap.attempt != null) break true;
        } else false;
        const links = try b.scratch.alloc(?usize, b.records.items.len);
        defer b.scratch.free(links);
        for (b.records.items, links, 0..) |row, *previous, i| {
            var key: RecordKey = .{ .source = row.source_index, .id = row.id };
            const entry = try ids.getOrPut(b.scratch, key);
            previous.* = if (entry.found_existing) entry.value_ptr.* else null;
            entry.value_ptr.* = i;
            if (verify_attempts) {
                key.attempt_key = attemptKey(row.attempt);
                try ids.put(b.scratch, key, i);
            }
        }
        var retained: usize = 0;
        for (b.gaps.items) |gap| {
            if (gap.reason == .record_missing) {
                const target = b.targets.get(gap.timeline_id).?;
                var key: RecordKey = .{ .source = target.source, .id = gap.record_id };
                if (gap.attempt) |n| key.attempt_key = attemptKey(n);
                if (ids.contains(key)) continue;
                if (gap.attempt != null) {
                    // A provider can omit the attempt number on the target;
                    // the referenced ID is still evidence for that record.
                    key.attempt_key = attemptKey(null);
                    if (ids.contains(key)) continue;
                }
            }
            b.gaps.items[retained] = gap;
            retained += 1;
        }
        b.gaps.shrinkRetainingCapacity(retained);
        try linkJobs(b.scratch, b.records.items, ids, links);
        return .{
            .build_id = build_id,
            .build_scope = scope,
            .records = try b.records.toOwnedSlice(b.out),
            .sources = try b.sources.toOwnedSlice(b.out),
            .gaps = try b.gaps.toOwnedSlice(b.out),
            .completeness = if (retained == 0) .complete else .partial,
        };
    }
};

fn hashFolded(h: *std.hash.Wyhash, bytes: []const u8) void {
    var buf: [128]u8 = undefined;
    var rest = bytes;
    while (rest.len != 0) {
        const len = @min(rest.len, buf.len);
        for (rest[0..len], buf[0..len]) |c, *dest| dest.* = std.ascii.toLower(c);
        h.update(buf[0..len]);
        rest = rest[len..];
    }
}

const FoldedContext = struct {
    pub fn hash(_: @This(), key: []const u8) u64 {
        var h = std.hash.Wyhash.init(0);
        hashFolded(&h, key);
        return h.final();
    }
    pub fn eql(_: @This(), a: []const u8, b: []const u8) bool {
        return sameId(a, b);
    }
};

// Zero means the ID lookup ignores attempts; one denotes an unnumbered record.
fn attemptKey(attempt: ?u32) u64 {
    return @as(u64, attempt orelse 0) + 1;
}

const RecordKey = struct { source: usize, id: []const u8, attempt_key: u64 = 0 };
const RecordIndex = std.HashMapUnmanaged(RecordKey, usize, struct {
    pub fn hash(_: @This(), key: RecordKey) u64 {
        var h = std.hash.Wyhash.init(key.source);
        h.update(std.mem.asBytes(&key.attempt_key));
        hashFolded(&h, key.id);
        return h.final();
    }
    pub fn eql(_: @This(), a: RecordKey, b: RecordKey) bool {
        return a.source == b.source and a.attempt_key == b.attempt_key and sameId(a.id, b.id);
    }
}, 80);

fn findParent(rows: []const TimelineRecord, ids: RecordIndex, links: []const ?usize, child: TimelineRecord) ?usize {
    if (child.parent_id.len == 0) return null;
    const first = ids.get(.{ .source = child.source_index, .id = child.parent_id }) orelse return null;
    if (links[first] == null) return first;
    // Duplicate IDs are legal in an attempt-aware snapshot. A child start can
    // disambiguate non-overlapping parent lifetimes, but never guess by order
    // or equate task attempt numbers to the enclosing job's attempt number.
    const start = child.started_at.epoch_ns orelse return null;
    var match: ?usize = null;
    var i: ?usize = first;
    var examined: usize = 0;
    while (i) |which| : (i = links[which]) {
        examined += 1;
        if (examined > 64) return null;
        const parent = rows[which];
        const from = parent.started_at.epoch_ns orelse return null;
        if (start < from) continue;
        const to = parent.finished_at.epoch_ns orelse if (parent.finished_at.raw.len == 0 and parent.stateKind() == .in_progress) std.math.maxInt(i64) else return null;
        if (to < start) continue;
        if (match != null) return null;
        match = which;
    }
    return match;
}

fn linkJobs(scratch: Allocator, rows: []TimelineRecord, ids: RecordIndex, links: []const ?usize) Allocator.Error!void {
    const Visit = enum { pending, visiting, done };
    const marks = try scratch.alloc(Visit, rows.len);
    defer scratch.free(marks);
    @memset(marks, .pending);
    var path: std.ArrayList(usize) = .empty;
    defer path.deinit(scratch);
    for (rows, 0..) |*row, i| if (row.kind == .job) {
        row.job_record = i;
        marks[i] = .done;
    };
    for (0..rows.len) |start| {
        if (marks[start] == .done) continue;
        var cursor: ?usize = start;
        while (cursor) |i| {
            if (marks[i] != .pending) break;
            marks[i] = .visiting;
            try path.append(scratch, i);
            cursor = findParent(rows, ids, links, rows[i]);
        }
        var owner: ?usize = null;
        var depth: usize = 0;
        if (cursor) |i| if (marks[i] == .done) {
            owner = rows[i].job_record;
            depth = rows[i].job_depth;
        };
        while (path.pop()) |i| {
            assert(marks[i] == .visiting);
            rows[i].job_record = owner;
            if (owner != null) {
                depth += 1;
                rows[i].job_depth = depth;
            }
            marks[i] = .done;
        }
    }
}

/// HTTP results own an arena and, on authenticated success, the credential
/// needed to redact reflected values at presentation time. Do not copy owners.
pub fn Result(comptime T: type) type {
    return union(enum) {
        success: struct { value: T, arena: std.heap.ArenaAllocator, credential: cred.SecretString = .{} },
        failure: net.RequestDiagnostic,

        pub fn deinit(self: *@This()) void {
            if (self.* == .success) {
                self.success.credential.deinit();
                self.success.arena.deinit();
            }
            self.* = undefined;
        }

        pub fn json(self: *const @This(), allocator: Allocator, known_credentials: []const []const u8) Allocator.Error![]u8 {
            return switch (self.*) {
                .success => |*result| render(allocator, .{ .ok = true, .data = result.value }, result.credential.reveal(), known_credentials, .json),
                .failure => |diag| render(allocator, .{ .ok = false, .diagnostic = diag }, "", known_credentials, .json),
            };
        }

        pub fn text(self: *const @This(), allocator: Allocator, known_credentials: []const []const u8) Allocator.Error![]u8 {
            return switch (self.*) {
                .success => |*result| render(allocator, result.value, result.credential.reveal(), known_credentials, .text),
                .failure => |diag| render(allocator, diag, "", known_credentials, .text),
            };
        }
    };
}

pub const WorkflowRun = struct {
    id: u64,
    definition_id: ?u64,
    run_number: []const u8,
    name: []const u8,
    branch: []const u8,
    sha: []const u8,
    status: []const u8,
    conclusion: []const u8,
    status_raw: []const u8,
    result_raw: []const u8,
    event: []const u8,
    url: []const u8,
    created_at: Timestamp,
    started_at: Timestamp,
    finished_at: Timestamp,
};

pub const RunView = struct { run: WorkflowRun, timeline: Timeline };
pub const RunViewOptions = struct {
    /// Number of additional timeline documents, not including the primary.
    /// A zero budget still reports each unavailable reference as a gap.
    max_history_requests: u8 = 24,
};

pub const Input = struct { name: []const u8, value: []const u8 };
pub const Dispatch = struct { definition_id: u64, ref: []const u8, inputs: []const Input = &.{} };
pub const WriteOutcome = struct {
    action: enum { rerun, cancel, dispatch },
    /// For cancellation this is the build whose cancellation was requested;
    /// otherwise it is the newly queued build.
    build_id: u64,
    source_build_id: ?u64 = null,
    requested_cancellation: bool = false,
    queued: ?WorkflowRun = null,
    http_status: u10,
};

pub const Client = struct {
    http_client: providers.ProviderHttp,
    project: []const u8,

    pub fn listRuns(self: Client, allocator: Allocator, limit: u16) Result(providers.Page(WorkflowRun)) {
        return self.execute(allocator, providers.Page(WorkflowRun), .GET, .list, listRunsInternal, .{limit});
    }

    pub fn getRunView(self: Client, allocator: Allocator, build_id: u64, options: RunViewOptions) Result(RunView) {
        return self.execute(allocator, RunView, .GET, .read, runViewInternal, .{ build_id, options });
    }

    pub fn rerunBuild(self: Client, allocator: Allocator, build_id: u64, confirmed: bool) Result(WriteOutcome) {
        return self.execute(allocator, WriteOutcome, .POST, .create, rerunInternal, .{ build_id, confirmed });
    }

    pub fn cancelBuild(self: Client, allocator: Allocator, build_id: u64, confirmed: bool) Result(WriteOutcome) {
        return self.execute(allocator, WriteOutcome, .PATCH, .update, cancelInternal, .{ build_id, confirmed });
    }

    pub fn dispatchBuild(self: Client, allocator: Allocator, input: Dispatch, confirmed: bool) Result(WriteOutcome) {
        return self.execute(allocator, WriteOutcome, .POST, .create, dispatchInternal, .{ input, confirmed });
    }

    pub fn fetchStepLogs(self: Client, allocator: Allocator, timeline: Timeline, build_id: u64, selected: []const usize, limits: LogLimits) Result(StepLogs) {
        return self.execute(allocator, StepLogs, .GET, .download, logsInternal, .{ timeline, build_id, selected, limits });
    }

    fn execute(self: Client, allocator: Allocator, comptime T: type, method: Method, operation: net.Operation, comptime function: anytype, args: anytype) Result(T) {
        var arena = std.heap.ArenaAllocator.init(allocator);
        var s: Session = .{ .client = self, .gpa = allocator, .out = arena.allocator(), .diagnostic = .{ .method = method, .operation = operation } };
        const value = @call(.auto, function, .{&s} ++ args) catch |err| {
            const diagnostic = withCategory(s.diagnostic, switch (err) {
                error.InvalidRequest => .invalid_request,
                error.MalformedResponse => .response_body,
                error.LimitExceeded => .body_too_large,
                error.OutOfMemory => .resource_exhausted,
                error.RequestFailed => s.diagnostic.category orelse unreachable,
            });
            s.credential.deinit();
            arena.deinit();
            return .{ .failure = diagnostic };
        };
        return .{ .success = .{ .value = value, .arena = arena, .credential = s.credential } };
    }
};

pub const listRuns = Client.listRuns;
pub const getRunView = Client.getRunView;
pub const rerunBuild = Client.rerunBuild;
pub const cancelBuild = Client.cancelBuild;
pub const dispatchBuild = Client.dispatchBuild;
pub const fetchStepLogs = Client.fetchStepLogs;

const Err = ParseError || error{ InvalidRequest, RequestFailed };
pub const BuildScope = [64]u8;

fn buildScope(url: []const u8) BuildScope {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(url, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

fn withCategory(diag: net.RequestDiagnostic, category: net.Category) net.RequestDiagnostic {
    var result = diag;
    result.category = category;
    return result;
}

const Session = struct {
    client: Client,
    gpa: Allocator,
    out: Allocator,
    diagnostic: net.RequestDiagnostic,
    credential: cred.SecretString = .{},
    credential_loaded: bool = false,

    fn fmt(s: *const Session, comptime pattern: []const u8, args: anytype) Allocator.Error![]const u8 {
        return std.fmt.allocPrint(s.out, pattern, args);
    }

    fn builds(s: *const Session) Err![]const u8 {
        const config = s.client.http_client;
        const project = s.client.project;
        if (config.kind != .azdo or config.auth == .jira_basic or config.max_body_bytes == 0 or
            project.len == 0 or project.len > 1024 or eql(project, ".") or eql(project, "..") or
            !std.unicode.utf8ValidateSlice(project) or std.mem.findAny(u8, project, "/\\%") != null or
            std.mem.findAny(u8, config.configured_origin, "?#") != null) return error.InvalidRequest;
        for (project) |c| if (std.ascii.isControl(c)) return error.InvalidRequest;
        _ = cred.normalizeOrigin(config.configured_origin) catch return error.InvalidRequest;
        const origin = std.mem.trimEnd(u8, config.configured_origin, "/");
        return s.fmt("{s}/{s}/_apis/build/builds", .{ origin, try escape(s.out, project, false) });
    }

    fn buildPath(s: *const Session, build_id: u64) Err![]const u8 {
        if (build_id == 0) return error.InvalidRequest;
        return s.fmt("{s}/{d}", .{ try s.builds(), build_id });
    }

    fn bindCredential(s: *Session, url: []const u8) Err!void {
        const http = s.client.http_client;
        // Check before loading a store or copying/revealing a token. The
        // same origin check is repeated by ProviderHttp on actual dispatch.
        cred.validateCredentialOrigin(http.configured_origin, url) catch return error.InvalidRequest;
        if (s.credential_loaded) return;
        s.credential = switch (http.auth) {
            .token => |token| try cred.SecretString.init(s.gpa, token.reveal()),
            .stored => |binding| binding.store.getForRequest(s.gpa, .{
                .account = binding.account,
                .origin = http.configured_origin,
            }, url, binding.audit) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidRequest,
            },
            else => unreachable,
        };
        s.credential_loaded = true;
    }

    fn request(s: *Session, method: Method, op: net.Operation, url: []const u8, payload: ?[]const u8, cap: usize) Err!net.FetchResult {
        s.diagnostic = .{ .method = method, .operation = op };
        var http = s.client.http_client;
        if (http.auth != .anonymous) {
            try s.bindCredential(url);
            http.auth = .{ .token = &s.credential };
        }
        http.max_body_bytes = @min(http.max_body_bytes, cap);
        // ProviderHttp owns authentication and redirect rejection. The log
        // adapter only negotiates Azure's plain-text representation.
        var upstream = http.transport;
        if (op == .download) http.transport = .{ .context = &upstream, .fetch_fn = fetchPlainText };
        switch (http.request(s.gpa, method, op, url, payload)) {
            .failure => |diag| {
                assert(diag.category != null);
                s.diagnostic = diag;
                return if (diag.category == .resource_exhausted) error.OutOfMemory else error.RequestFailed;
            },
            .success => |response| {
                assert(response.status.class() == .success);
                assert(response.body.len <= http.max_body_bytes);
                s.diagnostic.http_status = response.status;
                s.diagnostic.effect = .unknown;
                s.diagnostic.request_id = response.request_id;
                return response;
            },
        }
    }

    fn getJson(s: *Session, op: net.Operation, url: []const u8) Err!std.json.Parsed(Json) {
        var response = try s.request(.GET, op, url, null, net.default_max_body_bytes);
        defer response.deinit(s.gpa);
        return std.json.parseFromSlice(Json, s.gpa, response.body, .{ .allocate = .alloc_always }) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.MalformedResponse,
        };
    }
};

fn fetchPlainText(context: *anyopaque, gpa: Allocator, options: net.FetchOptions, diag: *net.RequestDiagnostic) net.FetchError!providers.Transport.Response {
    const upstream: *const providers.Transport = @ptrCast(@alignCast(context));
    assert(options.operation == .download and options.max_redirect_hops == 0);
    const headers = try gpa.dupe(std.http.Header, options.headers);
    defer gpa.free(headers);
    var found = false;
    for (headers) |*header| if (std.ascii.eqlIgnoreCase(header.name, "Accept")) {
        assert(!found);
        header.value = "text/plain";
        found = true;
    };
    assert(found);
    var plain = options;
    plain.headers = headers;
    return upstream.fetch_fn(upstream.context, gpa, plain, diag);
}

fn escape(out: Allocator, bytes: []const u8, lower: bool) Allocator.Error![]const u8 {
    var size: usize = bytes.len;
    for (bytes) |c| if (!unreserved(c)) {
        size = std.math.add(usize, size, 2) catch return error.OutOfMemory;
    };
    if (size == bytes.len) return bytes;
    const result = try out.alloc(u8, size);
    const hex = if (lower) "0123456789abcdef" else "0123456789ABCDEF";
    var i: usize = 0;
    for (bytes) |c| {
        if (unreserved(c)) {
            result[i] = c;
            i += 1;
        } else {
            result[i..][0..3].* = .{ '%', hex[c >> 4], hex[c & 15] };
            i += 3;
        }
    }
    assert(i == size);
    return result;
}

fn unreserved(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == '~';
}

fn normalize(raw: []const u8, pairs: []const struct { []const u8, []const u8 }) []const u8 {
    for (pairs) |pair| if (eql(raw, pair[0])) return pair[1];
    return raw;
}

fn parseRun(out: Allocator, row: Json) ParseError!WorkflowRun {
    const id = (try positiveNumber(u64, field(row, "id"))) orelse return error.MalformedResponse;
    const definition = try objectOrNull(field(row, "definition"));
    const branch = try copyText(out, row, "sourceBranch");
    const status = try copyText(out, row, "status");
    const result = try copyText(out, row, "result");
    const api_url = try text(field(row, "url"));
    const web_url = try text(field(field(field(row, "_links"), "web"), "href"));
    return .{
        .id = id,
        .definition_id = try positiveNumber(u64, field(definition, "id")),
        .run_number = try copyText(out, row, "buildNumber"),
        .name = try copyText(out, definition, "name"),
        .branch = branch,
        .sha = try copyText(out, row, "sourceVersion"),
        .status = normalize(status, &.{ .{ "notStarted", "queued" }, .{ "postponed", "queued" }, .{ "inProgress", "in_progress" }, .{ "cancelling", "in_progress" }, .{ "none", "" } }),
        .conclusion = normalize(result, &.{ .{ "succeeded", "success" }, .{ "failed", "failure" }, .{ "partiallySucceeded", "failure" }, .{ "canceled", "cancelled" }, .{ "none", "" } }),
        .status_raw = status,
        .result_raw = result,
        .event = normalize(try copyText(out, row, "reason"), &.{ .{ "pullRequest", "pull_request" }, .{ "manual", "workflow_dispatch" }, .{ "individualCI", "push" }, .{ "batchedCI", "push" } }),
        .url = try out.dupe(u8, if (web_url.len == 0) api_url else web_url),
        .created_at = try readTime(out, row, "queueTime"),
        .started_at = try readTime(out, row, "startTime"),
        .finished_at = try readTime(out, row, "finishTime"),
    };
}

fn listRunsInternal(s: *Session, limit: u16) Err!providers.Page(WorkflowRun) {
    if (limit == 0 or limit > 1000) return error.InvalidRequest;
    const url = try s.fmt("{s}?api-version=" ++ api_version ++ "&$top={d}&queryOrder=queueTimeDescending", .{ try s.builds(), limit });
    const parsed = try s.getJson(.list, url);
    defer parsed.deinit();
    const rows = try items(field(parsed.value, "value"));
    if (rows.len > limit) return error.MalformedResponse;
    const runs = try s.out.alloc(WorkflowRun, rows.len);
    for (runs, rows) |*run, row| run.* = try parseRun(s.out, row);
    return .{ .items = runs, .truncated = rows.len == limit };
}

fn readRun(s: *Session, base: []const u8, build_id: u64) Err!WorkflowRun {
    const response = try s.getJson(.read, try s.fmt("{s}?api-version=" ++ api_version, .{base}));
    defer response.deinit();
    const run = try parseRun(s.out, response.value);
    if (run.id != build_id) return error.MalformedResponse;
    return run;
}

fn runViewInternal(s: *Session, build_id: u64, options: RunViewOptions) Err!RunView {
    const base = try s.buildPath(build_id);
    const run = try readRun(s, base, build_id);
    var b: TimelineBuilder = .{ .out = s.out, .scratch = s.gpa };
    defer b.deinit();
    const primary_bytes = blk: {
        const url = try s.fmt("{s}/timeline?api-version=" ++ api_version, .{base});
        var response = try s.request(.GET, .read, url, null, timeline_byte_limit);
        defer response.deinit(s.gpa);
        const absent = response.status == .no_content;
        try b.addDocument(if (absent) "{\"records\":[]}" else response.body, "", .primary, null);
        break :blk response.body.len;
    };
    try b.loadHistory(s, base, options.max_history_requests, primary_bytes);
    return .{ .run = run, .timeline = try b.finish(build_id, buildScope(base)) };
}

fn queue(s: *Session, input: Dispatch, source: ?u64) Err!WriteOutcome {
    if (input.definition_id == 0 or input.ref.len > 4096 or input.inputs.len > 100) return error.InvalidRequest;
    if (!std.unicode.utf8ValidateSlice(input.ref) or (input.ref.len == 0 and source == null)) return error.InvalidRequest;
    for (input.ref) |c| if (std.ascii.isControl(c)) return error.InvalidRequest;
    const ref = if (input.ref.len == 0 or std.mem.startsWith(u8, input.ref, "refs/")) input.ref else try s.fmt("refs/heads/{s}", .{input.ref});
    if (eql(ref, "refs/") or eql(ref, "refs/heads/") or eql(ref, "refs/tags/")) return error.InvalidRequest;
    var arguments: std.json.ObjectMap = .empty;
    defer arguments.deinit(s.gpa);
    for (input.inputs) |entry| {
        if (entry.name.len == 0 or entry.name.len > 256 or entry.value.len > 16 * 1024 or
            !std.unicode.utf8ValidateSlice(entry.name) or !std.unicode.utf8ValidateSlice(entry.value)) return error.InvalidRequest;
        for (entry.name) |c| if (std.ascii.isControl(c)) return error.InvalidRequest;
        const slot = try arguments.getOrPut(s.gpa, entry.name);
        if (slot.found_existing) return error.InvalidRequest;
        slot.value_ptr.* = .{ .string = entry.value };
    }
    const url = try s.fmt("{s}?api-version=" ++ api_version, .{try s.builds()});
    const payload = try std.json.Stringify.valueAlloc(s.gpa, .{
        .definition = .{ .id = input.definition_id },
        .sourceBranch = if (ref.len == 0) @as(?[]const u8, null) else ref,
        .templateParameters = if (arguments.count() == 0) @as(?Json, null) else @as(Json, .{ .object = arguments }),
    }, .{ .emit_null_optional_fields = false });
    defer {
        std.crypto.secureZero(u8, payload);
        s.gpa.free(payload);
    }
    // Never replay a mutation, including on an uncertain transport failure or
    // when the response cannot be checked after a successful HTTP status.
    var response = try s.request(.POST, .create, url, payload, net.default_max_body_bytes);
    defer response.deinit(s.gpa);
    const parsed = try parseJson(s.gpa, response.body);
    defer parsed.deinit();
    const run = try parseRun(s.out, parsed.value);
    if (run.id == source or (run.definition_id != null and run.definition_id != input.definition_id)) return error.MalformedResponse;
    return .{
        .action = if (source != null) .rerun else .dispatch,
        .build_id = run.id,
        .source_build_id = source,
        .queued = run,
        .http_status = @backingInt(response.status),
    };
}

fn rerunInternal(s: *Session, build_id: u64, confirmed: bool) Err!WriteOutcome {
    if (!confirmed) return error.InvalidRequest;
    const original = try readRun(s, try s.buildPath(build_id), build_id);
    const definition = original.definition_id orelse return error.MalformedResponse;
    return queue(s, .{ .definition_id = definition, .ref = original.branch }, build_id);
}

fn cancelInternal(s: *Session, build_id: u64, confirmed: bool) Err!WriteOutcome {
    if (!confirmed) return error.InvalidRequest;
    const url = try s.fmt("{s}?api-version=" ++ api_version, .{try s.buildPath(build_id)});
    var response = try s.request(.PATCH, .update, url, "{\"status\":\"cancelling\"}", net.default_max_body_bytes);
    defer response.deinit(s.gpa);
    return .{ .action = .cancel, .build_id = build_id, .requested_cancellation = true, .http_status = @backingInt(response.status) };
}

fn dispatchInternal(s: *Session, input: Dispatch, confirmed: bool) Err!WriteOutcome {
    if (!confirmed) return error.InvalidRequest;
    return queue(s, input, null);
}

pub const LogLimits = struct {
    max_bytes_per_log: usize = 512 * 1024,
    max_total_bytes: usize = 8 * 1024 * 1024,
    max_lines_per_log: usize = 10_000,
    max_total_lines: usize = 100_000,
    max_requests: usize = 128,

    fn validate(limits: LogLimits) Err!void {
        if (limits.max_bytes_per_log == 0 or limits.max_total_bytes == 0 or limits.max_total_lines == 0 or
            limits.max_lines_per_log == 0 or limits.max_requests == 0 or
            limits.max_total_bytes > 64 * 1024 * 1024 or limits.max_total_lines > 1_000_000 or
            limits.max_requests > 1024) return error.InvalidRequest;
    }
};

pub const StepProvenance = struct {
    timeline_index: usize,
    timeline_id: []const u8,
    record_id: []const u8,
    job_record: ?usize,
    job_attempt: ?u32,
    task_attempt: ?u32,
    log_id: ?u64,
};

fn provenance(timeline: Timeline, index: usize) StepProvenance {
    const row = timeline.records[index];
    const job = row.job_record;
    if (job) |i| assert(timeline.records[i].kind == .job);
    return .{
        .timeline_index = index,
        .timeline_id = row.timeline_id,
        .record_id = row.id,
        .job_record = job,
        .job_attempt = if (job) |i| timeline.records[i].attempt else null,
        .task_attempt = if (row.isStep()) row.attempt else null,
        .log_id = row.log_id,
    };
}

pub const LogLine = struct { number: usize, text: []const u8 };
pub const LogStatus = enum { complete, line_limit, byte_limit, request_limit, request_failed, malformed_response };

pub const RetrievedLog = struct {
    id: u64,
    status: LogStatus,
    /// Number of response bytes received, when confirmed by the transport.
    response_bytes: ?usize = null,
    /// Byte extent of the retained source prefix, including line terminators.
    retained_bytes: usize = 0,
    lines: []const LogLine = &.{},
    diagnostic: ?net.RequestDiagnostic = null,
};

pub const StepLogSelection = struct {
    timeline_index: usize,
    record: ?StepProvenance = null,
    status: enum { log, invalid_record, not_step, no_log_reference },
    log_index: ?usize = null,
};

pub const StepLogs = struct {
    build_id: u64,
    build_scope: BuildScope,
    timeline_completeness: Completeness,
    /// One row per distinct requested timeline index, in request order.
    selections: []const StepLogSelection,
    /// One acquisition per selected log ID; all selections retain their own
    /// provenance even when several attempts reference the same log.
    logs: []const RetrievedLog,
    requests: usize,
    complete: bool,
};

fn logsInternal(s: *Session, timeline: Timeline, build_id: u64, selected: []const usize, limits: LogLimits) Err!StepLogs {
    try limits.validate();
    if ((timeline.build_id != null and timeline.build_id != build_id) or selected.len > timeline_record_limit) return error.InvalidRequest;
    const base = try s.buildPath(build_id);
    const scope = buildScope(base);
    if (timeline.build_scope) |expected| if (!eql(&expected, &scope)) return error.InvalidRequest;
    var seen: std.AutoHashMapUnmanaged(usize, void) = .empty;
    defer seen.deinit(s.gpa);
    var by_id: std.AutoHashMapUnmanaged(u64, usize) = .empty;
    defer by_id.deinit(s.gpa);
    var selections: std.ArrayList(StepLogSelection) = .empty;
    var logs: std.ArrayList(RetrievedLog) = .empty;
    var budget: LogBudget = .{ .requests = limits.max_requests, .bytes = limits.max_total_bytes, .lines = limits.max_total_lines };
    var complete = true;
    for (selected) |i| {
        if ((try seen.getOrPut(s.gpa, i)).found_existing) continue;
        if (i >= timeline.records.len) {
            try selections.append(s.out, .{ .timeline_index = i, .status = .invalid_record });
            complete = false;
            continue;
        }
        var identity = provenance(timeline, i);
        identity.timeline_id = try s.out.dupe(u8, identity.timeline_id);
        identity.record_id = try s.out.dupe(u8, identity.record_id);
        var selection: StepLogSelection = .{ .timeline_index = i, .record = identity, .status = .no_log_reference };
        if (!timeline.records[i].isStep()) {
            selection.status = .not_step;
            complete = false;
        } else if (identity.log_id) |id| {
            selection.status = .log;
            const entry = try by_id.getOrPut(s.gpa, id);
            if (!entry.found_existing) {
                entry.value_ptr.* = logs.items.len;
                const log = try retrieveLog(s, base, id, limits, &budget);
                try logs.append(s.out, log);
            }
            const log_index = entry.value_ptr.*;
            assert(logs.items[log_index].id == id);
            selection.log_index = log_index;
            complete = complete and logs.items[log_index].status == .complete;
        } else complete = false;
        try selections.append(s.out, selection);
    }
    assert(selections.items.len <= selected.len and logs.items.len <= selections.items.len);
    return .{
        .build_id = build_id,
        .build_scope = scope,
        .timeline_completeness = timeline.completeness,
        .selections = try selections.toOwnedSlice(s.out),
        .logs = try logs.toOwnedSlice(s.out),
        .requests = limits.max_requests - budget.requests,
        .complete = complete,
    };
}

const LogBudget = struct { requests: usize, bytes: usize, lines: usize };

fn retrieveLog(s: *Session, base: []const u8, id: u64, limits: LogLimits, budget: *LogBudget) Err!RetrievedLog {
    if (id == 0) return .{ .id = id, .status = .malformed_response, .diagnostic = .{ .method = .GET, .operation = .download, .category = .invalid_request } };
    if (budget.requests == 0) return .{ .id = id, .status = .request_limit };
    if (budget.bytes == 0) return .{ .id = id, .status = .byte_limit };
    if (budget.lines == 0) return .{ .id = id, .status = .line_limit };
    const url = try s.fmt("{s}/logs/{d}?api-version=" ++ api_version, .{ base, id });
    const allowance = @min(limits.max_bytes_per_log, budget.bytes, s.client.http_client.max_body_bytes);
    budget.requests -= 1;
    var response = s.request(.GET, .download, url, null, allowance) catch |err| switch (err) {
        error.InvalidRequest, error.RequestFailed => {
            if (s.diagnostic.effect == .unknown) budget.bytes -= allowance;
            const diagnostic = if (err == error.InvalidRequest) withCategory(s.diagnostic, .invalid_request) else s.diagnostic;
            return .{ .id = id, .status = if (diagnostic.category == .body_too_large) .byte_limit else .request_failed, .diagnostic = diagnostic };
        },
        else => return err,
    };
    defer response.deinit(s.gpa);
    budget.bytes -= response.body.len;
    var log: RetrievedLog = .{ .id = id, .status = .complete, .response_bytes = response.body.len };
    // An unsolicited HTTP range does not certify that the first and last
    // bytes are the log's boundaries. Do not assign incorrect line numbers.
    if ((response.status != .ok and response.status != .no_content) or !std.unicode.utf8ValidateSlice(response.body)) {
        log.status = .malformed_response;
        log.diagnostic = withCategory(s.diagnostic, .response_body);
        return log;
    }
    const cap = @min(limits.max_lines_per_log, budget.lines);
    var count: usize = 0;
    var end: usize = 0;
    while (count < cap and end < response.body.len) : (count += 1) {
        end = if (std.mem.findScalarPos(u8, response.body, end, '\n')) |nl| nl + 1 else response.body.len;
    }
    log.retained_bytes = end;
    if (end < response.body.len) log.status = .line_limit;
    const retained = try s.out.dupe(u8, response.body[0..end]);
    const lines = try s.out.alloc(LogLine, count);
    var split = std.mem.splitScalar(u8, retained, '\n');
    for (lines, 1..) |*line, n| line.* = .{ .number = n, .text = std.mem.trimEnd(u8, split.next().?, "\r") };
    assert(retained.len == 0 or split.next() == null or retained[retained.len - 1] == '\n');
    budget.lines -= count;
    log.lines = lines;
    return log;
}

pub const SilenceOptions = struct {
    /// Set once by the caller after fetching logs. Null disables running gaps.
    observed_at_ns: ?i64 = null,
    finish_boundary_tolerance_ns: u63 = 0,
};

pub const SilenceKind = enum { leading, interior, trailing, running, entire };
pub const SilenceStatus = enum {
    observed,
    no_output,
    skipped,
    not_started,
    canceled_before_start,
    no_log,
    log_unavailable,
    no_timestamps,
    no_measurable_interval,
};
pub const SilenceBoundary = struct {
    kind: enum { task_start, task_finish, log_line, observation },
    epoch_ns: i64,
    line_number: ?usize = null,
};
pub const SilenceGap = struct {
    kind: SilenceKind,
    duration_ns: i64,
    from: SilenceBoundary,
    to: SilenceBoundary,
    finish_boundary_tolerance_used: bool,
};
pub const SilenceRow = struct {
    record: StepProvenance,
    status: SilenceStatus,
    gap: ?SilenceGap = null,
    log_status: ?LogStatus = null,
    lines_scanned: usize = 0,
    timed_lines: usize = 0,
    invalid_timestamps: usize = 0,
    untimed_lines: usize = 0,
    out_of_order: usize = 0,
    discontinuities: usize = 0,
    start_skew: bool = false,
    output_after_finish: bool = false,
    observation_before_output: bool = false,
};
pub const SilenceReport = struct {
    caveat: []const u8 = "Observed output gaps are not proof of a hang or of its cause.",
    rows: []const SilenceRow,
    timeline_completeness: Completeness,
    logs_complete: bool,
    options: SilenceOptions,
};

pub const AnalysisError = Allocator.Error || error{InvalidSelection};

/// Returns one row per distinct selected step, ordered largest gap first,
/// with unknown gaps last. The result borrows timeline strings, not log bytes.
pub fn analyzeSilence(allocator: Allocator, timeline: Timeline, selected: []const usize, logs: ?StepLogs, options: SilenceOptions) AnalysisError!Owned(SilenceReport) {
    if (logs) |l| {
        if (timeline.build_id != null and timeline.build_id != l.build_id) return error.InvalidSelection;
        if (timeline.build_scope) |scope| if (!eql(&scope, &l.build_scope)) return error.InvalidSelection;
    }
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const out = arena.allocator();
    var rows: std.ArrayList(SilenceRow) = .empty;
    var seen: std.AutoHashMapUnmanaged(usize, void) = .empty;
    defer seen.deinit(allocator);
    var acquired: std.AutoHashMapUnmanaged(usize, StepLogSelection) = .empty;
    defer acquired.deinit(allocator);
    if (logs) |l| for (l.selections) |selection| {
        const entry = try acquired.getOrPut(allocator, selection.timeline_index);
        if (entry.found_existing) return error.InvalidSelection;
        entry.value_ptr.* = selection;
    };
    var logs_complete = true;
    for (selected) |i| {
        if (i >= timeline.records.len) return error.InvalidSelection;
        const record = timeline.records[i];
        if (!record.isStep() or (try seen.getOrPut(allocator, i)).found_existing) continue;
        const identity = provenance(timeline, i);
        const log: ?RetrievedLog = blk: {
            const selection = acquired.get(i) orelse break :blk null;
            if (!sameProvenance(identity, selection.record orelse return error.InvalidSelection)) return error.InvalidSelection;
            const index = selection.log_index orelse break :blk null;
            const collection = logs.?.logs;
            if (index >= collection.len or collection[index].id != identity.log_id) return error.InvalidSelection;
            break :blk collection[index];
        };
        if (record.log_id != null and record.resultKind() != .skipped) {
            logs_complete = logs_complete and log != null and log.?.status == .complete;
        }
        try rows.append(out, measure(record, identity, log, options));
    }
    std.mem.sort(SilenceRow, rows.items, {}, silenceLessThan);
    return .{ .arena = arena, .value = .{
        .rows = try rows.toOwnedSlice(out),
        .timeline_completeness = timeline.completeness,
        .logs_complete = logs_complete,
        .options = options,
    } };
}

fn sameProvenance(a: StepProvenance, b: StepProvenance) bool {
    return a.timeline_index == b.timeline_index and sameId(a.timeline_id, b.timeline_id) and sameId(a.record_id, b.record_id) and
        a.job_record == b.job_record and a.job_attempt == b.job_attempt and a.task_attempt == b.task_attempt and a.log_id == b.log_id;
}

fn silenceLessThan(_: void, a: SilenceRow, b: SilenceRow) bool {
    const x = if (a.gap) |gap| gap.duration_ns else -1;
    const y = if (b.gap) |gap| gap.duration_ns else -1;
    return if (x != y) x > y else a.record.timeline_index < b.record.timeline_index;
}

fn consider(row: *SilenceRow, kind: SilenceKind, from: SilenceBoundary, to: SilenceBoundary, tolerance_used: bool) void {
    const gap = positiveDelta(from.epoch_ns, to.epoch_ns) orelse return;
    if (row.gap == null or gap > row.gap.?.duration_ns) {
        row.gap = .{ .kind = kind, .duration_ns = gap, .from = from, .to = to, .finish_boundary_tolerance_used = tolerance_used };
    }
    assert(row.gap.?.duration_ns >= gap);
}

fn lineTime(text_bytes: []const u8) union(enum) { missing, invalid, valid: i64 } {
    const plain = if (std.mem.startsWith(u8, text_bytes, "\xef\xbb\xbf")) text_bytes[3..] else text_bytes;
    if (plain.len < 5 or countDigits(plain[0..4]) != 4 or plain[4] != '-') return .missing;
    const end = std.mem.findAny(u8, plain, " \t") orelse plain.len;
    return if (epochNs(plain[0..end])) |ns| .{ .valid = ns } else .invalid;
}

fn measure(record: TimelineRecord, identity: StepProvenance, log: ?RetrievedLog, options: SilenceOptions) SilenceRow {
    var row: SilenceRow = .{ .record = identity, .status = .log_unavailable };
    const result = record.resultKind();
    if (result == .skipped) {
        row.status = .skipped;
        return row;
    }
    const start = record.started_at.epoch_ns;
    const finish = record.finished_at.epoch_ns;
    const observation = if (finish == null and record.finished_at.raw.len == 0 and record.stateKind() == .in_progress) options.observed_at_ns else null;
    if (record.log_id == null) {
        row.status = if (start == null and (result == .canceled or result == .abandoned)) .canceled_before_start else if (start == null and finish == null and (record.stateKind() == .pending or record.stateKind() == .absent)) .not_started else .no_log;
        return row;
    }
    const retrieved = log orelse return row;
    row.log_status = retrieved.status;
    if (retrieved.lines.len == 0) {
        if (retrieved.status != .complete) return row;
        row.status = .no_output;
        if (start) |from| {
            const boundary: SilenceBoundary = .{ .kind = .task_start, .epoch_ns = from };
            if (finish) |to| {
                consider(&row, .entire, boundary, .{ .kind = .task_finish, .epoch_ns = to }, false);
            } else if (observation) |to| {
                row.observation_before_output = to < from;
                consider(&row, .running, boundary, .{ .kind = .observation, .epoch_ns = to }, false);
            }
        }
        return row;
    }
    var previous: ?SilenceBoundary = null;
    var maximum_time: ?i64 = null;
    var prior_line: ?usize = null;
    var initial_segment = retrieved.lines[0].number == 1;
    var unknown_event = false;
    for (retrieved.lines) |line| {
        row.lines_scanned += 1;
        if (prior_line) |n| if (n == std.math.maxInt(usize) or n + 1 != line.number) {
            row.discontinuities += 1;
            previous = null;
            initial_segment = false;
        };
        prior_line = line.number;
        const t = switch (lineTime(line.text)) {
            .missing => {
                row.untimed_lines += 1;
                unknown_event = true;
                continue;
            },
            .invalid => {
                row.invalid_timestamps += 1;
                unknown_event = true;
                continue;
            },
            .valid => |ns| ns,
        };
        row.timed_lines += 1;
        if (finish) |to| if (t > to) {
            row.output_after_finish = true;
        };
        if (maximum_time) |max| if (t < max) {
            row.out_of_order += 1;
            unknown_event = true;
            continue;
        };
        maximum_time = t;
        const event: SilenceBoundary = .{ .kind = .log_line, .epoch_ns = t, .line_number = line.number };
        if (previous) |prev| {
            if (!unknown_event) {
                const at_finish = if (finish) |to| t >= to else false;
                const near_finish = if (finish) |to| to > t and @as(i128, to) - t <= options.finish_boundary_tolerance_ns else false;
                consider(&row, if (at_finish or near_finish) .trailing else .interior, prev, event, near_finish);
            }
        } else if (initial_segment) {
            if (start) |from| {
                row.start_skew = t < from;
                if (!unknown_event) consider(&row, .leading, .{ .kind = .task_start, .epoch_ns = from }, event, false);
            }
        }
        previous = event;
        unknown_event = false;
    }
    if (previous) |prev| if (retrieved.status == .complete and !unknown_event) {
        if (finish) |to| {
            consider(&row, .trailing, prev, .{ .kind = .task_finish, .epoch_ns = to }, false);
        } else if (observation) |to| {
            row.observation_before_output = to < prev.epoch_ns;
            consider(&row, .running, prev, .{ .kind = .observation, .epoch_ns = to }, false);
        }
    };
    assert(row.timed_lines + row.invalid_timestamps + row.untimed_lines == row.lines_scanned);
    row.status = if (row.gap != null) .observed else if (row.timed_lines == 0) .no_timestamps else .no_measurable_interval;
    return row;
}

/// Pin a job by its record index; neither inferred latest attempts nor display
/// names are used. The left and right attempts may come from different builds.
pub const JobAttempt = struct { timeline: Timeline, job_record: usize };
pub const ComparisonStatus = enum { matched, ambiguous, unmatched_left, unmatched_right, skipped };
pub const AlignmentEvidence = enum { identifier, ref_name, task_and_name, name_only, none };
pub const Timing = enum { available, not_started, running, skipped, missing_start, missing_finish, invalid_timestamp, finish_before_start, overflow };

pub const ComparedStep = struct {
    record: StepProvenance,
    name: []const u8,
    relative_identifier: []const u8,
    declared_ref_name: []const u8,
    task_id: []const u8,
    task_version: []const u8,
    depth: usize,
    order: ?u32,
    state: []const u8,
    result: []const u8,
    result_kind: StepResult,
    timing: Timing,
    duration_ns: ?i64,
};

pub const ComparisonRow = struct {
    status: ComparisonStatus,
    evidence: AlignmentEvidence = .none,
    note: enum { duplicate_identity, name_only, conflicting_identity, order_conflict, no_counterpart, none } = .none,
    left: []const ComparedStep = &.{},
    right: []const ComparedStep = &.{},
    duration_delta_ns: ?i64 = null,
    result_transition: ?struct { left: []const u8, right: []const u8 } = null,
    order_consistent: ?bool = null,
};

pub const ComparedJob = struct {
    build_id: ?u64,
    record: StepProvenance,
    name: []const u8,
    identifier: []const u8,
    result: []const u8,
    timing: Timing,
    duration_ns: ?i64,
    completeness: Completeness,
};

pub const JobComparison = struct {
    left: ComparedJob,
    right: ComparedJob,
    rows: []const ComparisonRow,
    job_duration_delta_ns: ?i64,
    caveat: []const u8 = "Timing and result changes are observations, not an attribution of cause.",
};

fn timing(row: TimelineRecord) Timing {
    if (row.resultKind() == .skipped) return .skipped;
    const start = row.started_at;
    const finish = row.finished_at;
    if ((start.raw.len != 0 and start.epoch_ns == null) or (finish.raw.len != 0 and finish.epoch_ns == null)) return .invalid_timestamp;
    if (start.epoch_ns) |from| {
        if (finish.epoch_ns) |to| {
            if (to < from) return .finish_before_start;
            return if (positiveDelta(from, to) != null) .available else .overflow;
        }
        return if (row.stateKind() == .in_progress) .running else .missing_finish;
    }
    return if (finish.epoch_ns != null or row.stateKind() == .completed) .missing_start else .not_started;
}

fn describeJob(side: JobAttempt, row: TimelineRecord) ComparedJob {
    return .{
        .build_id = side.timeline.build_id,
        .record = provenance(side.timeline, side.job_record),
        .name = row.name,
        .identifier = row.identifier,
        .result = row.result,
        .timing = timing(row),
        .duration_ns = row.durationNs(),
        .completeness = side.timeline.completeness,
    };
}

pub fn isGeneratedRefName(ref_name: []const u8, task_name: []const u8) bool {
    if (task_name.len == 0 or !std.mem.startsWith(u8, ref_name, task_name)) return false;
    const suffix = ref_name[task_name.len..];
    return countDigits(suffix) == suffix.len;
}

fn relativeIdentifier(identifier: []const u8, job: []const u8) []const u8 {
    if (job.len != 0 and identifier.len > job.len + 1 and std.mem.startsWith(u8, identifier, job) and identifier[job.len] == '.') return identifier[job.len + 1 ..];
    return identifier;
}

fn stepLessThan(_: void, a: ComparedStep, b: ComparedStep) bool {
    if (a.order != b.order) {
        if (a.order == null) return false;
        if (b.order == null) return true;
        return a.order.? < b.order.?;
    }
    return a.record.timeline_index < b.record.timeline_index;
}

fn jobSteps(out: Allocator, side: JobAttempt, job: TimelineRecord) Allocator.Error![]const ComparedStep {
    var result: std.ArrayList(ComparedStep) = .empty;
    var comparable_orders = true;
    for (side.timeline.records, 0..) |row, i| {
        if (row.job_record != side.job_record or !row.isStep()) continue;
        assert(row.job_depth > 0);
        // Sibling orders are comparable; nested or missing orders retain the
        // provider's document order instead of comparing different scopes.
        comparable_orders = comparable_orders and row.job_depth == 1 and row.order != null;
        try result.append(out, .{
            .record = provenance(side.timeline, i),
            .name = row.name,
            .relative_identifier = relativeIdentifier(row.identifier, job.identifier),
            .declared_ref_name = if (isGeneratedRefName(row.ref_name, row.task_name)) "" else row.ref_name,
            .task_id = row.task_id,
            .task_version = row.task_version,
            .depth = row.job_depth,
            .order = row.order,
            .state = row.state,
            .result = row.result,
            .result_kind = row.resultKind(),
            .timing = timing(row),
            .duration_ns = row.durationNs(),
        });
    }
    if (comparable_orders) std.mem.sort(ComparedStep, result.items, {}, stepLessThan);
    return result.toOwnedSlice(out);
}

const AlignmentKey = struct {
    depth: usize = 0,
    fields: [3][]const u8 = @splat(""),

    const Context = struct {
        pub fn hash(_: @This(), key: AlignmentKey) u64 {
            var h = std.hash.Wyhash.init(key.depth);
            for (key.fields) |part| {
                h.update(std.mem.asBytes(&part.len));
                h.update(part);
            }
            return h.final();
        }
        pub fn eql(_: @This(), a: AlignmentKey, b: AlignmentKey) bool {
            if (a.depth != b.depth) return false;
            for (a.fields, b.fields) |x, y| if (!std.mem.eql(u8, x, y)) return false;
            return true;
        }
    };
};

fn stepKey(row: ComparedStep, tier: AlignmentEvidence) ?AlignmentKey {
    return switch (tier) {
        .identifier => if (row.relative_identifier.len != 0) .{ .fields = .{ row.relative_identifier, "", "" } } else null,
        .ref_name => if (row.declared_ref_name.len != 0) .{ .depth = row.depth, .fields = .{ row.declared_ref_name, "", "" } } else null,
        .task_and_name => if (row.task_id.len != 0 and row.name.len != 0) .{ .depth = row.depth, .fields = .{ row.task_id, row.name, "" } } else null,
        .name_only => if (row.name.len != 0) .{ .depth = row.depth, .fields = .{ row.name, "", "" } } else null,
        .none => unreachable,
    };
}

fn conflicts(l: ComparedStep, r: ComparedStep, tier: AlignmentEvidence) bool {
    assert(tier != .name_only and tier != .none);
    if (tier == .identifier) return false;
    if (l.relative_identifier.len != 0 and r.relative_identifier.len != 0 and !eql(l.relative_identifier, r.relative_identifier)) return true;
    if (tier == .ref_name) return false;
    return l.declared_ref_name.len != 0 and r.declared_ref_name.len != 0 and !eql(l.declared_ref_name, r.declared_ref_name);
}

fn attributes(row: ComparedStep) [3][]const u8 {
    return .{ row.relative_identifier, row.declared_ref_name, row.task_id };
}

fn projection(values: [3][]const u8, mask: u3, included: u3) AlignmentKey {
    var key: AlignmentKey = .{ .depth = mask };
    for (values, 0..) |value, i| if (included & (@as(u3, 1) << @as(u2, @intCast(i))) != 0) {
        key.fields[i] = value;
    };
    return key;
}

/// Name-only groups are ambiguous only if at least one pair has no known
/// conflict. Index the eight projections, avoiding quadratic scans on a
/// build with many identically named steps.
fn possiblySame(gpa: Allocator, sides: [2][]const ComparedStep, indices: [2][]const usize) Allocator.Error!bool {
    var index: std.HashMapUnmanaged(AlignmentKey, void, AlignmentKey.Context, 80) = .empty;
    defer index.deinit(gpa);
    for (indices[1]) |i| {
        const values = attributes(sides[1][i]);
        for (0..8) |m| try index.put(gpa, projection(values, @intCast(m), @intCast(m)), {});
    }
    for (indices[0]) |i| {
        const values = attributes(sides[0][i]);
        var mask: u3 = 0;
        for (values, 0..) |value, j| if (value.len != 0) {
            mask |= @as(u3, 1) << @as(u2, @intCast(j));
        };
        var included = mask;
        while (true) : (included = (included - 1) & mask) {
            if (index.contains(projection(values, mask, included))) return true;
            if (included == 0) break;
        }
    }
    return false;
}

const Group = struct {
    indices: [2][]const usize,
    evidence: AlignmentEvidence,
    ambiguous: bool = false,
    note: @FieldType(ComparisonRow, "note") = .none,
    order_consistent: bool = true,
};
const StepGroup = union(enum) { unassigned, conflict, group: usize };
const GroupList = std.ArrayList(Group);

fn alignTier(gpa: Allocator, out: Allocator, sides: [2][]const ComparedStep, assignments: [2][]StepGroup, groups: *GroupList, tier: AlignmentEvidence) Allocator.Error!void {
    const Pending = [2]std.ArrayList(usize);
    var by_key: std.HashMapUnmanaged(AlignmentKey, usize, AlignmentKey.Context, 80) = .empty;
    defer by_key.deinit(gpa);
    var pending: std.ArrayList(Pending) = .empty;
    defer {
        for (pending.items) |*group| for (group) |*positions| positions.deinit(gpa);
        pending.deinit(gpa);
    }
    for (sides, assignments, 0..) |steps, marks, side| {
        for (steps, marks, 0..) |step, mark, i| {
            if (mark != .unassigned) continue;
            const key = stepKey(step, tier) orelse continue;
            const entry = try by_key.getOrPut(gpa, key);
            if (!entry.found_existing) {
                entry.value_ptr.* = pending.items.len;
                try pending.append(gpa, .{ .empty, .empty });
            }
            try pending.items[entry.value_ptr.*][side].append(gpa, i);
        }
    }
    for (pending.items) |group| {
        const left = group[0].items;
        const right = group[1].items;
        if (left.len == 0 or right.len == 0) continue;
        const single = left.len == 1 and right.len == 1;
        const conflict = if (tier == .name_only) !try possiblySame(gpa, sides, .{ left, right }) else single and conflicts(sides[0][left[0]], sides[1][right[0]], tier);
        if (conflict) {
            for (left) |i| assignments[0][i] = .conflict;
            for (right) |i| assignments[1][i] = .conflict;
            continue;
        }
        const index = groups.items.len;
        const ambiguous = tier == .name_only or !single;
        try groups.append(out, .{
            .indices = .{ try out.dupe(usize, left), try out.dupe(usize, right) },
            .evidence = tier,
            .ambiguous = ambiguous,
            .note = if (tier == .name_only) .name_only else if (ambiguous) .duplicate_identity else .none,
        });
        for (left) |i| assignments[0][i] = .{ .group = index };
        for (right) |i| assignments[1][i] = .{ .group = index };
    }
}

fn alignmentAt(group: Group, comptime structural: bool) ?usize {
    if (group.ambiguous or (!structural and group.evidence == .task_and_name)) return null;
    assert(group.indices[0].len == 1 and group.indices[1].len == 1);
    return group.indices[1][0];
}

fn checkOrder(gpa: Allocator, left: []const StepGroup, groups: []Group, comptime structural: bool) Allocator.Error!void {
    const crosses = try gpa.alloc(bool, left.len);
    defer gpa.free(crosses);
    @memset(crosses, false);
    var after: usize = std.math.maxInt(usize);
    var i = left.len;
    while (i > 0) {
        i -= 1;
        const mark = left[i];
        if (mark != .group) continue;
        const pos = alignmentAt(groups[mark.group], structural) orelse continue;
        crosses[i] = after < pos;
        after = @min(after, pos);
    }
    var before: usize = 0;
    for (left, crosses) |mark, crosses_after| {
        if (mark != .group) continue;
        const group = &groups[mark.group];
        const pos = alignmentAt(group.*, structural) orelse continue;
        if (crosses_after or before > pos) {
            if (structural and group.evidence == .task_and_name) {
                group.ambiguous = true;
                group.note = .order_conflict;
                group.order_consistent = false;
            } else if (!structural) group.order_consistent = false;
        }
        before = @max(before, pos);
    }
}

fn copySteps(out: Allocator, side: []const ComparedStep, positions: []const usize) Allocator.Error![]const ComparedStep {
    const steps = try out.alloc(ComparedStep, positions.len);
    for (steps, positions) |*step, i| step.* = side[i];
    return steps;
}

fn comparisonRow(out: Allocator, group: Group, sides: [2][]const ComparedStep) Allocator.Error!ComparisonRow {
    const left = try copySteps(out, sides[0], group.indices[0]);
    const right = try copySteps(out, sides[1], group.indices[1]);
    var row: ComparisonRow = .{
        .status = .ambiguous,
        .evidence = group.evidence,
        .note = group.note,
        .left = left,
        .right = right,
    };
    if (group.ambiguous) {
        if (group.note == .order_conflict) row.order_consistent = false;
        return row;
    }
    assert(left.len == 1 and right.len == 1);
    const l = left[0];
    const r = right[0];
    row.status = if (l.result_kind == .skipped or r.result_kind == .skipped) .skipped else .matched;
    row.order_consistent = group.order_consistent;
    if (l.duration_ns) |before| if (r.duration_ns) |after| {
        row.duration_delta_ns = after - before;
    };
    if (!eql(l.result, r.result)) row.result_transition = .{ .left = l.result, .right = r.result };
    return row;
}

fn unmatchedRow(step: []const ComparedStep, side: usize, mark: StepGroup) ComparisonRow {
    assert(step.len == 1 and mark != .group and side < 2);
    return .{
        .status = if (step[0].result_kind == .skipped) .skipped else if (side == 0) .unmatched_left else .unmatched_right,
        .note = if (mark == .conflict) .conflicting_identity else .no_counterpart,
        .left = if (side == 0) step else &.{},
        .right = if (side == 1) step else &.{},
    };
}

/// Align by relative identifier, declared ref name, then unique and ordered
/// task identity + exact display name + depth. Names alone never match and
/// duplicate keys do not greedily pair. Returned data borrows both timelines.
pub fn compareJobAttempts(gpa: Allocator, left: JobAttempt, right: JobAttempt) AnalysisError!Owned(JobComparison) {
    const inputs = [2]JobAttempt{ left, right };
    var jobs: [2]ComparedJob = undefined;
    var sides: [2][]const ComparedStep = undefined;
    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    const out = arena.allocator();
    for (inputs, &jobs, &sides) |side, *job, *steps| {
        if (side.job_record >= side.timeline.records.len) return error.InvalidSelection;
        const record = side.timeline.records[side.job_record];
        if (record.kind != .job) return error.InvalidSelection;
        job.* = describeJob(side, record);
        steps.* = try jobSteps(out, side, record);
    }
    const left_marks = try gpa.alloc(StepGroup, sides[0].len);
    defer gpa.free(left_marks);
    const right_marks = try gpa.alloc(StepGroup, sides[1].len);
    defer gpa.free(right_marks);
    @memset(left_marks, .unassigned);
    @memset(right_marks, .unassigned);
    const assignments = [2][]StepGroup{ left_marks, right_marks };
    var groups: GroupList = .empty;
    for ([_]AlignmentEvidence{ .identifier, .ref_name, .task_and_name, .name_only }) |tier| {
        try alignTier(gpa, out, sides, assignments, &groups, tier);
    }
    try checkOrder(gpa, left_marks, groups.items, true);
    try checkOrder(gpa, left_marks, groups.items, false);

    // Right-only rows follow the closest preceding right-side anchor. The
    // greatest left anchor so far keeps right-only order even when strong
    // identities cross each other between the two runs.
    const Anchored = struct { left: usize, right: usize, row: ComparisonRow };
    var anchored: std.ArrayList(Anchored) = .empty;
    defer anchored.deinit(gpa);
    var accounted: usize = 0;
    for (left_marks, 0..) |mark, i| {
        if (mark == .group and groups.items[mark.group].indices[0][0] != i) continue;
        const row = if (mark == .group) try comparisonRow(out, groups.items[mark.group], sides) else unmatchedRow(sides[0][i..][0..1], 0, mark);
        accounted += row.left.len + row.right.len;
        try anchored.append(gpa, .{ .left = i + 1, .right = 0, .row = row });
    }
    var anchor: usize = 0;
    for (right_marks, 0..) |mark, i| {
        if (mark == .group) {
            anchor = @max(anchor, groups.items[mark.group].indices[0][0] + 1);
        } else {
            accounted += 1;
            try anchored.append(gpa, .{ .left = anchor, .right = i + 1, .row = unmatchedRow(sides[1][i..][0..1], 1, mark) });
        }
    }
    assert(accounted == left_marks.len + right_marks.len);
    std.mem.sort(Anchored, anchored.items, {}, struct {
        fn less(_: void, a: Anchored, b: Anchored) bool {
            return if (a.left != b.left) a.left < b.left else a.right < b.right;
        }
    }.less);
    const rows = try out.alloc(ComparisonRow, anchored.items.len);
    for (rows, anchored.items) |*row, ordered| row.* = ordered.row;
    return .{ .arena = arena, .value = .{
        .left = jobs[0],
        .right = jobs[1],
        .rows = rows,
        .job_duration_delta_ns = if (jobs[0].duration_ns) |l| if (jobs[1].duration_ns) |r| r - l else null else null,
    } };
}

/// Format a standalone report as one JSON object. Supply any known external
/// credentials, including those needed for reports derived from raw HTTP
/// results. For an HTTP result itself, prefer Result.json/Result.text, which
/// also mask the credential actually bound to its requests.
pub fn formatJson(allocator: Allocator, value: anytype, known_credentials: []const []const u8) Allocator.Error![]u8 {
    if (@typeInfo(@TypeOf(value)) == .@"struct") return render(allocator, value, "", known_credentials, .json);
    return render(allocator, .{ .data = value }, "", known_credentials, .json);
}

pub fn formatText(allocator: Allocator, value: anytype, known_credentials: []const []const u8) Allocator.Error![]u8 {
    return render(allocator, value, "", known_credentials, .text);
}

const OutputFormat = enum { json, text };
const FormatError = Allocator.Error || std.Io.Writer.Error;

const Redactor = struct {
    gpa: Allocator,
    secrets: std.ArrayList([]const u8) = .empty,
    owned: std.ArrayList([]u8) = .empty,

    fn deinit(r: *Redactor) void {
        for (r.owned.items) |bytes| {
            std.crypto.secureZero(u8, bytes);
            r.gpa.free(bytes);
        }
        r.owned.deinit(r.gpa);
        r.secrets.deinit(r.gpa);
    }

    fn addOwned(r: *Redactor, bytes: []u8) Allocator.Error!void {
        r.owned.append(r.gpa, bytes) catch |err| {
            std.crypto.secureZero(u8, bytes);
            r.gpa.free(bytes);
            return err;
        };
        try r.secrets.append(r.gpa, bytes);
    }

    fn addBase64(r: *Redactor, bytes: []const u8) Allocator.Error!void {
        const encoder = std.base64.standard.Encoder;
        const encoded = try r.gpa.alloc(u8, encoder.calcSize(bytes.len));
        const written = encoder.encode(encoded, bytes);
        assert(written.len == encoded.len);
        try r.addOwned(encoded);
    }

    fn addRepresentation(r: *Redactor, secret: []const u8) Allocator.Error!void {
        if (secret.len == 0) return;
        try r.secrets.append(r.gpa, secret);
        try r.addBase64(secret);
        const uri_upper = try escape(r.gpa, secret, false);
        if (uri_upper.len != secret.len) {
            try r.addOwned(@constCast(uri_upper));
            // Hex case is not significant to URI decoding.
            const uri_lower = try escape(r.gpa, secret, true);
            try r.addOwned(@constCast(uri_lower));
        }
    }

    fn add(r: *Redactor, secret: []const u8) Allocator.Error!void {
        if (secret.len == 0) return;
        try r.addRepresentation(secret);
        const basic = try std.fmt.allocPrint(r.gpa, ":{s}", .{secret});
        defer {
            std.crypto.secureZero(u8, basic);
            r.gpa.free(basic);
        }
        try r.addBase64(basic);
        if (std.mem.findAny(u8, secret, "\r\n") != null) {
            var parts = std.mem.tokenizeAny(u8, secret, "\r\n");
            while (parts.next()) |part| try r.addRepresentation(part);
        }
    }

    fn contains(r: *const Redactor, bytes: []const u8) bool {
        for (r.secrets.items) |secret| {
            assert(secret.len > 0);
            if (std.mem.find(u8, bytes, secret) != null) return true;
        }
        return false;
    }
};

fn render(gpa: Allocator, value: anytype, actual: []const u8, known_credentials: []const []const u8, mode: OutputFormat) Allocator.Error![]u8 {
    var redact: Redactor = .{ .gpa = gpa };
    defer redact.deinit();
    try redact.add(actual);
    for (known_credentials) |secret| if (!eql(secret, actual)) try redact.add(secret);
    var buffer = std.Io.Writer.Allocating.init(gpa);
    defer buffer.deinit();
    var json: std.json.Stringify = .{ .writer = &buffer.writer };
    const renderer: Renderer = .{ .redactor = &redact, .writer = &buffer.writer, .json = if (mode == .json) &json else null };
    // Allocating's only write failure is allocator exhaustion.
    renderer.emit(value, 0) catch return error.OutOfMemory;
    return buffer.toOwnedSlice();
}

const Renderer = struct {
    redactor: *const Redactor,
    writer: *std.Io.Writer,
    json: ?*std.json.Stringify,

    fn indent(r: Renderer, depth: usize) std.Io.Writer.Error!void {
        try r.writer.splatByteAll(' ', depth * 2);
    }

    fn printText(r: Renderer, input: []const u8) FormatError!void {
        const masked = if (r.redactor.contains(input)) try cred.redactSecrets(r.redactor.gpa, input, r.redactor.secrets.items) else null;
        defer if (masked) |bytes| r.redactor.gpa.free(bytes);
        const data = masked orelse input;
        const safe = if (std.unicode.utf8ValidateSlice(data)) data else "";
        if (r.json) |json| {
            try json.write(safe);
        } else {
            // Quote untrusted text; ANSI/Unicode terminal controls and embedded
            // newlines cannot forge a heading or affect the terminal.
            try std.json.Stringify.encodeJsonString(safe, .{ .escape_unicode = true }, r.writer);
            try r.writer.writeByte('\n');
        }
    }

    fn printScalar(r: Renderer, value: anytype) FormatError!void {
        if (r.json) |json| {
            try json.write(value);
        } else {
            try std.json.Stringify.value(value, .{}, r.writer);
            try r.writer.writeByte('\n');
        }
    }

    fn emit(r: Renderer, value: anytype, depth: usize) FormatError!void {
        const T = @TypeOf(value);
        if (T == cred.SecretString) return r.printText(cred.redaction_marker);
        if (T == net.RequestDiagnostic) {
            if (r.json == null) {
                try net.formatError(value, r.writer);
                return r.writer.writeByte('\n');
            }
            // Request IDs are untrusted, even if they look syntactically valid.
            return r.emit(.{
                .method = value.method,
                .operation = value.operation,
                .category = value.category,
                .effect = value.effect,
                .http_status = if (value.http_status) |status| @as(?u10, @backingInt(status)) else null,
            }, depth);
        }
        if (T == []const u8 or T == []u8) return r.printText(value);
        switch (@typeInfo(T)) {
            .optional => if (value) |inner| try r.emit(inner, depth) else try r.printScalar(null),
            .bool, .null => try r.printScalar(value),
            .int, .comptime_int => {
                var scratch: [64]u8 = undefined;
                const written = std.fmt.bufPrint(&scratch, "{d}", .{value}) catch unreachable;
                if (r.redactor.contains(written)) {
                    try r.printText(written);
                } else try r.printScalar(value);
            },
            .@"enum", .enum_literal => {
                const label = @tagName(value);
                if (r.json) |json| try json.write(label) else try r.writer.print("{s}\n", .{label});
            },
            .pointer => |p| switch (p.size) {
                .slice => {
                    if (r.json) |json| {
                        try json.beginArray();
                    } else {
                        if (value.len == 0) return r.writer.writeAll("[]\n");
                        if (depth != 0) try r.writer.writeByte('\n');
                    }
                    for (value) |item| {
                        if (r.json == null) {
                            try r.indent(depth);
                            try r.writer.writeAll("- ");
                        }
                        try r.emit(item, depth + 1);
                    }
                    if (r.json) |json| try json.endArray();
                },
                .one => {
                    if (@typeInfo(p.child) == .array and @typeInfo(p.child).array.child == u8) return r.printText(value[0..]);
                    try r.emit(value.*, depth);
                },
                else => @compileError("expected a CI report value, not a raw pointer"),
            },
            .array => if (@typeInfo(T).array.child == u8) try r.printText(&value) else try r.emit(@as([]const @typeInfo(T).array.child, &value), depth),
            .@"struct" => |s| {
                if (r.json) |json| {
                    try json.beginObject();
                } else {
                    if (s.field_names.len == 0) return r.writer.writeAll("{}\n");
                    if (depth != 0) try r.writer.writeByte('\n');
                }
                inline for (s.field_names) |name| {
                    if (r.json) |json| {
                        try json.objectField(name);
                    } else {
                        try r.indent(depth);
                        try r.writer.print("{s}: ", .{name});
                    }
                    try r.emit(@field(value, name), depth + 1);
                }
                if (r.json) |json| try json.endObject();
            },
            else => @compileError("unsupported CI report value: " ++ @typeName(T)),
        }
    }
};

const testing = std.testing;
const ta = testing.allocator;
const mock_base = "https://ci.example.test/organization/Synthetic%20Project/_apis/build/builds";
const run_body =
    \\{"id":42,"buildNumber":"2025.01","definition":{"id":12,"name":"Sample pipeline"},"status":"completed",
    \\ "result":"succeeded","sourceBranch":"refs/heads/example","reason":"individualCI"}
;
const primary_body =
    \\{"id":"primary","records":[
    \\ {"id":"job","type":"Job","identifier":"Build","name":"Build","attempt":2,"state":"completed","result":"succeeded","log":{"id":90},
    \\  "previousAttempts":[{"attempt":1,"timelineId":"HiStOrY","recordId":"job"},{"attempt":1,"timelineId":"missing","recordId":"job"}]},
    \\ {"id":"step","parentId":"job","type":"Task","name":"Compile","identifier":"Build.compile","attempt":1,"result":"succeeded","log":{"id":11},
    \\  "previousAttempts":[{"attempt":1,"timelineId":"history","recordId":"step"}]},
    \\ {"id":"unselected","parentId":"job","type":"Task","log":{"id":999}},
    \\ {"id":"shared","parentId":"job","type":"Task","log":{"id":11}},
    \\ {"id":"unlogged","parentId":"job","type":"Task"}
    \\]}
;
const history_body =
    \\{"id":"history","records":[
    \\ {"id":"job","type":"Job","identifier":"Build","name":"Build","attempt":1,"state":"completed","result":"failed"},
    \\ {"id":"step","parentId":"job","type":"Task","name":"Compile","identifier":"Build.compile","attempt":1,"state":"completed","result":"failed",
    \\  "startTime":"2025-01-01T00:00:00Z","finishTime":"2025-01-01T00:00:17.1250000Z","log":{"id":10,"url":"https://untrusted.example.test/ignored"},
    \\  "issues":[{"type":"error","category":"compile","message":"synthetic failure","data":{"logFileLineNumber":"2","sourcepath":"example.zig"}}]}
    \\]}
;

const MockStep = struct {
    url: []const u8,
    method: Method = .GET,
    status: std.http.Status = .ok,
    body: []const u8 = "",
    expected_payload: ?[]const u8 = null,
    expected_auth: ?[]const u8 = null,
    expected_cap: ?usize = null,
    request_id: []const u8 = "request_1234",
    fail: ?net.FetchError = null,
    download: bool = false,
};
const Mock = struct {
    steps: []const MockStep = &.{},
    calls: usize = 0,
    headers: [1]std.http.Header = undefined,

    fn client(mock: *Mock, auth: providers.Auth) Client {
        return .{ .project = "Synthetic Project", .http_client = .{
            .kind = .azdo,
            .configured_origin = "https://ci.example.test/organization/",
            .auth = auth,
            .transport = .{ .context = mock, .fetch_fn = fetch },
        } };
    }

    fn fetch(context: *anyopaque, gpa: Allocator, op: net.FetchOptions, _: *net.RequestDiagnostic) net.FetchError!providers.Transport.Response {
        const self: *Mock = @ptrCast(@alignCast(context));
        if (self.calls >= self.steps.len) @panic("unexpected CI request or mutation retry");
        const step = self.steps[self.calls];
        self.calls += 1;
        testing.expectEqualStrings(step.url, op.url) catch @panic("incorrect CI URL");
        assert(step.method == op.method and op.max_redirect_hops == 0);
        if (step.expected_cap) |cap| assert(cap == op.max_body_bytes);
        if (step.expected_payload) |payload| {
            testing.expectEqualStrings(payload, op.payload orelse @panic("missing payload")) catch @panic("incorrect mutation body");
        } else assert(op.payload == null);
        var accept: ?[]const u8 = null;
        var auth: ?[]const u8 = null;
        for (op.headers) |header| {
            if (std.ascii.eqlIgnoreCase(header.name, "Accept")) accept = header.value;
            if (std.ascii.eqlIgnoreCase(header.name, "Authorization")) auth = header.value;
        }
        assert(eql(accept.?, if (step.download) "text/plain" else "application/json"));
        if (step.expected_auth) |expected| {
            assert(eql(auth.?, expected));
        } else assert(auth == null);
        if (step.fail) |err| return err;
        self.headers[0] = .{ .name = "x-ms-request-id", .value = step.request_id };
        return .{ .status = step.status, .body = try gpa.dupe(u8, step.body), .headers = &self.headers };
    }
};

fn ok(comptime T: type, response: *const Result(T)) !T {
    if (response.* == .failure) {
        std.debug.print("Unexpected CI diagnostic: {f}\n", .{response.failure});
        return error.TestUnexpectedResult;
    }
    return response.success.value;
}

test "timeline preserves all attempts, issues, and unresolved history references" {
    const parsed = try parseAzdoTimeline(ta, primary_body);
    defer parsed.deinit();
    const tl = parsed.value;
    try testing.expectEqual(@as(usize, 5), tl.records.len);
    try testing.expectEqual(.partial, tl.completeness);
    try testing.expectEqual(@as(usize, 3), tl.gaps.len);
    try testing.expectEqual(.not_loaded, tl.gaps[0].reason);
    try testing.expectEqual(@as(?u32, 2), tl.records[0].attempt);
    try testing.expectEqual(@as(?u32, 1), tl.records[0].previous_attempts[0].attempt);
    try testing.expectEqual(@as(?usize, 0), tl.records[1].job_record);
    try testing.expectEqual(@as(?u64, 11), tl.records[1].log_id);
    try testing.expectError(error.MalformedResponse, parseAzdoTimeline(ta, "{\"records\":[{\"type\":\"Task\"}]}"));

    const duplicated = try parseAzdoTimeline(ta,
        \\{"records":[
        \\ {"id":"j","type":"Job","attempt":1,"state":"completed","result":"failed","startTime":"2025-01-01T00:00:00Z","finishTime":"2025-01-01T00:01:00Z"},
        \\ {"id":"j","type":"Job","attempt":2,"state":"completed","result":"succeeded","startTime":"2025-01-01T00:02:00Z","finishTime":"2025-01-01T00:03:00Z"},
        \\ {"id":"a","type":"Task","parentId":"j","attempt":2,"startTime":"2025-01-01T00:00:10Z"},
        \\ {"id":"a","type":"Task","parentId":"j","attempt":1,"startTime":"2025-01-01T00:02:10Z"},
        \\ {"id":"unknown","type":"Task","parentId":"j"},
        \\ {"id":"loop-a","type":"Task","parentId":"loop-b"},
        \\ {"id":"loop-b","type":"Task","parentId":"loop-a"}]}
    );
    defer duplicated.deinit();
    const rows = duplicated.value.records;
    try testing.expectEqual(@as(usize, 7), rows.len);
    try testing.expectEqual(.failed, rows[0].resultKind());
    try testing.expectEqual(.succeeded, rows[1].resultKind());
    try testing.expectEqual(@as(?usize, 0), rows[2].job_record);
    try testing.expectEqual(@as(?usize, 1), rows[3].job_record);
    for (rows[4..]) |record| try testing.expectEqual(null, record.job_record);
}

test "run view retrieves history once, preserves failed attempt and records safe partial history" {
    var mock: Mock = .{ .steps = &.{
        .{ .url = mock_base ++ "/42?api-version=7.1", .body = run_body },
        .{ .url = mock_base ++ "/42/timeline?api-version=7.1", .body = primary_body },
        .{ .url = mock_base ++ "/42/timeline/HiStOrY?api-version=7.1", .body = history_body },
        .{ .url = mock_base ++ "/42/timeline/missing?api-version=7.1", .status = .not_found, .body = "UNTRUSTED_BODY" },
    } };
    var response = getRunView(mock.client(.anonymous), ta, 42, .{});
    defer response.deinit();
    const view = try ok(RunView, &response);
    const tl = view.timeline;
    try testing.expectEqual(mock.steps.len, mock.calls);
    try testing.expectEqualStrings("success", view.run.conclusion);
    try testing.expectEqual(@as(?u64, 42), tl.build_id);
    try testing.expectEqual(@as(usize, 7), tl.records.len);
    try testing.expectEqual(@as(usize, 2), tl.sources.len);
    try testing.expectEqual(.previous_attempt, tl.sources[1].origin);
    try testing.expectEqual(.succeeded, tl.records[0].resultKind());
    try testing.expectEqual(.failed, tl.records[5].resultKind());
    try testing.expectEqual(@as(?usize, 5), tl.records[6].job_record);
    try testing.expectEqual(@as(?u64, 10), tl.records[6].log_id);
    try testing.expectEqual(@as(?i64, 17_125_000_000), tl.records[6].durationNs());
    try testing.expectEqualStrings("synthetic failure", tl.records[6].issues[0].message);
    try testing.expectEqual(@as(?u64, 2), tl.records[6].issues[0].log_line);
    try testing.expectEqual(.partial, tl.completeness);
    try testing.expectEqual(@as(usize, 1), tl.gaps.len);
    try testing.expectEqual(.not_found, tl.gaps[0].diagnostic.?.http_status.?);
    const json = try response.json(ta, &.{});
    defer ta.free(json);
    const parsed = try parseJson(ta, json);
    defer parsed.deinit();
    try testing.expect(field(parsed.value, "ok").bool);
    try testing.expect(std.mem.find(u8, json, "UNTRUSTED_BODY") == null);
    try testing.expect(std.mem.find(u8, json, "request_1234") == null);
}

test "history limit and invalid history route never issue a speculative request" {
    var mock: Mock = .{ .steps = &.{
        .{ .url = mock_base ++ "/42?api-version=7.1", .body = run_body },
        .{ .url = mock_base ++ "/42/timeline?api-version=7.1", .body =
        \\{"id":"root","records":[{"id":"job","type":"Job","previousAttempts":[
        \\ {"timelineId":"../outside","recordId":"old"},{"timelineId":"valid","recordId":"old"}
        \\]}]}
        },
    } };
    var response = mock.client(.anonymous).getRunView(ta, 42, .{ .max_history_requests = 0 });
    defer response.deinit();
    const view = try ok(RunView, &response);
    try testing.expectEqual(@as(usize, 2), mock.calls);
    try testing.expectEqual(.invalid_reference, view.timeline.gaps[0].reason);
    try testing.expectEqual(.request_limit, view.timeline.gaps[1].reason);
}

test "selective logs deduplicate IDs, retain distinct provenance, and explain caps and failures" {
    const parsed = try parseAzdoTimeline(ta,
        \\{"id":"primary","records":[
        \\ {"id":"j1","type":"Job","attempt":1,"log":{"id":90}},
        \\ {"id":"j2","type":"Job","attempt":2,"log":{"id":91}},
        \\ {"id":"s1","parentId":"j1","type":"Task","attempt":2,"log":{"id":12}},
        \\ {"id":"s2","parentId":"j2","type":"Task","attempt":1,"log":{"id":12}},
        \\ {"id":"s3","parentId":"j1","type":"Task","log":{"id":13}},
        \\ {"id":"s4","parentId":"j2","type":"Task","log":{"id":14}},
        \\ {"id":"s5","parentId":"j2","type":"Task","log":{"id":15}},
        \\ {"id":"s6","parentId":"j2","type":"Task","log":{"id":16}},
        \\ {"id":"unlogged","parentId":"j2","type":"Task"}]}
    );
    defer parsed.deinit();
    var mock: Mock = .{ .steps = &.{
        .{ .url = mock_base ++ "/42/logs/12?api-version=7.1", .body = "one\r\ntwo\nthree\n", .expected_cap = 16, .download = true },
        .{ .url = mock_base ++ "/42/logs/13?api-version=7.1", .status = .not_found, .body = "private raw error", .download = true },
        .{ .url = mock_base ++ "/42/logs/14?api-version=7.1", .fail = error.BodyTooLarge, .download = true },
    } };
    var response = mock.client(.anonymous).fetchStepLogs(ta, parsed.value, 42, &.{ 2, 3, 4, 5, 6, 8, 0, 100, 2 }, .{
        .max_bytes_per_log = 16,
        .max_lines_per_log = 2,
        .max_requests = 3,
    });
    defer response.deinit();
    const logs = try ok(StepLogs, &response);
    try testing.expectEqual(@as(usize, 3), mock.calls);
    try testing.expectEqual(@as(usize, 8), logs.selections.len);
    try testing.expectEqual(@as(usize, 4), logs.logs.len);
    try testing.expectEqual(logs.selections[0].log_index, logs.selections[1].log_index);
    try testing.expectEqual(@as(?u32, 1), logs.selections[0].record.?.job_attempt);
    try testing.expectEqual(@as(?u32, 2), logs.selections[0].record.?.task_attempt);
    try testing.expectEqual(@as(?u32, 2), logs.selections[1].record.?.job_attempt);
    try testing.expectEqual(.line_limit, logs.logs[0].status);
    try testing.expectEqual(@as(usize, 9), logs.logs[0].retained_bytes);
    try testing.expectEqualStrings("one", logs.logs[0].lines[0].text);
    try testing.expectEqual(@as(usize, 2), logs.logs[0].lines[1].number);
    try testing.expectEqual(.not_found, logs.logs[1].diagnostic.?.http_status.?);
    try testing.expectEqual(.byte_limit, logs.logs[2].status);
    try testing.expectEqual(.body_too_large, logs.logs[2].diagnostic.?.category.?);
    try testing.expectEqual(.request_limit, logs.logs[3].status);
    try testing.expectEqual(.no_log_reference, logs.selections[5].status);
    try testing.expectEqual(.not_step, logs.selections[6].status);
    try testing.expectEqual(.invalid_record, logs.selections[7].status);
    try testing.expect(!logs.complete);
    const report = try analyzeSilence(ta, parsed.value, &.{ 2, 3, 4, 5, 6, 7, 8, 0, 3 }, logs, .{});
    defer report.deinit();
    try testing.expectEqual(@as(usize, 7), report.value.rows.len);
    try testing.expect(!report.value.logs_complete);
    try testing.expectEqual(.no_timestamps, report.value.rows[0].status);
    try testing.expectEqual(.log_unavailable, report.value.rows[2].status);
    try testing.expectEqual(.not_started, report.value.rows[6].status);
}

test "list and confirmed mutations route once with bounded responses and verified IDs" {
    var mock: Mock = .{ .steps = &.{
        .{ .url = mock_base ++ "?api-version=7.1&$top=1&queryOrder=queueTimeDescending", .body = "{\"value\":[" ++ run_body ++ "]}" },
        .{ .url = mock_base ++ "/42?api-version=7.1", .body = run_body },
        .{ .url = mock_base ++ "?api-version=7.1", .method = .POST, .expected_payload = "{\"definition\":{\"id\":12},\"sourceBranch\":\"refs/heads/example\"}", .body = "{\"id\":43,\"status\":\"notStarted\"}" },
        .{ .url = mock_base ++ "/42?api-version=7.1", .method = .PATCH, .expected_payload = "{\"status\":\"cancelling\"}", .status = .accepted },
        .{ .url = mock_base ++ "?api-version=7.1", .method = .POST, .expected_payload = "{\"definition\":{\"id\":12},\"sourceBranch\":\"refs/tags/example\",\"templateParameters\":{\"flag\":\"a\\\"b\"}}", .body = "{\"id\":44,\"definition\":{\"id\":12}}" },
    } };
    const client = mock.client(.anonymous);
    var listed = client.listRuns(ta, 1);
    defer listed.deinit();
    const page = try ok(providers.Page(WorkflowRun), &listed);
    try testing.expect(page.truncated);
    try testing.expectEqual(@as(u64, 42), page.items[0].id);
    try testing.expectEqualStrings("push", page.items[0].event);
    var rerun = client.rerunBuild(ta, 42, true);
    defer rerun.deinit();
    const queued = try ok(WriteOutcome, &rerun);
    try testing.expectEqual(@as(?u64, 42), queued.source_build_id);
    try testing.expectEqual(@as(u64, 43), queued.build_id);
    try testing.expectEqualStrings("queued", queued.queued.?.status);
    var canceled = client.cancelBuild(ta, 42, true);
    defer canceled.deinit();
    const receipt = try ok(WriteOutcome, &canceled);
    try testing.expect(receipt.requested_cancellation);
    try testing.expectEqual(@as(u10, 202), receipt.http_status);
    var dispatched = client.dispatchBuild(ta, .{ .definition_id = 12, .ref = "refs/tags/example", .inputs = &.{.{ .name = "flag", .value = "a\"b" }} }, true);
    defer dispatched.deinit();
    try testing.expectEqual(@as(u64, 44), (try ok(WriteOutcome, &dispatched)).build_id);
    try testing.expectEqual(mock.steps.len, mock.calls);
}

test "write confirmation and origin checks precede any call; uncertain writes are not replayed" {
    var mock: Mock = .{};
    var token = try cred.SecretString.init(ta, "synthetic-token1234");
    defer token.deinit();
    const client = mock.client(.{ .token = &token });
    var rerun = client.rerunBuild(ta, 42, false);
    defer rerun.deinit();
    var cancel = client.cancelBuild(ta, 42, false);
    defer cancel.deinit();
    var dispatch = client.dispatchBuild(ta, .{ .definition_id = 12, .ref = "example" }, false);
    defer dispatch.deinit();
    for ([_]net.RequestDiagnostic{ rerun.failure, cancel.failure, dispatch.failure }) |diag| {
        try testing.expectEqual(.invalid_request, diag.category.?);
        try testing.expectEqual(.not_sent, diag.effect);
    }
    var insecure = client;
    insecure.http_client.configured_origin = "http://ci.example.test/organization";
    var denied = insecure.cancelBuild(ta, 42, true);
    defer denied.deinit();
    try testing.expectEqual(.invalid_request, denied.failure.category.?);
    try testing.expectEqual(.not_sent, denied.failure.effect);
    try testing.expectEqual(@as(usize, 0), mock.calls);

    mock.steps = &.{.{ .url = mock_base ++ "?api-version=7.1", .method = .POST, .expected_payload = "{\"definition\":{\"id\":12},\"sourceBranch\":\"refs/heads/example\"}", .fail = error.ReceiveFailed }};
    var lost = mock.client(.anonymous).dispatchBuild(ta, .{ .definition_id = 12, .ref = "example" }, true);
    defer lost.deinit();
    try testing.expectEqual(@as(usize, 1), mock.calls);
    try testing.expectEqual(.POST, lost.failure.method);
    try testing.expectEqual(.transport, lost.failure.category.?);
    try testing.expectEqual(.unknown, lost.failure.effect);
}

test "unsafe error bodies, URLs, and reflected credentials never enter diagnostics or formatters" {
    const token_value = "synthetic-token1234";
    const auth = "Basic OnN5bnRoZXRpYy10b2tlbjEyMzQ=";
    var token = try cred.SecretString.init(ta, token_value);
    defer token.deinit();
    var mock: Mock = .{ .steps = &.{
        .{ .url = mock_base ++ "/42?api-version=7.1", .method = .PATCH, .status = .forbidden, .expected_auth = auth, .expected_payload = "{\"status\":\"cancelling\"}", .request_id = token_value, .body = "RAW SECRET TEXT" },
        .{ .url = mock_base ++ "?api-version=7.1&$top=2&queryOrder=queueTimeDescending", .expected_auth = auth, .body = "{\"value\":[{\"id\":42,\"definition\":{\"id\":12,\"name\":\"" ++ token_value ++ "\\u001b[0m\"},\"url\":\"" ++ auth ++ "\"}]}" },
    } };
    const client = mock.client(.{ .token = &token });
    var denied = client.cancelBuild(ta, 42, true);
    defer denied.deinit();
    try testing.expectEqual(.forbidden, denied.failure.http_status.?);
    try testing.expectEqual(.unknown, denied.failure.effect);
    try testing.expectEqual(null, denied.failure.request_id);
    const diag_json = try denied.json(ta, &.{});
    defer ta.free(diag_json);
    try testing.expectEqualStrings("{\"ok\":false,\"diagnostic\":{\"method\":\"PATCH\",\"operation\":\"update\",\"category\":\"http_status\",\"effect\":\"unknown\",\"http_status\":403}}", diag_json);
    const diag_text = try denied.text(ta, &.{});
    defer ta.free(diag_text);
    try testing.expectEqualStrings("HTTP PATCH update: http_status (effect=unknown, status=403)\n", diag_text);

    var listed = client.listRuns(ta, 2);
    defer listed.deinit();
    _ = try ok(providers.Page(WorkflowRun), &listed);
    const json = try listed.json(ta, &.{});
    defer ta.free(json);
    try testing.expect(std.mem.find(u8, json, token_value) == null);
    try testing.expect(std.mem.find(u8, json, auth["Basic ".len..]) == null);
    try testing.expect(std.mem.find(u8, json, "[redacted]") != null);
    const plain = try listed.text(ta, &.{});
    defer ta.free(plain);
    try testing.expect(std.mem.find(u8, plain, token_value) == null);
    try testing.expect(std.mem.findScalar(u8, plain, 0x1b) == null);
    try testing.expect(std.mem.find(u8, plain, "\\u001b") != null);
}

test "silence preserves strict nanosecond finish boundaries and sorts observations, not diagnoses" {
    const parsed = try parseAzdoTimeline(ta,
        \\{"id":"root","records":[
        \\ {"id":"before","type":"Task","state":"completed","startTime":"2025-01-01T00:00:00Z","finishTime":"2025-01-01T00:00:11Z","log":{"id":12}},
        \\ {"id":"at","type":"Task","state":"completed","startTime":"2025-01-01T00:00:00Z","finishTime":"2025-01-01T00:00:11Z","log":{"id":13}},
        \\ {"id":"running","type":"Task","state":"inProgress","startTime":"2025-01-01T00:00:00Z","log":{"id":14}},
        \\ {"id":"nooutput","type":"Task","state":"completed","startTime":"2025-01-01T00:00:00Z","finishTime":"2025-01-01T00:00:02Z","log":{"id":15}},
        \\ {"id":"skipped","type":"Task","result":"skipped","log":{"id":999}}
        \\]}
    );
    defer parsed.deinit();
    var mock: Mock = .{ .steps = &.{
        .{ .url = mock_base ++ "/42/logs/12?api-version=7.1", .body = "2025-01-01T00:00:01.000000000Z started\n2025-01-01T00:00:10.999999999Z still interior", .download = true },
        .{ .url = mock_base ++ "/42/logs/13?api-version=7.1", .body = "2025-01-01T00:00:01Z started\n2025-01-01T00:00:11Z ##[error]cancelled", .download = true },
        .{ .url = mock_base ++ "/42/logs/14?api-version=7.1", .body = "2025-01-01T00:00:01Z still running\n", .download = true },
        .{ .url = mock_base ++ "/42/logs/15?api-version=7.1", .download = true },
    } };
    var logs_result = mock.client(.anonymous).fetchStepLogs(ta, parsed.value, 42, &.{ 0, 1, 2, 3 }, .{});
    defer logs_result.deinit();
    const logs = try ok(StepLogs, &logs_result);
    const now = epochNs("2025-01-01T00:00:20Z").?;
    const strict = try analyzeSilence(ta, parsed.value, &.{ 4, 3, 2, 1, 0 }, logs, .{ .observed_at_ns = now });
    defer strict.deinit();
    const rows = strict.value.rows;
    try testing.expectEqual(@as(usize, 5), rows.len);
    try testing.expect(strict.value.logs_complete);
    try testing.expectEqualStrings("running", rows[0].record.record_id);
    try testing.expectEqual(.running, rows[0].gap.?.kind);
    try testing.expectEqual(@as(i64, 19_000_000_000), rows[0].gap.?.duration_ns);
    try testing.expectEqual(.trailing, rows[1].gap.?.kind);
    try testing.expectEqual(.log_line, rows[1].gap.?.to.kind);
    try testing.expectEqual(@as(?usize, 2), rows[1].gap.?.to.line_number);
    try testing.expectEqual(.interior, rows[2].gap.?.kind);
    try testing.expectEqual(@as(i64, 9_999_999_999), rows[2].gap.?.duration_ns);
    try testing.expectEqual(.entire, rows[3].gap.?.kind);
    try testing.expectEqual(.skipped, rows[4].status);
    try testing.expectEqual(null, rows[4].gap);
    const relaxed = try analyzeSilence(ta, parsed.value, &.{0}, logs, .{ .finish_boundary_tolerance_ns = 1 });
    defer relaxed.deinit();
    try testing.expectEqual(.trailing, relaxed.value.rows[0].gap.?.kind);
    try testing.expect(relaxed.value.rows[0].gap.?.finish_boundary_tolerance_used);
    try testing.expectEqual(rows[2].gap.?.duration_ns, relaxed.value.rows[0].gap.?.duration_ns);
    const json = try formatJson(ta, strict.value, &.{});
    defer ta.free(json);
    try testing.expect(std.mem.find(u8, json, "not proof of a hang") != null);
    try testing.expectError(error.InvalidSelection, analyzeSilence(ta, parsed.value, &.{500}, logs, .{}));
}

test "silence does not cross unknown output, discontinuities, or a partial end" {
    const parsed = try parseAzdoTimeline(ta,
        \\{"records":[{"id":"task","type":"Task","state":"completed","startTime":"2025-01-01T00:00:00Z","finishTime":"2025-01-01T00:10:00Z","log":{"id":1}}]}
    );
    defer parsed.deinit();
    const row = parsed.value.records[0];
    const p = provenance(parsed.value, 0);
    const incomplete: RetrievedLog = .{ .id = 1, .status = .line_limit, .lines = &.{
        .{ .number = 1, .text = "untimed before first timestamp" },
        .{ .number = 2, .text = "2025-01-01T00:01:00Z first" },
        .{ .number = 3, .text = "2025-02-31T00:01:00Z malformed" },
        .{ .number = 4, .text = "2025-01-01T00:02:00Z later" },
        .{ .number = 5, .text = "2025-01-01T00:01:59Z out of order" },
        .{ .number = 6, .text = "2025-01-01T00:03:00Z later" },
        .{ .number = 8, .text = "2025-01-01T00:04:00Z after missing line" },
        .{ .number = 9, .text = "2025-01-01T00:04:01Z an observed second" },
    } };
    const measured = measure(row, p, incomplete, .{});
    try testing.expectEqual(.interior, measured.gap.?.kind);
    try testing.expectEqual(@as(?usize, 8), measured.gap.?.from.line_number);
    try testing.expectEqual(@as(i64, 1_000_000_000), measured.gap.?.duration_ns);
    try testing.expectEqual(@as(usize, 1), measured.invalid_timestamps);
    try testing.expectEqual(@as(usize, 1), measured.untimed_lines);
    try testing.expectEqual(@as(usize, 1), measured.out_of_order);
    try testing.expectEqual(@as(usize, 1), measured.discontinuities);
    const skew = measure(row, p, .{ .id = 1, .status = .complete, .lines = &.{
        .{ .number = 1, .text = "2024-12-31T23:59:59Z start clock skew" },
        .{ .number = 2, .text = "2025-01-01T00:10:05Z finish clock skew" },
    } }, .{});
    try testing.expect(skew.start_skew and skew.output_after_finish);
    try testing.expectEqual(.trailing, skew.gap.?.kind);
    const leading = measure(row, p, .{ .id = 1, .status = .line_limit, .lines = &.{
        .{ .number = 1, .text = "2025-01-01T00:00:05Z leading" },
    } }, .{});
    try testing.expectEqual(.leading, leading.gap.?.kind);
    try testing.expectEqual(@as(?i64, 0), epochNs("1970-01-01T01:00:00+01:00"));
    try testing.expectEqual(@as(?i64, -1), epochNs("1969-12-31T23:59:59.999999999Z"));
    try testing.expectEqual(null, epochNs("2025-01-01T00:00:00.1234567890Z"));
}

fn findComparison(report: JobComparison, id: []const u8, comptime side: enum { left, right }) ComparisonRow {
    for (report.rows) |row| {
        const candidates = @field(row, @tagName(side));
        for (candidates) |step| if (eql(step.record.record_id, id)) return row;
    }
    @panic("fixture row missing from comparison");
}

test "job comparison is pinned, refuses misleading identity matches, and retains skipped/unmatched steps" {
    const parsed = try parseAzdoTimeline(ta,
        \\{"records":[
        \\ {"id":"old","type":"Job","name":"Build","identifier":"old-group","attempt":1,"result":"failed"},
        \\ {"id":"new","type":"Job","name":"Build","identifier":"new-group","attempt":2,"result":"succeeded"},
        \\ {"id":"left-weak","parentId":"old","type":"Task","name":"Weak","task":{"id":"impl"}},
        \\ {"id":"left-compile","parentId":"old","type":"Task","name":"Compile","identifier":"old-group.compile","result":"failed","startTime":"2025-01-01T00:00:00Z","finishTime":"2025-01-01T00:00:04Z"},
        \\ {"id":"right-compile","parentId":"new","type":"Task","name":"Renamed","identifier":"new-group.compile","result":"succeeded","startTime":"2025-01-01T00:00:00Z","finishTime":"2025-01-01T00:00:07Z"},
        \\ {"id":"right-weak","parentId":"new","type":"Task","name":"Weak","task":{"id":"impl"}},
        \\ {"id":"left-skip","parentId":"old","type":"Task","name":"Only displayed left","refName":"explicit","result":"skipped"},
        \\ {"id":"right-skip","parentId":"new","type":"Task","name":"Only displayed right","refName":"explicit","result":"succeeded"},
        \\ {"id":"left-dup1","parentId":"old","type":"Task","identifier":"old-group.dupe"},
        \\ {"id":"left-dup2","parentId":"old","type":"Task","identifier":"old-group.dupe"},
        \\ {"id":"right-dup1","parentId":"new","type":"Task","identifier":"new-group.dupe"},
        \\ {"id":"left-name","parentId":"old","type":"Task","name":"Name only","refName":"SampleTask1","task":{"name":"SampleTask"}},
        \\ {"id":"right-name","parentId":"new","type":"Task","name":"Name only","refName":"SampleTask1","task":{"name":"SampleTask"}},
        \\ {"id":"left-conflict","parentId":"old","type":"Task","name":"Same name","identifier":"old-group.identity-a","refName":"same"},
        \\ {"id":"right-conflict","parentId":"new","type":"Task","name":"Same name","identifier":"new-group.identity-b","refName":"same"},
        \\ {"id":"left-last","parentId":"old","type":"Task","name":"Fallback","task":{"id":"other"}},
        \\ {"id":"right-last","parentId":"new","type":"Task","name":"Fallback","task":{"id":"other"}},
        \\ {"id":"left-name-conflict","parentId":"old","type":"Task","name":"Different implementations","task":{"id":"one"}},
        \\ {"id":"right-name-conflict","parentId":"new","type":"Task","name":"Different implementations","task":{"id":"two"}}
        \\]}
    );
    defer parsed.deinit();
    const left = JobAttempt{ .timeline = parsed.value, .job_record = 0 };
    const right = JobAttempt{ .timeline = parsed.value, .job_record = 1 };
    const compared = try compareJobAttempts(ta, left, right);
    defer compared.deinit();
    const report = compared.value;
    try testing.expectEqual(@as(?u32, 1), report.left.record.job_attempt);
    try testing.expectEqual(@as(?u32, 2), report.right.record.job_attempt);
    const compile_row = findComparison(report, "left-compile", .left);
    try testing.expectEqual(.matched, compile_row.status);
    try testing.expectEqual(.identifier, compile_row.evidence);
    try testing.expectEqual(@as(?i64, 3_000_000_000), compile_row.duration_delta_ns);
    try testing.expectEqualStrings("succeeded", compile_row.result_transition.?.right);
    try testing.expectEqual(true, compile_row.order_consistent.?);
    const weak = findComparison(report, "left-weak", .left);
    try testing.expectEqual(.ambiguous, weak.status);
    try testing.expectEqual(.order_conflict, weak.note);
    try testing.expectEqual(null, weak.result_transition);
    const skipped = findComparison(report, "left-skip", .left);
    try testing.expectEqual(.skipped, skipped.status);
    try testing.expectEqual(.ref_name, skipped.evidence);
    try testing.expectEqual(null, skipped.duration_delta_ns);
    try testing.expectEqual(.skipped, skipped.left[0].timing);
    const duplicate = findComparison(report, "left-dup2", .left);
    try testing.expectEqual(.ambiguous, duplicate.status);
    try testing.expectEqual(.duplicate_identity, duplicate.note);
    try testing.expectEqual(@as(usize, 2), duplicate.left.len);
    try testing.expectEqual(@as(usize, 1), duplicate.right.len);
    try testing.expectEqual(.name_only, findComparison(report, "right-name", .right).evidence);
    try testing.expectEqual(.unmatched_left, findComparison(report, "left-conflict", .left).status);
    try testing.expectEqual(.unmatched_right, findComparison(report, "right-conflict", .right).status);
    try testing.expectEqual(.conflicting_identity, findComparison(report, "right-name-conflict", .right).note);
    try testing.expectEqual(.task_and_name, findComparison(report, "right-last", .right).evidence);
    try testing.expectEqual(.matched, findComparison(report, "right-last", .right).status);
    try testing.expect(isGeneratedRefName("SampleTask", "SampleTask"));
    try testing.expect(!isGeneratedRefName("SampleTaskA", "SampleTask"));
    const text_report = try formatText(ta, report, &.{"identity-b"});
    defer ta.free(text_report);
    try testing.expect(std.mem.find(u8, text_report, "identity-b") == null);
    try testing.expect(std.mem.find(u8, text_report, "status: unmatched_right") != null);
    try testing.expectError(error.InvalidSelection, compareJobAttempts(ta, left, .{ .timeline = parsed.value, .job_record = 2 }));
}

test "rerun never trusts an unchanged or malformed queue receipt, even on HTTP success" {
    var mock: Mock = .{ .steps = &.{
        .{ .url = mock_base ++ "/42?api-version=7.1", .body = run_body },
        .{ .url = mock_base ++ "?api-version=7.1", .method = .POST, .expected_payload = "{\"definition\":{\"id\":12},\"sourceBranch\":\"refs/heads/example\"}", .body = run_body },
    } };
    var response = mock.client(.anonymous).rerunBuild(ta, 42, true);
    defer response.deinit();
    try testing.expectEqual(.response_body, response.failure.category.?);
    try testing.expectEqual(.unknown, response.failure.effect);
    try testing.expectEqual(.POST, response.failure.method);
    try testing.expectEqual(.ok, response.failure.http_status.?);
    try testing.expectEqual(@as(usize, 2), mock.calls);
}

test "stored auth is origin-bound and a snapshot cannot be used to address a different project" {
    const secret = "synthetic-token1234";
    const auth = "Basic OnN5bnRoZXRpYy10b2tlbjEyMzQ=";
    var store = cred.MemoryStore.init(ta);
    defer store.deinit();
    try store.set("example-account", secret);
    var accesses: usize = 0;
    var mock: Mock = .{ .steps = &.{
        .{ .url = mock_base ++ "/42?api-version=7.1", .body = run_body, .expected_auth = auth },
        .{ .url = mock_base ++ "/42/timeline?api-version=7.1", .status = .no_content, .expected_auth = auth },
    } };
    var client = mock.client(.{ .stored = .{
        .store = store.asStore(),
        .account = "example-account",
        .audit = .{ .context = &accesses, .callback = struct {
            fn audit(context: ?*anyopaque, event: cred.AuditEvent) void {
                assert(event == .access);
                const count: *usize = @ptrCast(@alignCast(context.?));
                count.* += 1;
            }
        }.audit },
    } });
    var view = client.getRunView(ta, 42, .{});
    defer view.deinit();
    const snapshot = (try ok(RunView, &view)).timeline;
    try testing.expectEqual(@as(usize, 1), accesses);
    try testing.expectEqual(@as(usize, 0), snapshot.records.len);
    client.project = "Different project";
    var denied = client.fetchStepLogs(ta, snapshot, 42, &.{0}, .{});
    defer denied.deinit();
    try testing.expectEqual(.invalid_request, denied.failure.category.?);
    try testing.expectEqual(.not_sent, denied.failure.effect);
    try testing.expectEqual(@as(usize, 1), accesses);
    try testing.expectEqual(@as(usize, 2), mock.calls);
}

test "standalone formatters mask URL-encoded and overlapping credential values before escaping" {
    const raw = "test[]-token";
    const upper = "test%5B%5D-token";
    const lower = "test%5b%5d-token";
    const value = .{ .description = raw ++ " " ++ upper ++ " " ++ lower ++ " a\"bcd" };
    const credentials: []const []const u8 = &.{ raw, "a\"b", "bcd" };
    const json = try formatJson(ta, value, credentials);
    defer ta.free(json);
    const parsed = try parseJson(ta, json);
    defer parsed.deinit();
    try testing.expectEqualStrings("[redacted] [redacted] [redacted] [redacted]", field(parsed.value, "description").string);
}
