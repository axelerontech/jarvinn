//! Pull-request workflow. Git, provider authentication/transport and database
//! lifetimes are controlled by the caller; no shell or CLI scraping is needed.
const std = @import("std");
const git = @import("git");
const sqlite = @import("sqlite.zig");
const providers = @import("providers.zig");
const cred = @import("cred.zig");
const net = @import("net");
const Allocator = std.mem.Allocator;
const assert = std.debug.assert;
fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

pub const Repository = struct {
    provider: providers.ProviderKind,
    /// A canonical repository identity, not a local clone path or basename.
    /// Use canonicalRepository for provider-backed workflows.
    repo: []const u8,
};

pub const TrackedPr = struct {
    provider: providers.ProviderKind,
    repo: []const u8,
    pr_id: i64,
    branch: []const u8 = "",
    issue_id: []const u8 = "",
    url: []const u8 = "",
    status: []const u8 = "",
    created_at: []const u8 = "",
};

pub const Lookup = union(enum) {
    issue_id: []const u8,
    branch: []const u8,
    pr_id: i64,
};

fn Owned(comptime T: type) type {
    return struct {
        value: T,
        arena: std.heap.ArenaAllocator,

        pub fn deinit(self: *@This()) void {
            self.arena.deinit();
            self.* = undefined;
        }
    };
}

const select_rows = "SELECT pr_id, branch, issue_id, url, status, created_at FROM pr_tracking WHERE provider = ?1 AND repo = ?2";
const closed_status = "lower(status) IN ('closed','merged','completed','abandoned','declined','rejected')";

fn bindRepository(stmt: *const sqlite.Stmt, repo: Repository) !void {
    if (!validText(repo.repo) or repo.provider == .jira) return error.InvalidRepository;
    try stmt.bindText(1, @tagName(repo.provider));
    try stmt.bindText(2, repo.repo);
}

fn readTracked(stmt: *const sqlite.Stmt, allocator: Allocator, repo: Repository) !TrackedPr {
    const id = stmt.columnInt(0);
    assert(id > 0);
    return .{
        .provider = repo.provider,
        .repo = repo.repo,
        .pr_id = id,
        .branch = try allocator.dupe(u8, try stmt.columnText(1)),
        .issue_id = try allocator.dupe(u8, try stmt.columnText(2)),
        .url = try allocator.dupe(u8, try stmt.columnText(3)),
        .status = try allocator.dupe(u8, try stmt.columnText(4)),
        .created_at = try allocator.dupe(u8, try stmt.columnText(5)),
    };
}

/// Results own all strings. Branch and issue lookups return every exact match
/// (there can be more than one historical PR); ID lookups return at most one.
pub fn lookupTracked(db: *const sqlite.Db, allocator: Allocator, repo: Repository, key: Lookup) !Owned([]const TrackedPr) {
    const query = switch (key) {
        .issue_id => select_rows ++ " AND issue_id = ?3 ORDER BY pr_id DESC",
        .branch => select_rows ++ " AND branch = ?3 ORDER BY pr_id DESC",
        .pr_id => select_rows ++ " AND pr_id = ?3",
    };
    var stmt = try db.prepare(query);
    defer stmt.finalize();
    try bindRepository(&stmt, repo);
    switch (key) {
        .issue_id, .branch => |key_text| {
            if (!validText(key_text)) return error.InvalidLookup;
            try stmt.bindText(3, key_text);
        },
        .pr_id => |id| {
            if (id <= 0) return error.InvalidPullRequestId;
            try stmt.bindInt(3, id);
        },
    }
    return readRows(&stmt, allocator, repo);
}

pub fn listTracked(db: *const sqlite.Db, allocator: Allocator, repo: Repository) !Owned([]const TrackedPr) {
    var stmt = try db.prepare(select_rows ++ " ORDER BY pr_id DESC");
    defer stmt.finalize();
    try bindRepository(&stmt, repo);
    return readRows(&stmt, allocator, repo);
}

fn readRows(stmt: *sqlite.Stmt, allocator: Allocator, repo: Repository) !Owned([]const TrackedPr) {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const out = arena.allocator();
    const owned_repo: Repository = .{ .provider = repo.provider, .repo = try out.dupe(u8, repo.repo) };
    var rows: std.ArrayList(TrackedPr) = .empty;
    while (try stmt.step() == .row) try rows.append(out, try readTracked(stmt, out, owned_repo));
    return .{ .value = try rows.toOwnedSlice(out), .arena = arena };
}

const insert = "INSERT INTO pr_tracking(provider,repo,pr_id,branch,issue_id,url,status,created_at) " ++
    "VALUES(?1,?2,?3,?4,?5,?6,?7,coalesce(nullif(?8,''),CURRENT_TIMESTAMP))";

fn store(db: *const sqlite.Db, pr: TrackedPr, comptime update: bool) !void {
    if (pr.pr_id <= 0) return error.InvalidPullRequestId;
    if (pr.branch.len != 0) try validateBranchName(pr.branch);
    for ([_][]const u8{ pr.issue_id, pr.url, pr.status, pr.created_at }) |value| {
        if (value.len != 0 and !validText(value)) return error.InvalidTrackingData;
    }
    var stmt = try db.prepare(insert ++ if (update)
        " ON CONFLICT(provider,repo,pr_id) DO UPDATE SET branch=excluded.branch, issue_id=excluded.issue_id," ++
            " url=excluded.url, status=excluded.status"
    else
        "");
    defer stmt.finalize();
    try bindRepository(&stmt, .{ .provider = pr.provider, .repo = pr.repo });
    try stmt.bindInt(3, pr.pr_id);
    try stmt.bindText(4, pr.branch);
    try stmt.bindText(5, pr.issue_id);
    try stmt.bindText(6, pr.url);
    try stmt.bindText(7, pr.status);
    try stmt.bindText(8, pr.created_at);
    if (try stmt.step() != .done) unreachable;
    assert(db.changes() == 1);
}

/// Insert exactly this scoped PR; conflicts leave the existing row intact.
pub fn trackPr(db: *const sqlite.Db, pr: TrackedPr) !void {
    return store(db, pr, false);
}

/// Explicitly link an existing PR, or update exactly that PR's link and status.
pub fn linkPr(db: *const sqlite.Db, pr: TrackedPr) !void {
    return store(db, pr, true);
}

pub fn forgetPr(db: *const sqlite.Db, repo: Repository, pr_id: i64) !bool {
    if (pr_id <= 0) return error.InvalidPullRequestId;
    var stmt = try db.prepare("DELETE FROM pr_tracking WHERE provider = ?1 AND repo = ?2 AND pr_id = ?3");
    defer stmt.finalize();
    try bindRepository(&stmt, repo);
    try stmt.bindInt(3, pr_id);
    if (try stmt.step() != .done) unreachable;
    assert(db.changes() <= 1);
    return db.changes() == 1;
}

/// Prune locally recorded terminal statuses only. Missing, unknown and open
/// statuses are retained; a missing remote PR is not evidence that it closed.
pub fn pruneClosed(db: *const sqlite.Db, repo: Repository) !usize {
    var stmt = try db.prepare("DELETE FROM pr_tracking WHERE provider = ?1 AND repo = ?2 AND " ++ closed_status);
    defer stmt.finalize();
    try bindRepository(&stmt, repo);
    if (try stmt.step() != .done) unreachable;
    return @intCast(db.changes());
}

fn hasDuplicate(db: *const sqlite.Db, repo: Repository, issue_id: []const u8, branch: []const u8) !bool {
    var stmt = try db.prepare("SELECT 1 FROM pr_tracking WHERE provider = ?1 AND repo = ?2" ++
        " AND (issue_id = ?3 OR branch = ?4) AND NOT (" ++ closed_status ++ ") LIMIT 1");
    defer stmt.finalize();
    try bindRepository(&stmt, repo);
    try stmt.bindText(3, issue_id);
    try stmt.bindText(4, branch);
    return try stmt.step() == .row;
}

fn validText(value: []const u8) bool {
    if (std.mem.trim(u8, value, " \t\r\n").len == 0 or !std.unicode.utf8ValidateSlice(value)) return false;
    for (value) |c| if (std.ascii.isControl(c)) return false;
    return true;
}

pub fn validateBranchName(name: []const u8) error{InvalidBranch}!void {
    if (name.len == 0 or name.len > 255 or name[0] == '-' or name[name.len - 1] == '.' or
        eql(name, "HEAD") or eql(name, "@") or std.mem.find(u8, name, "..") != null or
        std.mem.find(u8, name, "@{") != null or !std.unicode.utf8ValidateSlice(name)) return error.InvalidBranch;
    for (name) |c| {
        if (c <= ' ' or c == 127 or std.mem.indexOfScalar(u8, "~^:?*[\\", c) != null) return error.InvalidBranch;
    }
    var parts = std.mem.splitScalar(u8, name, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or part[0] == '.' or std.mem.endsWith(u8, part, ".lock")) return error.InvalidBranch;
    }
}

fn slugInto(buf: []u8, input: []const u8) []const u8 {
    var len: usize = 0;
    var separator = false;
    for (input) |c| {
        if (std.ascii.isAlphanumeric(c)) {
            const gap = separator and len != 0;
            if (buf.len - len <= @intFromBool(gap)) break;
            if (gap) {
                buf[len] = '-';
                len += 1;
            }
            buf[len] = std.ascii.toLower(c);
            len += 1;
            separator = false;
        } else separator = true;
    }
    return buf[0..len];
}

/// Caller owns the branch name. Preserve the entire validated issue ID,
/// avoiding collisions through truncation or punctuation replacement.
pub fn slugifyBranchName(allocator: Allocator, issue_id: []const u8, title: []const u8) ![]u8 {
    if (issue_id.len == 0 or issue_id.len > 64) return error.InvalidIssueId;
    for (issue_id) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return error.InvalidIssueId;
    var buf: [64]u8 = undefined;
    const slug = slugInto(&buf, title);
    const name = if (slug.len == 0)
        try std.fmt.allocPrint(allocator, "issue/{s}", .{issue_id})
    else
        try std.fmt.allocPrint(allocator, "issue/{s}/{s}", .{ issue_id, slug });
    validateBranchName(name) catch unreachable;
    return name;
}

pub fn generatePrTitle(allocator: Allocator, issue_id: []const u8, title: []const u8, kind: []const u8) ![]u8 {
    if (!validText(issue_id) or !validText(title) or (kind.len != 0 and !validText(kind))) return error.InvalidTitle;
    return if (kind.len == 0)
        std.fmt.allocPrint(allocator, "[{s}] {s}", .{ issue_id, title })
    else
        std.fmt.allocPrint(allocator, "{s}: [{s}] {s}", .{ kind, issue_id, title });
}

pub const Git = struct {
    runner: git.Runner,
    cwd: []const u8,

    fn checked(self: Git, a: Allocator, args: []const []const u8) !git.RunResult {
        const result = try self.runner.run(a, self.cwd, args);
        errdefer result.deinit(a);
        if (!result.term.success()) return error.CommandFailed;
        return result;
    }

    /// Create and switch to a new branch at HEAD. An existing name is an error.
    pub fn createIssueBranch(self: Git, a: Allocator, issue_id: []const u8, title: []const u8) ![]u8 {
        const branch = try slugifyBranchName(a, issue_id, title);
        errdefer a.free(branch);
        const result = try self.checked(a, &.{ "switch", "--no-guess", "-c", branch });
        result.deinit(a);
        return branch;
    }

    pub fn checkoutIssueBranch(self: Git, a: Allocator, branch: []const u8) !void {
        try validateBranchName(branch);
        const result = try self.checked(a, &.{ "switch", "--no-guess", "--", branch });
        result.deinit(a);
    }

    pub const CommitScope = enum { staged, stage_all };

    /// Never stages extra files unless explicitly requested. Git performs the
    /// commit (without --allow-empty) and can still reject conflicts/hooks.
    pub fn commitChanges(self: Git, a: Allocator, message: []const u8, scope: CommitScope) !void {
        if (std.mem.trim(u8, message, " \t\r\n").len == 0 or std.mem.indexOfScalar(u8, message, 0) != null)
            return error.InvalidCommitMessage;
        if (scope == .stage_all) {
            const dirty = try self.runner.statusPorcelain(a, self.cwd);
            defer dirty.deinit(a);
            if (dirty.items.len == 0) return error.NoChanges;
            const add = try self.checked(a, &.{ "add", "--all" });
            add.deinit(a);
        }
        const staged = try self.runner.diffNameStatus(a, self.cwd, .staged);
        defer staged.deinit(a);
        if (staged.items.len == 0) return error.NoStagedChanges;
        const result = try self.checked(a, &.{ "commit", "-m", message });
        result.deinit(a);
    }

    fn refExists(self: Git, a: Allocator, ref: []const u8) !bool {
        const result = try self.runner.run(a, self.cwd, &.{ "show-ref", "--verify", "--quiet", ref });
        defer result.deinit(a);
        switch (result.term) {
            .exited => |code| switch (code) {
                0 => return true,
                1 => return false,
                else => {},
            },
            else => {},
        }
        return error.CommandFailed;
    }

    /// Compare exact refs; prefer the fetched origin target over the local one.
    pub fn requireAhead(self: Git, a: Allocator, branch: []const u8, target: []const u8) !usize {
        try validateBranchName(branch);
        try validateBranchName(target);
        if (eql(branch, target)) return error.SameBranch;
        var source_buf: ["refs/heads/".len + 255]u8 = undefined;
        var target_buf: ["refs/remotes/origin/".len + 255]u8 = undefined;
        const source = std.fmt.bufPrint(&source_buf, "refs/heads/{s}", .{branch}) catch unreachable;
        if (!try self.refExists(a, source)) return error.BranchNotFound;
        const remote = std.fmt.bufPrint(&target_buf, "refs/remotes/origin/{s}", .{target}) catch unreachable;
        const base = if (try self.refExists(a, remote)) remote else blk: {
            const local = std.fmt.bufPrint(&target_buf, "refs/heads/{s}", .{target}) catch unreachable;
            if (!try self.refExists(a, local)) return error.TargetNotFound;
            break :blk local;
        };
        var range_buf: [source_buf.len + target_buf.len + 2]u8 = undefined;
        const range = std.fmt.bufPrint(&range_buf, "{s}..{s}", .{ base, source }) catch unreachable;
        const result = try self.checked(a, &.{ "rev-list", "--count", range, "--" });
        defer result.deinit(a);
        const count_str = std.mem.trimEnd(u8, result.stdout, "\n");
        if (count_str.len == 0) return error.InvalidGitOutput;
        for (count_str) |c| if (!std.ascii.isDigit(c)) return error.InvalidGitOutput;
        const count = std.fmt.parseInt(usize, count_str, 10) catch return error.InvalidGitOutput;
        if (count == 0) return error.NoCommitsAhead;
        return count;
    }

    /// Push an exact branch to origin, never force and never push HEAD implicitly.
    pub fn pushBranch(self: Git, a: Allocator, branch: []const u8, target: []const u8) !void {
        const ahead = try self.requireAhead(a, branch, target);
        assert(ahead > 0);
        var spec_buf: [2 * ("refs/heads/".len + 255) + 1]u8 = undefined;
        const spec = std.fmt.bufPrint(&spec_buf, "refs/heads/{s}:refs/heads/{s}", .{ branch, branch }) catch unreachable;
        const result = try self.checked(a, &.{ "push", "--no-follow-tags", "--", "origin", spec });
        result.deinit(a);
    }
};

fn repositoryPart(writer: *std.Io.Writer, raw: []const u8, fold: bool, allow_slash: bool) !void {
    if (!validText(raw) or std.mem.indexOfScalar(u8, raw, '\\') != null) return error.InvalidRepository;
    var parts = std.mem.splitScalar(u8, raw, '/');
    while (parts.next()) |part| {
        if (part.len == 0 or eql(part, ".") or eql(part, "..") or (!allow_slash and part.len != raw.len))
            return error.InvalidRepository;
    }
    const hex = "0123456789ABCDEF";
    for (raw) |raw_byte| {
        const c = if (fold) std.ascii.toLower(raw_byte) else raw_byte;
        if (std.ascii.isAlphanumeric(c) or std.mem.indexOfScalar(u8, "-._~", c) != null) {
            try writer.writeByte(c);
        } else try writer.writeAll(&.{ '%', hex[c >> 4], hex[c & 15] });
    }
}

fn repositoryUrl(a: Allocator, provider: providers.Provider, canonical: bool) ![]u8 {
    const kind = std.meta.activeTag(provider.scope);
    if (kind == .jira or kind != provider.http_client.kind) return error.InvalidRepository;
    const configured = std.mem.trimEnd(u8, provider.http_client.configured_origin, "/");
    if (std.mem.findAny(u8, configured, "?#") != null) return error.InvalidRepository;
    const origin = cred.normalizeOrigin(configured) catch return error.InvalidRepository;
    const split_at = std.mem.indexOfScalarPos(u8, configured, std.mem.find(u8, configured, "://").? + 3, '/') orelse configured.len;
    var buf = std.Io.Writer.Allocating.init(a);
    defer buf.deinit();
    const w = &buf.writer;
    if (canonical) {
        const path = configured[split_at..];
        try w.print("{f}", .{origin});
        // Azure organization/collection names are case insensitive.
        for (path) |c| try w.writeByte(if (kind == .azdo) std.ascii.toLower(c) else c);
    } else try w.writeAll(configured);
    const fold = canonical and (kind == .github or kind == .azdo);
    switch (provider.scope) {
        .github => |gh| {
            try w.writeAll("/repos/");
            try repositoryPart(w, gh.owner, fold, false);
            try w.writeByte('/');
            try repositoryPart(w, gh.repository, fold, false);
        },
        .azdo => |az| {
            try w.writeByte('/');
            try repositoryPart(w, az.project, fold, false);
            try w.writeAll("/_apis/git/repositories/");
            try repositoryPart(w, az.repository, fold, false);
        },
        .gitlab => |gl| {
            try w.writeAll("/api/v4/projects/");
            try repositoryPart(w, gl.project, false, true);
        },
        .jira => unreachable,
    }
    return buf.toOwnedSlice();
}

/// Caller owns the repository string. The provider scope is part of the key;
/// different installations, organizations or owners do not share rows. Use a
/// single provider scope spelling where the provider offers aliases (e.g.
/// GitLab numeric and namespace IDs or Azure repository name and UUID).
pub fn canonicalRepository(a: Allocator, provider: providers.Provider) !Repository {
    return .{ .provider = std.meta.activeTag(provider.scope), .repo = try repositoryUrl(a, provider, true) };
}

pub const OpenRequest = struct {
    issue_id: []const u8,
    pr: providers.NewPullRequest,
};

pub const OpenResult = struct {
    remote: providers.Result(providers.PullRequest),
    /// Non-null only when remote creation succeeded but local tracking could not
    /// be committed. Keep the remote receipt and recover with linkPr, not POST.
    tracking_error: ?anyerror = null,

    pub fn deinit(self: *OpenResult) void {
        self.remote.deinit();
        self.* = undefined;
    }
};

/// Source must already be published (use Git.pushBranch). Only a real provider
/// receipt leads to tracking. Treat diagnostics with unknown effect as unsafe
/// to retry until the caller checks the provider.
pub fn openPr(db: *const sqlite.Db, a: Allocator, worktree: Git, provider: providers.Provider, request: OpenRequest) !OpenResult {
    if (!validText(request.issue_id)) return error.InvalidIssueId;
    if (!validText(request.pr.title) or !std.unicode.utf8ValidateSlice(request.pr.description)) return error.InvalidTitle;
    const repo = try canonicalRepository(a, provider);
    defer a.free(repo.repo);
    const pr = request.pr;
    try validateBranchName(pr.source_branch);
    try validateBranchName(pr.target_branch);
    if (try hasDuplicate(db, repo, request.issue_id, pr.source_branch)) return error.AlreadyTracked;
    const ahead = try worktree.requireAhead(a, pr.source_branch, pr.target_branch);
    assert(ahead > 0);

    // Serialize the check/create/record interval across connections to this DB.
    // SQLite's busy timeout can reject a concurrent open rather than POST twice.
    try db.exec("BEGIN IMMEDIATE");
    var committed = false;
    defer if (!committed) db.rollback() catch {};
    if (try hasDuplicate(db, repo, request.issue_id, pr.source_branch)) return error.AlreadyTracked;

    var result: OpenResult = .{ .remote = provider.createPullRequest(a, pr) };
    if (result.remote == .failure) return result;
    const made = result.remote.success.value;
    const id = parseId(made.id) orelse {
        result.tracking_error = error.InvalidProviderReceipt;
        return result;
    };
    if (!validText(made.url) or !eql(made.source_branch, pr.source_branch) or !eql(made.target_branch, pr.target_branch)) {
        result.tracking_error = error.InvalidProviderReceipt;
        return result;
    }
    trackPr(db, .{
        .provider = repo.provider,
        .repo = repo.repo,
        .pr_id = id,
        .issue_id = request.issue_id,
        .branch = made.source_branch,
        .url = made.url,
        .status = made.state,
        .created_at = made.created_at,
    }) catch |err| {
        result.tracking_error = err;
        return result;
    };
    db.commit() catch |err| {
        result.tracking_error = err;
        return result;
    };
    committed = true;
    return result;
}

fn parseId(value: []const u8) ?i64 {
    if (value.len == 0 or value[0] == '0') return null;
    for (value) |c| if (!std.ascii.isDigit(c)) return null;
    return std.fmt.parseInt(i64, value, 10) catch null;
}

pub fn listPrs(a: Allocator, provider: providers.Provider, pages: providers.PageOptions) providers.Result(providers.Page(providers.PullRequest)) {
    return provider.listPullRequests(a, pages);
}

fn field(value: std.json.Value, key: []const u8) std.json.Value {
    return if (value == .object) value.object.get(key) orelse .null else .null;
}

fn text(value: std.json.Value) []const u8 {
    return if (value == .string) value.string else "";
}

fn first(a: []const u8, b: []const u8) []const u8 {
    return if (a.len != 0) a else b;
}

fn shortRef(ref: []const u8) []const u8 {
    const prefix = "refs/heads/";
    return if (std.mem.startsWith(u8, ref, prefix)) ref[prefix.len..] else ref;
}

/// Fetch directly by the provider's repository-scoped ID, even if the PR is
/// outside the bounded list window. HTTP failure is returned without raw body.
pub fn getPrInfo(a: Allocator, provider: providers.Provider, id: i64) !providers.Result(providers.PullRequest) {
    if (id <= 0) return error.InvalidPullRequestId;
    const base = try repositoryUrl(a, provider, false);
    defer a.free(base);
    const route: []const u8, const query: []const u8 = switch (provider.scope) {
        .github => .{ "pulls", "" },
        .gitlab => .{ "merge_requests", "" },
        .azdo => .{ "pullrequests", "?api-version=7.1" },
        .jira => unreachable,
    };
    const url = try std.fmt.allocPrint(a, "{s}/{s}/{d}{s}", .{ base, route, id, query });
    defer a.free(url);
    var response = switch (provider.http_client.request(a, .GET, .read, url, null)) {
        .failure => |failure| return .{ .failure = failure },
        .success => |response| response,
    };
    defer response.deinit(a);
    const bad_body: net.RequestDiagnostic = .{
        .method = .GET,
        .operation = .read,
        .http_status = response.status,
        .request_id = response.request_id,
        .category = .response_body,
        .effect = .unknown,
    };
    var arena = std.heap.ArenaAllocator.init(a);
    var keep = false;
    defer if (!keep) arena.deinit();
    const out = arena.allocator();
    const json = std.json.parseFromSliceLeaky(std.json.Value, out, response.body, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return .{ .failure = bad_body },
    };
    const id_field = field(json, switch (provider.scope) {
        .github => "number",
        .gitlab => "iid",
        .azdo => "pullRequestId",
        .jira => unreachable,
    });
    const received = switch (id_field) {
        .integer => |n| n,
        .string, .number_string => |s| parseId(s) orelse 0,
        else => 0,
    };
    const title = field(json, "title");
    if (received != id or title != .string) return .{ .failure = bad_body };
    var item: providers.PullRequest = .{ .id = try std.fmt.allocPrint(out, "{d}", .{id}), .title = title.string };
    switch (provider.scope) {
        .azdo => {
            const author = field(json, "createdBy");
            item.state = text(field(json, "status"));
            item.source_branch = shortRef(text(field(json, "sourceRefName")));
            item.target_branch = shortRef(text(field(json, "targetRefName")));
            item.author = first(text(field(author, "displayName")), text(field(author, "uniqueName")));
            item.url = first(text(field(field(field(json, "_links"), "web"), "href")), text(field(json, "url")));
            item.created_at = text(field(json, "creationDate"));
        },
        .github => {
            const user = field(json, "user");
            item.state = text(field(json, "state"));
            if (field(json, "merged") == .bool and field(json, "merged").bool) item.state = "merged";
            item.source_branch = text(field(field(json, "head"), "ref"));
            item.target_branch = text(field(field(json, "base"), "ref"));
            item.author = first(text(field(user, "login")), text(field(user, "name")));
            item.url = text(field(json, "html_url"));
            item.created_at = text(field(json, "created_at"));
        },
        .gitlab => {
            const author = field(json, "author");
            item.state = text(field(json, "state"));
            item.source_branch = text(field(json, "source_branch"));
            item.target_branch = text(field(json, "target_branch"));
            item.author = first(text(field(author, "name")), text(field(author, "username")));
            item.url = text(field(json, "web_url"));
            item.created_at = text(field(json, "created_at"));
        },
        .jira => unreachable,
    }
    keep = true;
    return .{ .success = .{ .value = item, .arena = arena } };
}

/// Formats public workflow data; pass records, not provider configuration.
pub fn formatJson(a: Allocator, value: anytype) ![]u8 {
    return std.json.Stringify.valueAlloc(a, value, .{ .whitespace = .indent_2 });
}

fn writeField(writer: *std.Io.Writer, value: []const u8) !void {
    var remaining = value;
    while (remaining.len != 0) {
        const byte = remaining[0];
        const width = std.unicode.utf8ByteSequenceLength(byte) catch 0;
        if (width == 0 or width > remaining.len) {
            try writer.writeAll("�");
            remaining = remaining[1..];
            continue;
        }
        const bytes = remaining[0..width];
        const cp = std.unicode.utf8Decode(bytes) catch {
            try writer.writeAll("�");
            remaining = remaining[1..];
            continue;
        };
        if (cp < 32 or (cp >= 127 and cp <= 159) or cp == 0x2028 or cp == 0x2029 or
            (cp >= 0x202a and cp <= 0x202e) or (cp >= 0x2066 and cp <= 0x2069))
            try writer.writeByte(' ')
        else
            try writer.writeAll(bytes);
        remaining = remaining[width..];
    }
}

pub fn formatPrText(a: Allocator, prs: []const providers.PullRequest) ![]u8 {
    var output = std.Io.Writer.Allocating.init(a);
    defer output.deinit();
    const w = &output.writer;
    for (prs) |pr| {
        try w.writeByte('#');
        try writeField(w, pr.id);
        try w.writeAll(" [");
        try writeField(w, pr.state);
        try w.writeAll("] ");
        try writeField(w, pr.title);
        try w.writeAll(" — ");
        try writeField(w, pr.source_branch);
        try w.writeAll(" -> ");
        try writeField(w, pr.target_branch);
        if (pr.url.len != 0) {
            try w.writeAll(" — ");
            try writeField(w, pr.url);
        }
        try w.writeByte('\n');
    }
    return output.toOwnedSlice();
}

pub fn formatTrackedText(a: Allocator, prs: []const TrackedPr) ![]u8 {
    var output = std.Io.Writer.Allocating.init(a);
    defer output.deinit();
    const w = &output.writer;
    for (prs) |pr| {
        try w.print("#{d} [{s}] ", .{ pr.pr_id, @tagName(pr.provider) });
        try writeField(w, pr.repo);
        try w.writeAll(" — ");
        try writeField(w, pr.status);
        try w.writeAll(" — ");
        try writeField(w, pr.branch);
        if (pr.issue_id.len != 0) {
            try w.writeAll(" (issue ");
            try writeField(w, pr.issue_id);
            try w.writeByte(')');
        }
        if (pr.url.len != 0) {
            try w.writeAll(" — ");
            try writeField(w, pr.url);
        }
        try w.writeByte('\n');
    }
    return output.toOwnedSlice();
}

const testing = std.testing;
const ta = testing.allocator;
const workdir = "/repo";
const test_branch = "issue/ABC-4/write-tests";
const test_source_ref = "refs/heads/" ++ test_branch;
const test_target_ref = "refs/remotes/origin/main";
const test_compare = &.{ "rev-list", "--count", test_target_ref ++ ".." ++ test_source_ref, "--" };
const ahead_steps = [_]git.FakeRunner.Step{
    .{ .cwd = workdir, .args = &.{ "show-ref", "--verify", "--quiet", test_source_ref } },
    .{ .cwd = workdir, .args = &.{ "show-ref", "--verify", "--quiet", test_target_ref } },
};
const ready_steps = ahead_steps ++ [_]git.FakeRunner.Step{.{ .cwd = workdir, .args = test_compare, .stdout = "2\n" }};
const req: OpenRequest = .{
    .issue_id = "ABC-4",
    .pr = .{ .title = "Test \"Zig\"", .source_branch = test_branch, .target_branch = "main" },
};
const pr_json =
    \\{"number":12,"title":"Test \"Zig\"","state":"open","head":{"ref":"issue/ABC-4/write-tests"},
    \\"base":{"ref":"main"},"user":{"login":"j"},"html_url":"https://github.com/Test/Repo/pull/12"}
;

const MockTransport = struct {
    const Step = struct {
        method: std.http.Method,
        url: []const u8,
        body: []const u8,
        status: std.http.Status = .ok,
        payload: ?[]const u8 = null,
        transport_error: bool = false,
    };
    sequence: []const Step,
    calls: usize = 0,
    mismatched: bool = false,

    fn fetch(ctx: *anyopaque, a: Allocator, opt: net.FetchOptions, diag: *net.RequestDiagnostic) net.FetchError!providers.Transport.Response {
        const self: *MockTransport = @ptrCast(@alignCast(ctx));
        if (self.calls == self.sequence.len) {
            self.mismatched = true;
            return error.InvalidRequest;
        }
        const step = self.sequence[self.calls];
        self.calls += 1;
        if (step.method != opt.method or !eql(step.url, opt.url) or
            (step.payload != null) != (opt.payload != null) or
            (step.payload != null and !eql(step.payload.?, opt.payload.?)))
        {
            self.mismatched = true;
            return error.InvalidRequest;
        }
        if (step.transport_error) {
            diag.effect = .unknown;
            return error.ReadFailed;
        }
        return .{ .status = step.status, .body = try a.dupe(u8, step.body) };
    }

    fn provider(self: *MockTransport, origin: []const u8) providers.Provider {
        return .{
            .scope = .{ .github = .{ .owner = "Test", .repository = "Repo" } },
            .http_client = .{
                .kind = .github,
                .configured_origin = origin,
                .transport = .{ .context = self, .fetch_fn = fetch },
            },
        };
    }

    fn expectDone(self: MockTransport) !void {
        try testing.expect(!self.mismatched);
        try testing.expectEqual(self.sequence.len, self.calls);
    }
};

const test_origin = "https://api.github.com";
const test_endpoint = test_origin ++ "/repos/Test/Repo/pulls";
const create_step: MockTransport.Step = .{
    .method = .POST,
    .url = test_endpoint,
    .status = .created,
    .body = pr_json,
    .payload =
    \\{"title":"Test \"Zig\"","head":"issue/ABC-4/write-tests","base":"main","body":""}
    ,
};

fn testDb() !sqlite.Db {
    var db = try sqlite.Db.openMemory();
    errdefer db.close();
    try db.initSchema();
    return db;
}

test "issue branch creation and checkout use exact Git arguments" {
    var fake: git.FakeRunner = .{ .steps = &.{
        .{ .cwd = workdir, .args = &.{ "switch", "--no-guess", "-c", test_branch } },
        .{ .cwd = workdir, .args = &.{ "switch", "--no-guess", "--", test_branch } },
        .{ .cwd = workdir, .args = &.{ "switch", "--no-guess", "-c", test_branch }, .term = .{ .exited = 128 } },
    } };
    const git_worktree: Git = .{ .runner = fake.runner(), .cwd = workdir };
    const branch = try git_worktree.createIssueBranch(ta, "ABC-4", "Write: tests!");
    defer ta.free(branch);
    try testing.expectEqualStrings(test_branch, branch);
    try git_worktree.checkoutIssueBranch(ta, branch);
    try testing.expectError(error.CommandFailed, git_worktree.createIssueBranch(ta, "ABC-4", "Write tests"));
    try testing.expectError(error.InvalidBranch, git_worktree.checkoutIssueBranch(ta, "-f"));
    try testing.expectError(error.InvalidBranch, git_worktree.checkoutIssueBranch(ta, "a/x.lock/y"));
    try testing.expectError(error.InvalidIssueId, slugifyBranchName(ta, "../escape", "title"));
    try testing.expect(fake.done());
}

test "commit distinguishes clean, unstaged and explicitly staged changes" {
    const diff = &.{ "diff", "--name-status", "-z", "--find-renames", "--cached", "--" };
    const status = &.{ "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none" };
    var fake: git.FakeRunner = .{ .steps = &.{
        .{ .cwd = workdir, .args = diff },
        .{ .cwd = workdir, .args = status },
        .{ .cwd = workdir, .args = status, .stdout = "?? file\x00" },
        .{ .cwd = workdir, .args = &.{ "add", "--all" } },
        .{ .cwd = workdir, .args = diff, .stdout = "A\x00file\x00" },
        .{ .cwd = workdir, .args = &.{ "commit", "-m", "test commit" } },
        .{ .cwd = workdir, .args = diff, .stdout = "M\x00file\x00" },
        .{ .cwd = workdir, .args = &.{ "commit", "-m", "test commit" }, .term = .{ .exited = 1 } },
    } };
    const worktree: Git = .{ .runner = fake.runner(), .cwd = workdir };
    try testing.expectError(error.NoStagedChanges, worktree.commitChanges(ta, "test commit", .staged));
    try testing.expectError(error.NoChanges, worktree.commitChanges(ta, "test commit", .stage_all));
    try worktree.commitChanges(ta, "test commit", .stage_all);
    try testing.expectError(error.CommandFailed, worktree.commitChanges(ta, "test commit", .staged));
    try testing.expect(fake.done());
}

test "push is exact and non-forced; absent target falls back only to a local branch" {
    const steps = ahead_steps[0..1].* ++ [_]git.FakeRunner.Step{
        .{ .cwd = workdir, .args = ahead_steps[1].args, .term = .{ .exited = 1 } },
        .{ .cwd = workdir, .args = &.{ "show-ref", "--verify", "--quiet", "refs/heads/main" } },
        .{ .cwd = workdir, .args = &.{ "rev-list", "--count", "refs/heads/main.." ++ test_source_ref, "--" }, .stdout = "1\n" },
        .{ .cwd = workdir, .args = &.{ "push", "--no-follow-tags", "--", "origin", test_source_ref ++ ":" ++ test_source_ref } },
    };
    var fake: git.FakeRunner = .{ .steps = &steps };
    const worktree: Git = .{ .runner = fake.runner(), .cwd = workdir };
    try worktree.pushBranch(ta, test_branch, "main");
    try testing.expect(fake.done());
}

test "open and push refuse an empty PR, and missing branches never contact provider" {
    const empty = ahead_steps ++ [_]git.FakeRunner.Step{.{ .cwd = workdir, .args = test_compare, .stdout = "0\n" }};
    const steps = empty ++ empty ++ [_]git.FakeRunner.Step{.{ .cwd = workdir, .args = ahead_steps[0].args, .term = .{ .exited = 1 } }};
    var db = try testDb();
    defer db.close();
    var fake: git.FakeRunner = .{ .steps = &steps };
    const worktree: Git = .{ .runner = fake.runner(), .cwd = workdir };
    var mock: MockTransport = .{ .sequence = &.{} };
    const provider = mock.provider(test_origin);
    try testing.expectError(error.NoCommitsAhead, openPr(&db, ta, worktree, provider, req));
    try testing.expectError(error.NoCommitsAhead, worktree.pushBranch(ta, test_branch, "main"));
    try testing.expectError(error.BranchNotFound, openPr(&db, ta, worktree, provider, req));
    try testing.expect(fake.done());
    try mock.expectDone();
}

test "provider creation records exact receipt and blocks duplicates by issue or branch" {
    var db = try testDb();
    defer db.close();
    var fake: git.FakeRunner = .{ .steps = &ready_steps };
    const worktree: Git = .{ .runner = fake.runner(), .cwd = workdir };
    var mock: MockTransport = .{ .sequence = &.{create_step} };
    const provider = mock.provider(test_origin);
    var opened = try openPr(&db, ta, worktree, provider, req);
    defer opened.deinit();
    try testing.expect(opened.remote == .success);
    try testing.expectEqual(null, opened.tracking_error);
    const scope = try canonicalRepository(ta, mock.provider("HTTPS://API.GITHUB.COM:443/"));
    defer ta.free(scope.repo);
    try testing.expectEqualStrings(test_origin ++ "/repos/test/repo", scope.repo);
    var rows = try lookupTracked(&db, ta, scope, .{ .issue_id = "ABC-4" });
    defer rows.deinit();
    try testing.expectEqual(1, rows.value.len);
    try testing.expectEqual(12, rows.value[0].pr_id);
    try testing.expectEqualStrings(test_branch, rows.value[0].branch);
    try testing.expectEqualStrings(opened.remote.success.value.url, rows.value[0].url);
    try testing.expectEqualStrings("open", rows.value[0].status);
    var dupe = req;
    dupe.issue_id = "ABC-5";
    try testing.expectError(error.AlreadyTracked, openPr(&db, ta, worktree, provider, dupe));
    dupe = req;
    dupe.pr.source_branch = "other-work";
    try testing.expectError(error.AlreadyTracked, openPr(&db, ta, worktree, provider, dupe));
    try testing.expect(fake.done());
    try mock.expectDone();
}

test "provider errors (including uncertain delivery) never produce tracking" {
    const steps = ready_steps ++ ready_steps ++ ready_steps;
    var fake: git.FakeRunner = .{ .steps = &steps };
    const worktree: Git = .{ .runner = fake.runner(), .cwd = workdir };
    var db = try testDb();
    defer db.close();
    var rejected = create_step;
    rejected.status = .unprocessable_entity;
    rejected.body = "do not propagate this response body";
    var uncertain = create_step;
    uncertain.transport_error = true;
    var malformed = create_step;
    malformed.body = "{}";
    var mock: MockTransport = .{ .sequence = &.{ rejected, uncertain, malformed } };
    const provider = mock.provider(test_origin);
    for ([_]net.Category{ .http_status, .response_body, .response_body }) |category| {
        var result = try openPr(&db, ta, worktree, provider, req);
        defer result.deinit();
        try testing.expect(result.remote == .failure);
        try testing.expectEqual(category, result.remote.failure.category.?);
        try testing.expectEqual(.unknown, result.remote.failure.effect);
    }
    const repo = try canonicalRepository(ta, provider);
    defer ta.free(repo.repo);
    var rows = try listTracked(&db, ta, repo);
    defer rows.deinit();
    try testing.expectEqual(0, rows.value.len);
    try testing.expect(fake.done());
    try mock.expectDone();
}

test "a local write failure preserves the real receipt for explicit recovery" {
    var db = try testDb();
    defer db.close();
    try db.exec("CREATE TRIGGER blocked_pr_insert BEFORE INSERT ON pr_tracking BEGIN SELECT RAISE(ABORT, 'blocked'); END");
    var fake: git.FakeRunner = .{ .steps = &ready_steps };
    var mock: MockTransport = .{ .sequence = &.{create_step} };
    const provider = mock.provider(test_origin);
    var opened = try openPr(&db, ta, .{ .runner = fake.runner(), .cwd = workdir }, provider, req);
    defer opened.deinit();
    try testing.expect(opened.remote == .success);
    try testing.expectEqual(error.Constraint, opened.tracking_error.?);
    try testing.expectEqualStrings("12", opened.remote.success.value.id);
    const repo = try canonicalRepository(ta, provider);
    defer ta.free(repo.repo);
    var rows = try listTracked(&db, ta, repo);
    defer rows.deinit();
    try testing.expectEqual(0, rows.value.len);
    try db.exec("DROP TRIGGER blocked_pr_insert");
    try db.begin();
    try db.rollback();
    try testing.expect(fake.done());
    try mock.expectDone();
}

test "tracking writes and pruning are exact, and unknown status is not closed" {
    var db = try testDb();
    defer db.close();
    const repo: Repository = .{ .provider = .github, .repo = "canonical/one" };
    const other: Repository = .{ .provider = .github, .repo = "canonical/two" };
    const row: TrackedPr = .{ .provider = repo.provider, .repo = repo.repo, .pr_id = 12, .branch = test_branch, .issue_id = "ABC-4", .status = "active" };
    try trackPr(&db, row);
    try testing.expectError(error.Constraint, trackPr(&db, row));
    var item = row;
    item.repo = other.repo;
    item.status = "closed";
    try linkPr(&db, item);
    item = row;
    item.pr_id = 13;
    item.status = "";
    try linkPr(&db, item);
    item = row;
    item.status = "MERGED";
    item.issue_id = "ABC-7";
    try linkPr(&db, item);
    var by_branch = try lookupTracked(&db, ta, repo, .{ .branch = test_branch });
    defer by_branch.deinit();
    try testing.expectEqual(2, by_branch.value.len);
    try testing.expectEqual(13, by_branch.value[0].pr_id);
    var by_id = try lookupTracked(&db, ta, repo, .{ .pr_id = 12 });
    defer by_id.deinit();
    try testing.expectEqualStrings("ABC-7", by_id.value[0].issue_id);
    try testing.expectEqual(1, try pruneClosed(&db, repo));
    try testing.expect(!try forgetPr(&db, repo, 12));
    try testing.expect(try forgetPr(&db, other, 12));
    try testing.expect(try forgetPr(&db, repo, 13));
    try testing.expectEqualStrings("MERGED", by_id.value[0].status);
}

test "list and direct PR detail use real scoped GET endpoints and format clean output" {
    var mock: MockTransport = .{ .sequence = &.{
        .{ .method = .GET, .url = test_endpoint ++ "?state=all&per_page=100&page=1", .body = "[" ++ pr_json ++ "]" },
        .{ .method = .GET, .url = test_endpoint ++ "/12", .body = pr_json },
        .{ .method = .GET, .url = test_endpoint ++ "/13", .body = pr_json },
    } };
    const provider = mock.provider(test_origin);
    var listed = listPrs(ta, provider, .{});
    defer listed.deinit();
    try testing.expect(listed == .success);
    try testing.expectEqual(1, listed.success.value.items.len);
    try testing.expect(!listed.success.value.truncated);
    var detail = try getPrInfo(ta, provider, 12);
    defer detail.deinit();
    try testing.expect(detail == .success);
    try testing.expectEqualDeep(listed.success.value.items[0], detail.success.value);
    var mismatch = try getPrInfo(ta, provider, 13);
    defer mismatch.deinit();
    try testing.expect(mismatch == .failure);
    try testing.expectEqual(.response_body, mismatch.failure.category.?);
    try mock.expectDone();
    const title = try generatePrTitle(ta, "ABC-4", "Write tests", "fix");
    defer ta.free(title);
    try testing.expectEqualStrings("fix: [ABC-4] Write tests", title);
    const formatted_json = try formatJson(ta, detail.success.value);
    defer ta.free(formatted_json);
    const parsed = try std.json.parseFromSlice(providers.PullRequest, ta, formatted_json, .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("Test \"Zig\"", parsed.value.title);
    const formatted = try formatPrText(ta, &.{.{ .id = "12", .state = "open", .title = "unsafe\n\x1b" }});
    defer ta.free(formatted);
    try testing.expectEqualStrings("#12 [open] unsafe   —  -> \n", formatted);
    const tracked = try formatTrackedText(ta, &.{.{ .provider = .github, .repo = "test/repo", .pr_id = 12, .status = "open", .branch = "topic" }});
    defer ta.free(tracked);
    try testing.expectEqualStrings("#12 [github] test/repo — open — topic\n", tracked);
}
