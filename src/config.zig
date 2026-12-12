//! Workspace configuration. The directory registry is `.jarvinn/workspaces`: an
//! ID is registered only when its real directory contains `workspace.json`.
//! C++ registrations (`.jarvinn/<hash>/entity.json` and `repos.json`) are also
//! supported. Where both representations exist, the C++ entity and manifest
//! take precedence so edits made by either CLI remain visible.
const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;
const Allocator = std.mem.Allocator;
const Arena = std.heap.ArenaAllocator;
const Value = std.json.Value;
const path = std.fs.path;
const assert = std.debug.assert;
const eq = std.mem.eql;

pub const workspace_environment_variable = "JARVINN_WORKSPACE";
pub const max_selector_bytes = 128;
const max_json_bytes = 4 * 1024 * 1024;
const max_repos = 1024;
const private_dir: Io.File.Permissions = if (@hasDecl(Io.File.Permissions, "fromMode")) .fromMode(0o700) else .default_dir;
const private_file: Io.File.Permissions = if (@hasDecl(Io.File.Permissions, "fromMode")) .fromMode(0o600) else .default_file;

pub const RepoEntry = struct {
    name: []const u8,
    path: []const u8,
    language: []const u8 = "",
    default_branch: []const u8 = "",
};

pub const WorkspaceMeta = struct {
    id: []const u8 = "",
    uuid: []const u8 = "",
    name: []const u8,
    provider: []const u8 = "",
    org_url: []const u8 = "",
    project: []const u8 = "",
    root_dir: []const u8 = "",
    repos: []const RepoEntry = &.{},
};

pub const WorkspaceSource = enum { explicit, environment, cwd };
pub const WorkspaceSelection = struct {
    workspace: WorkspaceMeta,
    source: WorkspaceSource,
};

pub fn validateWorkspaceSelector(selector: []const u8) !void {
    if (selector.len == 0 or selector.len > max_selector_bytes) return error.InvalidWorkspaceSelector;
    for (selector) |c| if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '-') return error.InvalidWorkspaceSelector;
}

fn validateRepoName(name: []const u8) !void {
    if (name.len == 0 or name.len > max_selector_bytes) return error.InvalidRepositoryName;
    if (!std.ascii.isAlphanumeric(name[0]) or !std.ascii.isAlphanumeric(name[name.len - 1])) return error.InvalidRepositoryName;
    for (name) |c| if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '-' and c != '.') return error.InvalidRepositoryName;
}

fn canonicalDir(io: Io, a: Allocator, absolute: []const u8) ![]const u8 {
    if (!path.isAbsolute(absolute) or std.mem.indexOfScalar(u8, absolute, 0) != null) return error.InvalidDirectory;
    const dir = try Dir.openDirAbsolute(io, absolute, .{});
    defer dir.close(io);
    var buf: [Dir.max_path_bytes]u8 = undefined;
    const n = try dir.realPath(io, &buf);
    assert(n > 0);
    assert(path.isAbsolute(buf[0..n]));
    return a.dupe(u8, buf[0..n]);
}

fn contained(root_: []const u8, absolute: []const u8) bool {
    const root = std.mem.trimEnd(u8, root_, "/");
    return eq(u8, root, absolute) or (std.mem.startsWith(u8, absolute, root) and absolute.len > root.len and absolute[root.len] == '/');
}

fn openChild(dir: Dir, io: Io, name: []const u8, iterate: bool) !?Dir {
    return dir.openDir(io, name, .{ .follow_symlinks = false, .iterate = iterate }) catch |err| switch (err) {
        error.FileNotFound => null,
        error.NotDir, error.SymLinkLoop => error.InvalidRegistration,
        else => err,
    };
}

fn ensureChild(dir: Dir, io: Io, name: []const u8) !Dir {
    dir.createDir(io, name, private_dir) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => return err,
    };
    return (try openChild(dir, io, name, true)) orelse error.FileNotFound;
}

fn readBytes(a: Allocator, io: Io, dir: Dir, name: []const u8) !?[]const u8 {
    const info = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    if (info.kind != .file) return error.InvalidConfigFile;
    if (info.size > max_json_bytes) return error.ConfigTooLarge;
    const file = try dir.openFile(io, name, .{ .follow_symlinks = false, .allow_directory = false });
    defer file.close(io);
    var buffer: [4096]u8 = undefined;
    var reader = file.reader(io, &buffer);
    return try reader.interface.allocRemaining(a, .limited(max_json_bytes));
}

fn readJson(a: Allocator, io: Io, dir: Dir, name: []const u8) !?Value {
    const bytes = (try readBytes(a, io, dir, name)) orelse return null;
    const json = std.json.parseFromSliceLeaky(Value, a, bytes, .{ .allocate = .alloc_always }) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return error.InvalidConfigFile,
    };
    if (json != .object) return error.InvalidConfigFile;
    return json;
}

fn writeJson(io: Io, dir: Dir, name: []const u8, value: anytype, replace: bool) !void {
    const a = std.heap.page_allocator;
    const bytes = try std.json.Stringify.valueAlloc(a, value, .{ .whitespace = .indent_2 });
    defer a.free(bytes);
    if (bytes.len >= max_json_bytes) return error.ConfigTooLarge;
    var atomic = try dir.createFileAtomic(io, name, .{ .replace = replace, .permissions = private_file });
    defer atomic.deinit(io);
    try atomic.file.writeStreamingAll(io, bytes);
    try atomic.file.writeStreamingAll(io, "\n");
    if (replace) try atomic.replace(io) else try atomic.link(io);
}

fn field(v: Value, key: []const u8) Value {
    return if (v == .object) v.object.get(key) orelse .null else .null;
}

fn text(v: Value, key: []const u8) []const u8 {
    const f = field(v, key);
    return if (f == .string) f.string else "";
}

fn set(v: *Value, a: Allocator, key: []const u8, val: Value) !void {
    assert(v.* == .object);
    try v.object.put(a, key, val);
    assert(v.object.contains(key));
}

fn uuid(a: Allocator, io: Io) ![]const u8 {
    var bytes: [16]u8 = undefined;
    try io.randomSecure(&bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = std.fmt.bytesToHex(bytes, .lower);
    const out = try std.fmt.allocPrint(a, "{s}-{s}-{s}-{s}-{s}", .{ hex[0..8], hex[8..12], hex[12..16], hex[16..20], hex[20..] });
    assert(out.len == 36);
    return out;
}

fn validateMeta(meta: WorkspaceMeta) !void {
    try validateWorkspaceSelector(meta.id);
    if (meta.name.len == 0 or !std.unicode.utf8ValidateSlice(meta.name)) return error.InvalidWorkspaceName;
    if (meta.root_dir.len != 0 and !path.isAbsolute(meta.root_dir)) return error.InvalidDirectory;
    if (meta.repos.len > max_repos) return error.TooManyRepositories;
    for (meta.repos, 0..) |repo, i| {
        try validateRepoName(repo.name);
        for (meta.repos[0..i]) |earlier| if (eq(u8, repo.name, earlier.name)) return error.DuplicateRepository;
    }
}

const State = struct {
    meta: WorkspaceMeta,
    legacy_entity: ?Value = null,
    legacy_manifest: ?Value = null,
};

fn legacyRepos(a: Allocator, data: Value, storage_path: []const u8) ![]const RepoEntry {
    const entries = field(data, "repositories");
    if (entries == .null) return &.{};
    if (entries != .array) return error.InvalidConfigFile;
    if (entries.array.items.len > max_repos) return error.TooManyRepositories;
    const repos = try a.alloc(RepoEntry, entries.array.items.len);
    for (entries.array.items, repos) |item, *repo| {
        if (item != .object) return error.InvalidConfigFile;
        repo.* = .{ .name = text(item, "name"), .path = "", .default_branch = text(item, "defaultBranch") };
        const source = field(item, "source");
        if (source == .object or (source == .string and std.mem.startsWith(u8, source.string, "{"))) {
            try validateRepoName(repo.name);
            repo.path = try path.join(a, &.{ storage_path, "repos", repo.name });
        } else if (source == .string and source.string.len != 0) {
            repo.path = if (path.isAbsolute(source.string)) source.string else try path.resolve(a, &.{ storage_path, source.string });
        }
        const langs = field(item, "languages");
        if (langs == .array and langs.array.items.len != 0 and langs.array.items[0] == .string) repo.language = langs.array.items[0].string;
    }
    assert(repos.len == entries.array.items.len);
    return repos;
}

fn loadLegacyRepos(a: Allocator, io: Io, dir: Dir, manifest: ?Value) ![]const RepoEntry {
    const doc = manifest orelse return &.{};
    var buf: [Dir.max_path_bytes]u8 = undefined;
    const len = try dir.realPath(io, &buf);
    return legacyRepos(a, doc, buf[0..len]);
}

/// The caller owns `home`; pass an open OS home directory, not `.jarvinn`.
/// For JARVINN_HOME overrides pass that directory and `home_is_jarvinn = true`.
/// Read methods never create directories. Slice-bearing results and scratch
/// data live in the caller's command arena; mutation inputs are borrowed.
pub const Store = struct {
    io: Io,
    home: Dir,
    home_is_jarvinn: bool = false,

    fn jarvinn(self: Store, create: bool) !?Dir {
        if (self.home_is_jarvinn) return try self.home.openDir(self.io, ".", .{ .iterate = true });
        return if (create) try ensureChild(self.home, self.io, ".jarvinn") else try openChild(self.home, self.io, ".jarvinn", true);
    }

    fn readState(self: Store, a: Allocator, base: Dir, native: ?Dir, id: []const u8, strict: bool) !?State {
        try validateWorkspaceSelector(id);
        var state: ?State = null;
        if (native) |registry| {
            if (try openChild(registry, self.io, id, false)) |dir| {
                defer dir.close(self.io);
                if (try readJson(a, self.io, dir, "workspace.json")) |doc| {
                    const meta = std.json.parseFromValueLeaky(WorkspaceMeta, a, doc, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
                        error.OutOfMemory => return err,
                        else => return error.InvalidConfigFile,
                    };
                    if (!eq(u8, meta.id, id)) return error.RegistrationMismatch;
                    state = .{ .meta = meta };
                }
            }
        }
        // A legacy registration is a sibling of `workspaces`, not its child.
        if (!eq(u8, id, "workspaces")) {
            const legacy_dir = openChild(base, self.io, id, false) catch |err| switch (err) {
                error.InvalidRegistration => if (strict) return err else null,
                else => return err,
            };
            if (legacy_dir) |dir| {
                defer dir.close(self.io);
                if (try readJson(a, self.io, dir, "entity.json")) |entity| {
                    const kind = text(entity, "type");
                    if (eq(u8, kind, "workspace")) {
                        const hash = text(entity, "hash");
                        if (hash.len != 0 and !eq(u8, hash, id)) return error.RegistrationMismatch;
                        var meta: WorkspaceMeta = .{ .id = id, .name = text(entity, "name"), .uuid = text(entity, "uuid"), .root_dir = text(entity, "path") };
                        const relations = field(entity, "relations");
                        if (relations == .array) for (relations.array.items) |rel| {
                            if (!eq(u8, text(rel, "type"), "issues")) continue;
                            meta.provider = text(rel, "provider");
                            meta.org_url = text(rel, "url");
                            meta.project = text(field(rel, "metadata"), "project");
                            break;
                        };
                        const manifest = try readJson(a, self.io, dir, "repos.json");
                        meta.repos = try loadLegacyRepos(a, self.io, dir, manifest);
                        state = .{ .meta = meta, .legacy_entity = entity, .legacy_manifest = manifest };
                    } else if (strict or state != null) return error.NotAWorkspace;
                } else if (strict) {
                    if (try readJson(a, self.io, dir, "local.json") != null) return error.NotAWorkspace;
                }
            }
        }
        if (state) |result| {
            try validateMeta(result.meta);
            assert(eq(u8, result.meta.id, id));
        }
        return state;
    }

    fn collect(self: Store, a: Allocator, base: Dir, native: ?Dir) ![]WorkspaceMeta {
        var result: std.ArrayList(WorkspaceMeta) = .empty;
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        for ([_]?Dir{ native, base }) |maybe_dir| {
            const dir = maybe_dir orelse continue;
            var iter = dir.iterate();
            while (try iter.next(self.io)) |entry| {
                if (entry.kind != .directory) continue;
                validateWorkspaceSelector(entry.name) catch continue;
                const id = try a.dupe(u8, entry.name);
                if ((try seen.getOrPut(a, id)).found_existing) continue;
                const state = self.readState(a, base, native, id, false) catch |err| switch (err) {
                    error.InvalidConfigFile,
                    error.InvalidWorkspaceName,
                    error.InvalidWorkspaceSelector,
                    error.InvalidDirectory,
                    error.InvalidRegistration,
                    error.RegistrationMismatch,
                    error.ConfigTooLarge,
                    error.StreamTooLong,
                    error.NotAWorkspace,
                    error.InvalidRepositoryName,
                    error.DuplicateRepository,
                    error.TooManyRepositories,
                    => continue,
                    else => return err,
                };
                if (state) |valid| try result.append(a, valid.meta);
            }
        }
        std.mem.sort(WorkspaceMeta, result.items, {}, struct {
            fn less(_: void, x: WorkspaceMeta, y: WorkspaceMeta) bool {
                return std.mem.lessThan(u8, x.id, y.id);
            }
        }.less);
        assert(result.items.len <= seen.count());
        return result.items;
    }

    pub fn listWorkspaces(self: Store, arena: *Arena) ![]const WorkspaceMeta {
        const base = (try self.jarvinn(false)) orelse return &.{};
        defer base.close(self.io);
        const native = try openChild(base, self.io, "workspaces", true);
        defer if (native) |dir| dir.close(self.io);
        return self.collect(arena.allocator(), base, native);
    }

    /// Empty selectors mean absent, as in the C++ CLI. Explicit/environment
    /// lookup never opens or validates cwd, even when cwd is supplied.
    pub fn resolveWorkspace(self: Store, arena: *Arena, explicit: ?[]const u8, environment: ?[]const u8, cwd: ?[]const u8) !?WorkspaceSelection {
        const a = arena.allocator();
        const cli = explicit orelse "";
        const env = environment orelse "";
        const selector = if (cli.len != 0) cli else env;
        if (selector.len != 0) try validateWorkspaceSelector(selector);
        const base = (try self.jarvinn(false)) orelse return if (selector.len != 0) error.WorkspaceNotFound else null;
        defer base.close(self.io);
        const native = try openChild(base, self.io, "workspaces", true);
        defer if (native) |dir| dir.close(self.io);
        if (selector.len != 0) {
            _ = try self.readState(a, base, native, selector, true);
            var match: ?WorkspaceMeta = null;
            for (try self.collect(a, base, native)) |meta| {
                if (!eq(u8, selector, meta.id) and !eq(u8, selector, meta.uuid) and !eq(u8, selector, meta.name)) continue;
                if (match != null) return error.AmbiguousWorkspace;
                match = meta;
            }
            return .{ .workspace = match orelse return error.WorkspaceNotFound, .source = if (cli.len != 0) .explicit else .environment };
        }
        const absolute = try canonicalDir(self.io, a, cwd orelse return null);
        const all = try self.collect(a, base, native);
        var match: CwdMatch = .{};
        for (all) |meta| {
            match.consider(meta, meta.root_dir, absolute);
            for (meta.repos) |repo| match.consider(meta, repo.path, absolute);
        }
        // Directory entities may nominate a workspace independently of repos.json.
        // A directory with no relation is the legacy local-only workspace, which
        // is selectable by cwd but is not a workspace entity for explicit lookup.
        const dot = if (match.workspace == null) try findDotfile(a, self.io, absolute) else null;
        const marker_uuid = if (dot) |doc| text(doc, "uuid") else "";
        var iter = base.iterate();
        while (try iter.next(self.io)) |entry| {
            if (entry.kind != .directory or eq(u8, entry.name, "workspaces")) continue;
            validateWorkspaceSelector(entry.name) catch continue;
            const dir = (try openChild(base, self.io, entry.name, false)) orelse continue;
            defer dir.close(self.io);
            const json = readJson(a, self.io, dir, "entity.json") catch |err| switch (err) {
                error.InvalidConfigFile, error.ConfigTooLarge, error.StreamTooLong => continue,
                else => return err,
            };
            const entity = json orelse (try readJson(a, self.io, dir, "local.json")) orelse continue;
            if (json != null and !eq(u8, text(entity, "type"), "directory")) continue;
            const hash = text(entity, "hash");
            if (hash.len != 0 and !eq(u8, hash, entry.name)) continue;
            const root = text(entity, if (json != null) "path" else "rootDir");
            const root_matches = root.len != 0 and contained(root, absolute);
            const dot_matches = marker_uuid.len != 0 and eq(u8, marker_uuid, text(entity, "uuid"));
            if (!root_matches and !dot_matches) continue;
            const target = primaryWorkspace(entity);
            if (target.len != 0) {
                for (all) |meta| if (eq(u8, meta.id, target)) {
                    match.consider(meta, if (root_matches) root else "/", absolute);
                    break;
                };
            } else {
                const local: WorkspaceMeta = .{
                    .id = try a.dupe(u8, entry.name),
                    .name = text(entity, "name"),
                    .uuid = text(entity, "uuid"),
                    .root_dir = root,
                    .repos = try loadLegacyRepos(a, self.io, dir, try readJson(a, self.io, dir, "repos.json")),
                };
                try validateMeta(local);
                match.consider(local, if (root_matches) root else "/", absolute);
            }
        }
        if (marker_uuid.len != 0 and match.depth == 0) {
            for (all) |meta| if (eq(u8, meta.uuid, marker_uuid)) match.consider(meta, "/", absolute);
        }
        if (match.ambiguous) return error.AmbiguousWorkspace;
        return if (match.workspace) |meta| .{ .workspace = meta, .source = .cwd } else null;
    }

    pub fn resolveFromEnvironment(self: Store, arena: *Arena, explicit: ?[]const u8, env: *const std.process.Environ.Map, cwd: ?[]const u8) !?WorkspaceSelection {
        return self.resolveWorkspace(arena, explicit, env.get(workspace_environment_variable), cwd);
    }

    /// Register a workspace, generating an ID and UUID if omitted. A supplied
    /// root and nonempty repo paths must name existing directories.
    pub fn initWorkspace(self: Store, arena: *Arena, input: WorkspaceMeta) !WorkspaceMeta {
        const a = arena.allocator();
        var meta = input;
        if (meta.uuid.len == 0) meta.uuid = try uuid(a, self.io);
        if (meta.id.len == 0) {
            const hash = std.hash.Wyhash.hash(0, meta.uuid);
            meta.id = try std.fmt.allocPrint(a, "{x:0>16}", .{hash});
        }
        if (eq(u8, meta.id, "workspaces")) return error.InvalidWorkspaceSelector;
        try validateWorkspaceSelector(meta.uuid);
        try validateMeta(meta);
        if (meta.root_dir.len != 0) meta.root_dir = try canonicalDir(self.io, a, meta.root_dir);
        const repos = try a.dupe(RepoEntry, meta.repos);
        meta.repos = repos;
        for (repos) |*repo| repo.path = try canonicalDir(self.io, a, repo.path);
        const root = if (meta.root_dir.len != 0) try Dir.openDirAbsolute(self.io, meta.root_dir, .{}) else null;
        defer if (root) |dir| dir.close(self.io);
        const dot: ?Value = if (root) |dir| try readJson(a, self.io, dir, ".jarvinnrc") else null;
        const old_uuid = if (dot) |doc| text(doc, "uuid") else "";
        if (old_uuid.len != 0 and !eq(u8, old_uuid, meta.uuid)) return error.WorkspaceAlreadyExists;

        const base = (try self.jarvinn(true)) orelse unreachable;
        defer base.close(self.io);
        const registry = try ensureChild(base, self.io, "workspaces");
        defer registry.close(self.io);
        for (try self.collect(a, base, registry)) |other| {
            if (eq(u8, other.uuid, meta.uuid)) return error.WorkspaceAlreadyExists;
            if (meta.root_dir.len != 0 and eq(u8, other.root_dir, meta.root_dir)) return error.WorkspaceAlreadyExists;
        }
        // Reserve both registrations; never truncate an existing legacy entity.
        try base.createDir(self.io, meta.id, private_dir);
        errdefer base.deleteTree(self.io, meta.id) catch {};
        try registry.createDir(self.io, meta.id, private_dir);
        errdefer registry.deleteTree(self.io, meta.id) catch {};
        const legacy = (try openChild(base, self.io, meta.id, false)) orelse return error.FileNotFound;
        defer legacy.close(self.io);
        const native = (try openChild(registry, self.io, meta.id, false)) orelse return error.FileNotFound;
        defer native.close(self.io);
        var manifest: Value = .{ .object = .{} };
        try set(&manifest, a, "repositories", .{ .array = .init(a) });
        for (repos) |repo| try updateLegacyRepo(a, &manifest, repo);
        try writeJson(self.io, legacy, "repos.json", manifest, false);
        try writeJson(self.io, native, "workspace.json", meta, false);
        try writeJson(self.io, legacy, "entity.json", .{
            .type = "workspace",
            .hash = meta.id,
            .uuid = meta.uuid,
            .name = meta.name,
            .path = meta.root_dir,
            .relations = &[_]LegacyIssues{.{ .provider = meta.provider, .url = meta.org_url, .metadata = .{ .project = meta.project } }},
        }, false);
        // C++ resolves a workspace with a non-path-derived ID via its UUID marker.
        if (root) |dir| {
            var marker = dot orelse Value{ .object = .{} };
            if (text(marker, "name").len == 0) try set(&marker, a, "name", .{ .string = meta.name });
            try set(&marker, a, "uuid", .{ .string = meta.uuid });
            try writeJson(self.io, dir, ".jarvinnrc", marker, dot != null);
        }
        assert(meta.uuid.len != 0);
        assert(meta.id.len != 0);
        return meta;
    }

    fn mutate(self: Store, id: []const u8, change: union(enum) { move: []const u8, add: RepoEntry, remove: []const u8 }) !void {
        try validateWorkspaceSelector(id);
        var arena = Arena.init(std.heap.page_allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const base = (try self.jarvinn(false)) orelse return error.WorkspaceNotFound;
        defer base.close(self.io);
        const native = try openChild(base, self.io, "workspaces", true);
        defer if (native) |dir| dir.close(self.io);
        var state = (try self.readState(a, base, native, id, true)) orelse return error.WorkspaceNotFound;
        const legacy_dir = if (state.legacy_entity != null) (try openChild(base, self.io, id, false)) orelse return error.FileNotFound else null;
        defer if (legacy_dir) |dir| dir.close(self.io);
        const native_dir = if (native) |registry| try openChild(registry, self.io, id, false) else null;
        defer if (native_dir) |dir| dir.close(self.io);
        var repos: std.ArrayList(RepoEntry) = .empty;
        try repos.appendSlice(a, state.meta.repos);
        var legacy_manifest = state.legacy_manifest orelse Value{ .object = .{} };
        switch (change) {
            .move => |new_root| {
                const absolute = try canonicalDir(self.io, a, new_root);
                if (eq(u8, absolute, state.meta.root_dir)) return;
                for (try self.collect(a, base, native)) |other| {
                    if (!eq(u8, other.id, id) and eq(u8, other.root_dir, absolute)) return error.WorkspaceAlreadyExists;
                }
                const old = std.mem.trimEnd(u8, state.meta.root_dir, "/");
                if (state.meta.root_dir.len != 0) for (repos.items) |*repo| {
                    if (!contained(state.meta.root_dir, repo.path)) continue;
                    const suffix = std.mem.trimStart(u8, repo.path[old.len..], "/");
                    repo.path = try path.join(a, &.{ absolute, suffix });
                    if (legacy_dir != null) try relocateLegacyRepo(&legacy_manifest, repo.*);
                };
                state.meta.root_dir = absolute;
                if (state.legacy_entity) |*entity| try set(entity, a, "path", .{ .string = absolute });
            },
            .add => |input| {
                try validateRepoName(input.name);
                var repo = input;
                repo.path = try canonicalDir(self.io, a, input.path);
                if (repoIndex(repos.items, repo.name)) |i| repos.items[i] = repo else try repos.append(a, repo);
                if (legacy_dir != null) try updateLegacyRepo(a, &legacy_manifest, repo);
            },
            .remove => |name| {
                try validateRepoName(name);
                const i = repoIndex(repos.items, name) orelse return; // C++ remove is idempotent.
                _ = repos.orderedRemove(i);
                if (legacy_dir != null) {
                    const entries = legacy_manifest.object.getPtr("repositories") orelse unreachable;
                    assert(entries.* == .array);
                    assert(i < entries.array.items.len);
                    _ = entries.array.orderedRemove(i);
                }
            },
        }
        state.meta.repos = repos.items;
        try validateMeta(state.meta);
        assert(eq(u8, id, state.meta.id));
        assert(native_dir != null or legacy_dir != null);
        if (native_dir) |dir| try writeJson(self.io, dir, "workspace.json", state.meta, true);
        if (legacy_dir) |dir| {
            try writeJson(self.io, dir, "repos.json", legacy_manifest, true);
            if (change == .move) try writeJson(self.io, dir, "entity.json", state.legacy_entity.?, true);
        }
    }

    /// Re-associate metadata after a filesystem move; never rename user files.
    pub fn moveWorkspace(self: Store, id: []const u8, new_root: []const u8) !void {
        return self.mutate(id, .{ .move = new_root });
    }

    /// Register/update an existing directory. Like the C++ CLI this is an upsert by name.
    pub fn addRepo(self: Store, id: []const u8, repo: RepoEntry) !void {
        return self.mutate(id, .{ .add = repo });
    }

    pub fn removeRepo(self: Store, id: []const u8, name: []const u8) !void {
        return self.mutate(id, .{ .remove = name });
    }
};

const LegacyIssues = struct {
    type: []const u8 = "issues",
    provider: []const u8,
    url: []const u8,
    credential_key: []const u8 = "token",
    primary: bool = true,
    metadata: struct { project: []const u8 },
};

fn repoIndex(repos: []const RepoEntry, name: []const u8) ?usize {
    for (repos, 0..) |repo, i| if (eq(u8, name, repo.name)) return i;
    return null;
}

fn updateLegacyRepo(a: Allocator, manifest: *Value, repo: RepoEntry) !void {
    const array = try manifest.object.getOrPut(a, "repositories");
    if (!array.found_existing) array.value_ptr.* = .{ .array = std.array_list.Managed(Value).init(a) };
    if (array.value_ptr.* != .array) return error.InvalidConfigFile;
    const items = &array.value_ptr.array;
    var found: ?*Value = null;
    for (items.items) |*item| if (eq(u8, text(item.*, "name"), repo.name)) {
        found = item;
        break;
    };
    const entry = found orelse blk: {
        const new = try items.addOne();
        new.* = .{ .object = .{} };
        try set(new, a, "name", .{ .string = repo.name });
        try set(new, a, "indexed", .{ .bool = true });
        break :blk new;
    };
    try set(entry, a, "source", .{ .string = repo.path });
    if (repo.default_branch.len != 0) try set(entry, a, "defaultBranch", .{ .string = repo.default_branch }) else _ = entry.object.orderedRemove("defaultBranch");
    var languages: std.array_list.Managed(Value) = .init(a);
    if (repo.language.len != 0) try languages.append(.{ .string = repo.language });
    try set(entry, a, "languages", .{ .array = languages });
    assert(items.items.len > 0);
    assert(eq(u8, text(entry.*, "name"), repo.name));
}

fn relocateLegacyRepo(manifest: *Value, repo: RepoEntry) !void {
    const entries = manifest.object.getPtr("repositories") orelse return error.InvalidConfigFile;
    if (entries.* != .array) return error.InvalidConfigFile;
    for (entries.array.items) |*item| {
        if (!eq(u8, text(item.*, "name"), repo.name)) continue;
        const source = item.object.getPtr("source") orelse return error.InvalidConfigFile;
        // Managed checkouts are relative to the storage directory, not the workspace root.
        if (source.* == .string and !std.mem.startsWith(u8, source.string, "{")) source.* = .{ .string = repo.path };
        return;
    }
    return error.InvalidConfigFile;
}

fn primaryWorkspace(entity: Value) []const u8 {
    const relations = field(entity, "relations");
    if (relations != .array) return "";
    var first: ?[]const u8 = null;
    for (relations.array.items) |rel| {
        if (!eq(u8, text(rel, "type"), "workspace")) continue;
        const target = text(rel, "target");
        const primary = field(rel, "primary");
        if (primary == .bool and primary.bool) return target;
        if (first == null) first = target;
    }
    return first orelse "";
}

const CwdMatch = struct {
    workspace: ?WorkspaceMeta = null,
    depth: usize = 0,
    ambiguous: bool = false,

    fn consider(self: *CwdMatch, meta: WorkspaceMeta, root: []const u8, cwd: []const u8) void {
        if (root.len == 0 or !contained(root, cwd)) return;
        const depth = std.mem.trimEnd(u8, root, "/").len;
        if (self.workspace == null or depth > self.depth) {
            self.* = .{ .workspace = meta, .depth = depth };
        } else if (depth == self.depth and !eq(u8, self.workspace.?.id, meta.id)) {
            self.ambiguous = true;
        }
        assert(self.workspace != null);
        assert(self.depth >= depth);
    }
};

fn findDotfile(a: Allocator, io: Io, absolute: []const u8) !?Value {
    assert(path.isAbsolute(absolute));
    var cursor = absolute;
    while (true) {
        const dir = try Dir.openDirAbsolute(io, cursor, .{});
        defer dir.close(io);
        if (try readJson(a, io, dir, ".jarvinnrc")) |dot| return dot;
        const parent = path.dirname(cursor) orelse return null;
        assert(parent.len < cursor.len);
        cursor = parent;
    }
}

pub const ConfigSource = enum {
    default,
    framework,
    user,
    fallback,

    pub fn annotation(self: ConfigSource) []const u8 {
        return switch (self) {
            .default => "[default]",
            .framework => "[framework]",
            .user => "[user]",
            .fallback => "[fallback]",
        };
    }
};

pub const ConfigEntry = struct { key: []const u8, value: []const u8 };
pub const ResolvedValue = struct { value: []const u8, source: ConfigSource };
pub const ResolvedEntry = struct { key: []const u8, resolved: ResolvedValue };

/// Flattened terminology/label keys with per-key provenance. Built-in and
/// detected framework data are supplied by the caller, which owns detection.
/// Entries and the resolver itself remain valid until the arena is reset.
pub const ConfigResolver = struct {
    a: Allocator,
    values: std.StringHashMapUnmanaged(ResolvedValue) = .empty,
    layer_mask: u8 = 0,

    pub fn init(arena: *Arena) ConfigResolver {
        return .{ .a = arena.allocator() };
    }

    fn put(self: *ConfigResolver, source: ConfigSource, entry: ConfigEntry) !void {
        if (entry.key.len == 0) return error.InvalidConfigKey;
        const slot = try self.values.getOrPut(self.a, entry.key);
        if (slot.found_existing and @backingInt(slot.value_ptr.source) > @backingInt(source)) return;
        if (!slot.found_existing) {
            slot.key_ptr.* = self.a.dupe(u8, entry.key) catch |err| {
                _ = self.values.remove(entry.key);
                return err;
            };
            slot.value_ptr.* = .{ .value = "", .source = source };
        }
        slot.value_ptr.* = .{ .value = try self.a.dupe(u8, entry.value), .source = source };
        assert(slot.key_ptr.len != 0);
        assert(slot.value_ptr.source == source);
    }

    pub fn addLayer(self: *ConfigResolver, source: ConfigSource, entries: []const ConfigEntry) !void {
        if (source == .fallback) return error.InvalidConfigLayer;
        const bit = @as(u8, 1) << @as(u3, @intCast(@backingInt(source)));
        if (self.layer_mask & bit != 0) return error.DuplicateConfigLayer;
        for (entries) |entry| if (entry.key.len == 0) return error.InvalidConfigKey;
        for (entries) |entry| try self.put(source, entry);
        self.layer_mask |= bit;
        assert(self.layer_mask & bit != 0);
    }

    pub fn loadDotfile(self: *ConfigResolver, io: Io, cwd: []const u8) !bool {
        const absolute = try canonicalDir(io, self.a, cwd);
        const dot = (try findDotfile(self.a, io, absolute)) orelse return false;
        var entries: std.ArrayList(ConfigEntry) = .empty;
        const terminology = field(dot, "terminology");
        if (terminology == .object) {
            var iter = terminology.object.iterator();
            while (iter.next()) |dep| {
                if (dep.key_ptr.len == 0) return error.InvalidConfigKey;
                for ([_][]const u8{ "short_label", "description", "verb" }) |key| {
                    const value = text(dep.value_ptr.*, key);
                    if (value.len == 0) continue;
                    const flat = try std.fmt.allocPrint(self.a, "terminology.{s}.{s}", .{ dep.key_ptr.*, key });
                    try entries.append(self.a, .{ .key = flat, .value = value });
                }
            }
        }
        try self.addLayer(.user, entries.items);
        return true;
    }

    pub fn resolve(self: ConfigResolver, key: []const u8) ResolvedValue {
        assert(key.len != 0);
        return self.values.get(key) orelse .{ .value = key, .source = .fallback };
    }

    pub fn has(self: ConfigResolver, key: []const u8) bool {
        assert(key.len != 0);
        return self.values.contains(key);
    }

    pub fn all(self: ConfigResolver) ![]const ResolvedEntry {
        const entries = try self.a.alloc(ResolvedEntry, self.values.count());
        var iter = self.values.iterator();
        var i: usize = 0;
        while (iter.next()) |entry| : (i += 1) entries[i] = .{ .key = entry.key_ptr.*, .resolved = entry.value_ptr.* };
        assert(i == entries.len);
        std.mem.sort(ResolvedEntry, entries, {}, struct {
            fn less(_: void, x: ResolvedEntry, y: ResolvedEntry) bool {
                return std.mem.lessThan(u8, x.key, y.key);
            }
        }.less);
        return entries;
    }
};

const testing = std.testing;

fn testPath(a: Allocator, dir: Dir, relative: []const u8) ![]const u8 {
    var buf: [Dir.max_path_bytes]u8 = undefined;
    const len = try dir.realPath(testing.io, &buf);
    return path.join(a, &.{ buf[0..len], relative });
}

test "registry is read-only until init; precedence, UUID, aliases, and safe IDs" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = Arena.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const store: Store = .{ .home = tmp.dir, .io = testing.io };
    try tmp.dir.createDirPath(testing.io, "work/repo/sub");
    try tmp.dir.createDirPath(testing.io, "work-other");
    const root = try testPath(a, tmp.dir, "work");
    const cwd = try testPath(a, tmp.dir, "work/repo/sub");
    const outside = try testPath(a, tmp.dir, "work-other");
    try testing.expectEqual(@as(usize, 0), (try store.listWorkspaces(&arena)).len);
    try testing.expectError(error.WorkspaceNotFound, store.resolveWorkspace(&arena, "missing", null, cwd));
    try testing.expectEqual(null, try openChild(tmp.dir, testing.io, ".jarvinn", false));
    const first = try store.initWorkspace(&arena, .{ .id = "first", .name = "shared", .root_dir = root });
    const second = try store.initWorkspace(&arena, .{ .name = "shared", .provider = "github", .org_url = "https://github.com/acme", .project = "proj" });
    try testing.expectEqual(@as(usize, 16), second.id.len);
    try testing.expectEqual(@as(usize, 36), first.uuid.len);
    try testing.expectError(error.AmbiguousWorkspace, store.resolveWorkspace(&arena, "shared", null, cwd));
    try testing.expectError(error.WorkspaceNotFound, store.resolveWorkspace(&arena, "unknown", "first", cwd));
    try testing.expectError(error.WorkspaceNotFound, store.resolveWorkspace(&arena, null, "unknown", cwd));
    try testing.expectError(error.InvalidWorkspaceSelector, store.resolveWorkspace(&arena, "../first", "first", cwd));
    const too_long: [129]u8 = @splat('a');
    try testing.expectError(error.InvalidWorkspaceSelector, validateWorkspaceSelector(&too_long));
    try testing.expectError(error.WorkspaceAlreadyExists, store.initWorkspace(&arena, .{ .name = "duplicate", .root_dir = root }));
    const selected = (try store.resolveWorkspace(&arena, second.id, "!invalid", "relative-invalid-cwd")).?;
    try testing.expectEqual(.explicit, selected.source);
    try testing.expectEqualStrings("proj", selected.workspace.project);
    var env: std.process.Environ.Map = .init(testing.allocator);
    defer env.deinit();
    try env.put(workspace_environment_variable, first.uuid);
    const env_match = (try store.resolveFromEnvironment(&arena, "", &env, null)).?;
    try testing.expectEqual(.environment, env_match.source);
    try testing.expectEqualStrings(first.id, env_match.workspace.id);
    const cwd_match = (try store.resolveWorkspace(&arena, null, "", cwd)).?;
    try testing.expectEqual(.cwd, cwd_match.source);
    try testing.expectEqualStrings(first.id, cwd_match.workspace.id);
    try testing.expectEqual(null, try store.resolveWorkspace(&arena, null, null, outside));
    try testing.expectEqual(@as(usize, 2), (try store.listWorkspaces(&arena)).len);
    const native = (try readJson(a, testing.io, tmp.dir, ".jarvinn/workspaces/first/workspace.json")).?;
    try testing.expectEqualStrings(first.id, text(native, "id"));
    try testing.expectEqualStrings(root, text(native, "root_dir"));
    const legacy = (try readJson(a, testing.io, tmp.dir, ".jarvinn/first/entity.json")).?;
    try testing.expectEqualStrings(first.id, text(legacy, "hash"));
    const dot = (try readJson(a, testing.io, tmp.dir, "work/.jarvinnrc")).?;
    try testing.expectEqualStrings(first.uuid, text(dot, "uuid"));
}

test "move re-associates local repos, preserves external repos, and never creates missing workspaces" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = Arena.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const store: Store = .{ .home = tmp.dir, .io = testing.io };
    try tmp.dir.createDirPath(testing.io, "before/lib/sub");
    try tmp.dir.createDirPath(testing.io, "external");
    const before = try testPath(a, tmp.dir, "before");
    const lib = try testPath(a, tmp.dir, "before/lib");
    const external = try testPath(a, tmp.dir, "external");
    _ = try store.initWorkspace(&arena, .{ .id = "moving", .name = "Moving workspace", .root_dir = before });
    try store.addRepo("moving", .{ .name = "lib", .path = lib, .language = "zig", .default_branch = "main" });
    try store.addRepo("moving", .{ .name = "lib", .path = lib, .language = "rust", .default_branch = "trunk" });
    try store.addRepo("moving", .{ .name = "external", .path = external });
    try testing.expectError(error.InvalidRepositoryName, store.addRepo("moving", .{ .name = "../lib", .path = lib }));
    try testing.expectError(error.WorkspaceNotFound, store.moveWorkspace("missing", external));
    try testing.expectError(error.WorkspaceNotFound, store.removeRepo("missing", "lib"));
    try tmp.dir.rename("before", tmp.dir, "after", testing.io);
    const after = try testPath(a, tmp.dir, "after");
    const moved_lib = try testPath(a, tmp.dir, "after/lib");
    try store.moveWorkspace("moving", after);
    const all = try store.listWorkspaces(&arena);
    try testing.expectEqual(@as(usize, 1), all.len);
    try testing.expectEqualStrings(after, all[0].root_dir);
    try testing.expectEqual(@as(usize, 2), all[0].repos.len);
    try testing.expectEqualStrings(moved_lib, all[0].repos[0].path);
    try testing.expectEqualStrings("rust", all[0].repos[0].language);
    try testing.expectEqualStrings("trunk", all[0].repos[0].default_branch);
    try testing.expectEqualStrings(external, all[0].repos[1].path);
    try testing.expectEqualStrings("moving", (try store.resolveWorkspace(&arena, null, null, moved_lib)).?.workspace.id);
    try store.removeRepo("moving", "lib");
    try store.removeRepo("moving", "lib");
    try testing.expectEqual(@as(usize, 1), (try store.listWorkspaces(&arena))[0].repos.len);
    const native = (try readJson(a, testing.io, tmp.dir, ".jarvinn/workspaces/moving/workspace.json")).?;
    try testing.expectEqualStrings(after, text(native, "root_dir"));
    try testing.expectEqual(@as(usize, 1), field(native, "repos").array.items.len);
}

test "C++ entity, repo manifest, directory relations and UUID marker round trip" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = Arena.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const store: Store = .{ .home = tmp.dir, .io = testing.io };
    try tmp.dir.createDirPath(testing.io, ".jarvinn/abc/repos/checkout");
    try tmp.dir.createDirPath(testing.io, ".jarvinn/dir");
    try tmp.dir.createDirPath(testing.io, "project/src");
    try tmp.dir.createDirPath(testing.io, "relocated/sub");
    const project = try testPath(a, tmp.dir, "project");
    const project_src = try testPath(a, tmp.dir, "project/src");
    const checkout = try testPath(a, tmp.dir, ".jarvinn/abc/repos/checkout");
    const relocated = try testPath(a, tmp.dir, "relocated/sub");
    try tmp.dir.writeFile(testing.io, .{ .sub_path = ".jarvinn/abc/entity.json", .data =
        \\{"type":"workspace","hash":"abc","name":"Legacy","uuid":"ws-uuid","created_at":"2024-01-01T10:00:00Z",
        \\ "relations":[{"type":"issues","primary":true,"provider":"azdo","url":"https://dev.azure.com/example","metadata":{"project":"LegacyProj"}}]}
    });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = ".jarvinn/abc/repos.json", .data =
        \\{"repositories":[{"name":"checkout","source":{"clone":"origin"},"role":"docs","indexed":false,"defaultBranch":"main","languages":["cpp","zig"]}],"preserve":true}
    });
    try writeJson(testing.io, tmp.dir, ".jarvinn/dir/entity.json", .{
        .type = "directory",
        .hash = "dir",
        .path = project,
        .relations = &.{.{ .type = "workspace", .target = "abc", .primary = true }},
    }, false);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "relocated/.jarvinnrc", .data = "{\"name\":\"Legacy\",\"uuid\":\"ws-uuid\"}" });
    try testing.expectError(error.NotAWorkspace, store.resolveWorkspace(&arena, "dir", null, null));
    const selected = (try store.resolveWorkspace(&arena, "Legacy", null, null)).?.workspace;
    try testing.expectEqualStrings("azdo", selected.provider);
    try testing.expectEqualStrings("LegacyProj", selected.project);
    try testing.expectEqualStrings(checkout, selected.repos[0].path);
    try testing.expectEqualStrings("cpp", selected.repos[0].language);
    try testing.expectEqualStrings("abc", (try store.resolveWorkspace(&arena, null, null, project_src)).?.workspace.id);
    try testing.expectEqualStrings("abc", (try store.resolveWorkspace(&arena, null, null, relocated)).?.workspace.id);
    try store.addRepo("abc", .{ .name = "new", .path = project, .language = "go" });
    try store.moveWorkspace("abc", project);
    const manifest = (try readJson(a, testing.io, tmp.dir, ".jarvinn/abc/repos.json")).?;
    try testing.expect(field(manifest, "preserve").bool);
    const old = field(manifest, "repositories").array.items[0];
    try testing.expectEqualStrings("docs", text(old, "role"));
    try testing.expectEqualStrings("origin", text(field(old, "source"), "clone"));
    const entity = (try readJson(a, testing.io, tmp.dir, ".jarvinn/abc/entity.json")).?;
    try testing.expectEqualStrings("2024-01-01T10:00:00Z", text(entity, "created_at"));
    try testing.expectEqualStrings(project, text(entity, "path"));
}

test "dotfile JSON overrides framework per key, with nearest-file and fallback semantics" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = Arena.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try tmp.dir.createDirPath(testing.io, "project/sub");
    const sub = try testPath(a, tmp.dir, "project/sub");
    try tmp.dir.writeFile(testing.io, .{ .sub_path = ".jarvinnrc", .data = "{\"terminology\":{\"fn\":{\"description\":\"parent\"}}}" });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "project/.jarvinnrc", .data =
        \\{"name":"demo","uuid":"workspace-id","terminology":{"fn":{"short_label":"custom","verb":""},"x":{"verb":"calls"}}}
    });
    var resolver = ConfigResolver.init(&arena);
    try resolver.addLayer(.framework, &.{.{ .key = "terminology.fn.short_label", .value = "framework label" }});
    try resolver.addLayer(.default, &.{
        .{ .key = "terminology.fn.short_label", .value = "generic label" },
        .{ .key = "terminology.fn.verb", .value = "invokes" },
    });
    try testing.expectEqualStrings("[framework]", resolver.resolve("terminology.fn.short_label").source.annotation());
    try testing.expect(try resolver.loadDotfile(testing.io, sub));
    try testing.expectEqualStrings("custom", resolver.resolve("terminology.fn.short_label").value);
    try testing.expectEqualStrings("[user]", resolver.resolve("terminology.fn.short_label").source.annotation());
    try testing.expectEqualStrings("[default]", resolver.resolve("terminology.fn.verb").source.annotation());
    try testing.expectEqualStrings("calls", resolver.resolve("terminology.x.verb").value);
    try testing.expect(!resolver.has("terminology.fn.description"));
    try testing.expectEqualStrings("missing", resolver.resolve("missing").value);
    try testing.expectEqual(.fallback, resolver.resolve("missing").source);
    try testing.expectError(error.DuplicateConfigLayer, resolver.addLayer(.default, &.{}));
    try testing.expectError(error.InvalidConfigLayer, resolver.addLayer(.fallback, &.{}));
    const all = try resolver.all();
    try testing.expectEqual(@as(usize, 3), all.len);
    try testing.expectEqualStrings("terminology.fn.short_label", all[0].key);
    try testing.expectEqualStrings("terminology.x.verb", all[2].key);
}

test "malformed, forged, and symlink registrations never resolve" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = Arena.init(testing.allocator);
    defer arena.deinit();
    const store: Store = .{ .home = tmp.dir, .io = testing.io };
    try tmp.dir.createDirPath(testing.io, ".jarvinn/workspaces/forged");
    try writeJson(testing.io, tmp.dir, ".jarvinn/workspaces/forged/workspace.json", .{ .id = "somewhere", .name = "Forged" }, false);
    try testing.expectError(error.RegistrationMismatch, store.resolveWorkspace(&arena, "forged", null, null));
    try tmp.dir.symLink(testing.io, "forged", ".jarvinn/workspaces/link", .{ .is_directory = true });
    try testing.expectError(error.InvalidRegistration, store.resolveWorkspace(&arena, "link", null, null));
    try tmp.dir.createDirPath(testing.io, ".jarvinn/workspaces/corrupt");
    try tmp.dir.writeFile(testing.io, .{ .sub_path = ".jarvinn/workspaces/corrupt/workspace.json", .data = "[42]" });
    try testing.expectError(error.InvalidConfigFile, store.resolveWorkspace(&arena, "corrupt", null, null));
    try testing.expectError(error.WorkspaceNotFound, store.resolveWorkspace(&arena, "unknown", null, null));
    try tmp.dir.createDirPath(testing.io, ".jarvinn/workspaces/standalone");
    try writeJson(testing.io, tmp.dir, ".jarvinn/workspaces/standalone/workspace.json", .{ .id = "standalone", .name = "Healthy" }, false);
    try testing.expectEqualStrings("standalone", (try store.resolveWorkspace(&arena, "Healthy", null, null)).?.workspace.id);
    try testing.expectEqual(@as(usize, 1), (try store.listWorkspaces(&arena)).len);
    try testing.expectError(error.InvalidConfigFile, store.addRepo("corrupt", .{ .name = "new", .path = "/" }));
}

test "legacy local directory-only registrations are cwd context, not explicit workspaces" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena = Arena.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const store: Store = .{ .home = tmp.dir, .home_is_jarvinn = true, .io = testing.io };
    try tmp.dir.createDirPath(testing.io, "local");
    try tmp.dir.createDirPath(testing.io, "checkout/sub");
    const root = try testPath(a, tmp.dir, "checkout");
    const cwd = try testPath(a, tmp.dir, "checkout/sub");
    try writeJson(testing.io, tmp.dir, "local/local.json", .{ .name = "Local checkout", .uuid = "local-uuid", .rootDir = root }, false);
    try writeJson(testing.io, tmp.dir, "checkout/.jarvinnrc", .{ .name = "Local checkout", .uuid = "local-uuid" }, false);
    try testing.expectEqual(@as(usize, 0), (try store.listWorkspaces(&arena)).len);
    try testing.expectError(error.NotAWorkspace, store.resolveWorkspace(&arena, "local", null, cwd));
    const selected = (try store.resolveWorkspace(&arena, null, null, cwd)).?;
    try testing.expectEqual(.cwd, selected.source);
    try testing.expectEqualStrings("local", selected.workspace.id);
    try tmp.dir.rename("checkout", tmp.dir, "new", testing.io);
    const moved = try testPath(a, tmp.dir, "new/sub");
    try testing.expectEqualStrings("local", (try store.resolveWorkspace(&arena, null, null, moved)).?.workspace.id);
}
