const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const assert = std.debug.assert;

pub const redaction_marker = "[redacted]";

/// Owns an exact-size, non-growing allocation. Treat this value as move-only:
/// deinit exactly one owner, and do not retain reveal() views after deinit.
/// Neither formatting nor JSON serialization reveals the contents.
pub const SecretBuffer = struct {
    // Structural formatting ({any}) cannot traverse the allocation either.
    storage: ?*align(@alignOf(Header)) anyopaque = null,

    const Header = struct { allocator: Allocator, len: usize };
    const alignment = std.mem.Alignment.fromByteUnits(@alignOf(Header));

    pub fn init(allocator: Allocator, value: []const u8) Allocator.Error!SecretBuffer {
        return copy(allocator, value, false);
    }

    fn copy(allocator: Allocator, value: []const u8, sentinel: bool) Allocator.Error!SecretBuffer {
        const len = std.math.add(usize, value.len, @intFromBool(sentinel)) catch return error.OutOfMemory;
        if (len == 0) return .{};
        const total = std.math.add(usize, @sizeOf(Header), len) catch return error.OutOfMemory;
        const storage = allocator.rawAlloc(total, alignment, @returnAddress()) orelse return error.OutOfMemory;
        const header: *Header = @ptrCast(@alignCast(storage));
        header.* = .{ .allocator = allocator, .len = len };
        const bytes = storage[@sizeOf(Header)..][0..len];
        @memcpy(bytes[0..value.len], value);
        if (sentinel) bytes[value.len] = 0;
        return .{ .storage = header };
    }

    pub fn reveal(self: *const SecretBuffer) []const u8 {
        const header: *const Header = @ptrCast(self.storage orelse return &.{});
        const storage: [*]const u8 = @ptrCast(header);
        return storage[@sizeOf(Header)..][0..header.len];
    }

    pub fn deinit(self: *SecretBuffer) void {
        const header: *Header = @ptrCast(self.storage orelse return);
        const storage: [*]u8 = @ptrCast(header);
        const allocator = header.allocator;
        const bytes = storage[0 .. @sizeOf(Header) + header.len];
        // Pair rawAlloc/rawFree so Allocator.free's debug poison does not
        // replace the scrubbed bytes before they reach the backing allocator.
        std.crypto.secureZero(u8, bytes);
        allocator.rawFree(bytes, alignment, @returnAddress());
        self.* = .{};
    }

    pub fn format(_: SecretBuffer, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll(redaction_marker);
    }

    pub fn jsonStringify(_: SecretBuffer, writer: *std.json.Stringify) std.json.Stringify.Error!void {
        try writer.write(redaction_marker);
    }
};

/// Tokens are byte strings, not necessarily UTF-8 or NUL-terminated.
pub const SecretString = SecretBuffer;

pub const StoreError = Allocator.Error || error{
    NotFound,
    InvalidAccount,
    InvalidValue,
    PermissionDenied,
    UnsupportedPlatform,
    EnvironmentFailure,
    KeychainFailure,
    DuplicateItem,
};

/// Borrowed interface: backend must outlive this handle. Returned secrets and
/// account lists belong to the caller; call deinit/freeAccounts respectively.
pub const CredentialStore = struct {
    context: *anyopaque,
    vtable: *const VTable,

    const VTable = struct {
        get: *const fn (*anyopaque, Allocator, []const u8) StoreError!SecretString,
        set: *const fn (*anyopaque, []const u8, []const u8) StoreError!void,
        delete: *const fn (*anyopaque, []const u8) StoreError!void,
        list_accounts: *const fn (*anyopaque, Allocator) StoreError![][]u8,
    };

    /// Adapt a backend exposing get, set, delete and listAccounts.
    pub fn from(comptime T: type, backend: *T) CredentialStore {
        const Adapter = struct {
            fn get(ctx: *anyopaque, allocator: Allocator, account: []const u8) StoreError!SecretString {
                const self: *T = @ptrCast(@alignCast(ctx));
                return self.get(allocator, account);
            }
            fn set(ctx: *anyopaque, account: []const u8, value: []const u8) StoreError!void {
                const self: *T = @ptrCast(@alignCast(ctx));
                return self.set(account, value);
            }
            fn delete(ctx: *anyopaque, account: []const u8) StoreError!void {
                const self: *T = @ptrCast(@alignCast(ctx));
                return self.delete(account);
            }
            fn listAccounts(ctx: *anyopaque, allocator: Allocator) StoreError![][]u8 {
                const self: *T = @ptrCast(@alignCast(ctx));
                return self.listAccounts(allocator);
            }

            const vtable: VTable = .{
                .get = @This().get,
                .set = @This().set,
                .delete = @This().delete,
                .list_accounts = @This().listAccounts,
            };
        };
        return .{ .context = backend, .vtable = &Adapter.vtable };
    }

    pub fn get(self: CredentialStore, allocator: Allocator, account: []const u8) StoreError!SecretString {
        return self.vtable.get(self.context, allocator, account);
    }

    pub fn set(self: CredentialStore, account: []const u8, value: []const u8) StoreError!void {
        return self.vtable.set(self.context, account, value);
    }

    pub fn delete(self: CredentialStore, account: []const u8) StoreError!void {
        return self.vtable.delete(self.context, account);
    }

    pub fn listAccounts(self: CredentialStore, allocator: Allocator) StoreError![][]u8 {
        return self.vtable.list_accounts(self.context, allocator);
    }

    /// Use for each authenticated request, including redirects. `binding` is
    /// trusted configuration, not derived from the request or redirect URL.
    /// A denied destination is never allowed to trigger a store read.
    pub fn getForRequest(
        self: CredentialStore,
        allocator: Allocator,
        binding: CredentialBinding,
        request_url: []const u8,
        audit: ?AuditLogger,
    ) DispatchError!SecretString {
        validateCredentialOrigin(binding.origin, request_url) catch |err| {
            if (audit) |logger| logger.emit(.{ .denied = err });
            return err;
        };
        const secret = self.get(allocator, binding.account) catch |err| {
            if (audit) |logger| logger.emit(.{ .lookup_failed = err });
            return err;
        };
        if (audit) |logger| logger.emit(.access);
        return secret;
    }
};

pub fn freeAccounts(allocator: Allocator, accounts: [][]u8) void {
    for (accounts) |account| allocator.free(account);
    allocator.free(accounts);
}

const AccountList = struct {
    items: std.ArrayList([]u8) = .empty,

    fn add(self: *AccountList, allocator: Allocator, account: []u8) Allocator.Error!void {
        errdefer allocator.free(account);
        try self.items.append(allocator, account);
    }

    fn deinit(self: *AccountList, allocator: Allocator) void {
        for (self.items.items) |account| allocator.free(account);
        self.items.deinit(allocator);
    }

    fn finish(self: *AccountList, allocator: Allocator) Allocator.Error![][]u8 {
        const accounts = try self.items.toOwnedSlice(allocator);
        std.mem.sortUnstable([]u8, accounts, {}, struct {
            fn lessThan(_: void, a: []u8, b: []u8) bool {
                return std.mem.lessThan(u8, a, b);
            }
        }.lessThan);
        return accounts;
    }
};

const max_account_bytes = 4096;
const max_env_value_bytes = 65_536;

fn validCredentialText(text: []const u8, limit: usize) bool {
    if (text.len == 0 or text.len > limit) return false;
    for (text) |c| if (c < 0x20 or c == 0x7f) return false;
    return true;
}

pub const MemoryStore = struct {
    allocator: Allocator,
    entries: std.StringHashMapUnmanaged(SecretString) = .empty,

    pub fn init(allocator: Allocator) MemoryStore {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *MemoryStore) void {
        var iter = self.entries.iterator();
        while (iter.next()) |entry| {
            entry.value_ptr.deinit();
            self.allocator.free(entry.key_ptr.*);
        }
        self.entries.deinit(self.allocator);
        self.entries = .empty;
    }

    pub fn asStore(self: *MemoryStore) CredentialStore {
        return .from(MemoryStore, self);
    }

    pub fn get(self: *const MemoryStore, allocator: Allocator, account: []const u8) StoreError!SecretString {
        if (!validCredentialText(account, max_account_bytes)) return error.InvalidAccount;
        const secret = self.entries.getPtr(account) orelse return error.NotFound;
        return .init(allocator, secret.reveal());
    }

    pub fn set(self: *MemoryStore, account: []const u8, value: []const u8) StoreError!void {
        if (!validCredentialText(account, max_account_bytes)) return error.InvalidAccount;
        var replacement = try SecretString.init(self.allocator, value);
        errdefer replacement.deinit();
        if (self.entries.getPtr(account)) |previous| {
            previous.deinit();
            previous.* = replacement;
            return;
        }
        const key = try self.allocator.dupe(u8, account);
        errdefer self.allocator.free(key);
        try self.entries.putNoClobber(self.allocator, key, replacement);
    }

    pub fn delete(self: *MemoryStore, account: []const u8) StoreError!void {
        if (!validCredentialText(account, max_account_bytes)) return error.InvalidAccount;
        var existing = self.entries.fetchRemove(account) orelse return error.NotFound;
        existing.value.deinit();
        self.allocator.free(existing.key);
    }

    pub fn listAccounts(self: *const MemoryStore, allocator: Allocator) StoreError![][]u8 {
        var accounts: AccountList = .{};
        errdefer accounts.deinit(allocator);
        var keys = self.entries.keyIterator();
        while (keys.next()) |key| try accounts.add(allocator, try allocator.dupe(u8, key.*));
        return accounts.finish(allocator);
    }
};

/// Accesses the process's libc environment, which owns its own copies of the
/// values. Environment writes cannot securely erase those libc-owned copies.
/// Do not use concurrently with environment mutation elsewhere in the process.
pub const EnvStore = struct {
    allocator: Allocator,

    const prefix = "JARVINN_CRED_";
    const supported = builtin.link_libc and switch (builtin.os.tag) {
        .macos, .linux, .freebsd, .openbsd, .netbsd, .dragonfly => true,
        else => false,
    };

    extern "c" fn setenv([*:0]const u8, [*:0]const u8, c_int) c_int;
    extern "c" fn unsetenv([*:0]const u8) c_int;
    extern "c" fn _NSGetEnviron() *[*:null]const ?[*:0]const u8;

    pub fn init(allocator: Allocator) EnvStore {
        return .{ .allocator = allocator };
    }

    pub fn asStore(self: *EnvStore) CredentialStore {
        return .from(EnvStore, self);
    }

    fn envName(self: *const EnvStore, account: []const u8) StoreError![:0]u8 {
        if (!validCredentialText(account, max_account_bytes) or std.mem.findScalar(u8, account, '=') != null)
            return error.InvalidAccount;
        const name = try self.allocator.allocSentinel(u8, prefix.len + account.len, 0);
        @memcpy(name[0..prefix.len], prefix);
        for (account, name[prefix.len..]) |c, *out| out.* = if (c == ':') '_' else std.ascii.toUpper(c);
        assert(name[name.len] == 0);
        return name;
    }

    fn readValue(raw: [*:0]const u8) ?[]const u8 {
        var len: usize = 0;
        while (len <= max_env_value_bytes) : (len += 1) {
            const c = raw[len];
            if (c == 0) return if (len == 0) null else raw[0..len];
            if (c < 0x20 or c == 0x7f) return null;
        }
        return null;
    }

    pub fn get(self: *const EnvStore, allocator: Allocator, account: []const u8) StoreError!SecretString {
        if (!supported) return error.UnsupportedPlatform;
        const name = try self.envName(account);
        defer self.allocator.free(name);
        const raw = std.c.getenv(name) orelse return error.NotFound;
        return .init(allocator, readValue(raw) orelse return error.NotFound);
    }

    pub fn set(self: *const EnvStore, account: []const u8, value: []const u8) StoreError!void {
        if (!supported) return error.UnsupportedPlatform;
        const name = try self.envName(account);
        defer self.allocator.free(name);
        if (!validCredentialText(value, max_env_value_bytes)) return error.InvalidValue;
        var c_value = try SecretBuffer.copy(self.allocator, value, true);
        defer c_value.deinit();
        if (setenv(name, c_value.reveal()[0..value.len :0], 1) != 0) return error.EnvironmentFailure;
    }

    pub fn delete(self: *const EnvStore, account: []const u8) StoreError!void {
        if (!supported) return error.UnsupportedPlatform;
        const name = try self.envName(account);
        defer self.allocator.free(name);
        if (unsetenv(name) != 0) return error.EnvironmentFailure;
    }

    /// Lists canonical names (uppercase, ':' mapped to '_') without reading
    /// credential values. The inherited environment may contain invalid values.
    pub fn listAccounts(_: *const EnvStore, allocator: Allocator) StoreError![][]u8 {
        if (!supported) return error.UnsupportedPlatform;
        const environ = if (builtin.os.tag == .macos) _NSGetEnviron().* else std.c.environ;
        var accounts: AccountList = .{};
        errdefer accounts.deinit(allocator);
        var i: usize = 0;
        while (environ[i]) |entry| : (i += 1) {
            // Scan only the name; do not copy, scan or parse the value.
            var len: usize = 0;
            while (len <= prefix.len + max_account_bytes and entry[len] != 0 and entry[len] != '=') : (len += 1) {}
            if (len <= prefix.len or len > prefix.len + max_account_bytes or entry[len] != '=') continue;
            const name = entry[0..len];
            if (!std.mem.startsWith(u8, name, prefix)) continue;
            const account = name[prefix.len..];
            if (!validCredentialText(account, max_account_bytes)) continue;
            for (account) |c| {
                if (std.ascii.isLower(c) or c == ':') break;
            } else try accounts.add(allocator, try allocator.dupe(u8, account));
        }
        return accounts.finish(allocator);
    }
};

pub const OriginError = error{ InvalidUrl, UnsupportedScheme, InsecureOrigin, OriginMismatch };
pub const DispatchError = StoreError || OriginError;

pub const CredentialBinding = struct {
    account: []const u8,
    origin: []const u8,
};

/// The audit payload contains no account, URL, token, or caller-provided text.
pub const AuditEvent = union(enum) {
    access,
    denied: OriginError,
    lookup_failed: StoreError,
};

pub const AuditLogger = struct {
    context: ?*anyopaque = null,
    callback: *const fn (?*anyopaque, AuditEvent) void,

    pub fn emit(self: AuditLogger, event: AuditEvent) void {
        self.callback(self.context, event);
    }
};

pub const Origin = struct {
    scheme: enum { http, https },
    host: union(enum) {
        dns: Domain,
        ipv6: [16]u8,
    },
    port: u16,

    const Domain = struct {
        bytes: [254]u8 = @splat(0),
        len: u8,
    };

    pub fn eql(a: Origin, b: Origin) bool {
        if (a.scheme != b.scheme or a.port != b.port) return false;
        return switch (a.host) {
            .dns => |left| b.host == .dns and std.mem.eql(u8, left.bytes[0..left.len], b.host.dns.bytes[0..b.host.dns.len]),
            .ipv6 => |left| b.host == .ipv6 and std.mem.eql(u8, &left, &b.host.ipv6),
        };
    }

    pub fn format(self: Origin, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("{s}://", .{@tagName(self.scheme)});
        switch (self.host) {
            .dns => |domain| try writer.writeAll(domain.bytes[0..domain.len]),
            .ipv6 => |bytes| try writer.print("[{f}]", .{std.Io.net.Ip6Address.Unresolved{
                .bytes = bytes,
                .interface_name = null,
            }}),
        }
        if (self.port != (if (self.scheme == .https) @as(u16, 443) else 80)) try writer.print(":{d}", .{self.port});
    }
};

fn parsePort(port: []const u8) OriginError!u16 {
    if (port.len == 0 or port.len > 5) return error.InvalidUrl;
    var result: u16 = 0;
    for (port) |c| {
        if (!std.ascii.isDigit(c)) return error.InvalidUrl;
        result = std.math.mul(u16, result, 10) catch return error.InvalidUrl;
        result = std.math.add(u16, result, c - '0') catch return error.InvalidUrl;
    }
    if (result == 0) return error.InvalidUrl;
    return result;
}

fn parseIpv6(host: []const u8) OriginError![16]u8 {
    // Longest valid spelling has six hextets and one dotted IPv4 tail.
    if (host.len > 45 or std.mem.findScalar(u8, host, '%') != null) return error.InvalidUrl;
    if (std.mem.find(u8, host, "::") != null) {
        var explicit_groups: usize = 0;
        var groups = std.mem.splitScalar(u8, host, ':');
        while (groups.next()) |group| {
            if (group.len != 0) explicit_groups += if (std.mem.findScalar(u8, group, '.') == null) @as(usize, 1) else 2;
        }
        // The standard library parser also accepts a zero-length compression.
        if (explicit_groups >= 8) return error.InvalidUrl;
    }
    return switch (std.Io.net.Ip6Address.Unresolved.parse(host)) {
        .success => |ip| ip.bytes,
        else => error.InvalidUrl,
    };
}

fn parseDomain(host: []const u8) OriginError!Origin.Domain {
    if (host.len == 0 or host.len > 254) return error.InvalidUrl;
    // Preserve a DNS root dot as distinct rather than silently treating that
    // origin as equivalent. Do not accept root dots on numeric IPv4 addresses.
    const bare = if (host[host.len - 1] == '.') host[0 .. host.len - 1] else host;
    if (bare.len == 0 or bare.len > 253) return error.InvalidUrl;
    var labels = std.mem.splitScalar(u8, bare, '.');
    var last: []const u8 = undefined;
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63 or label[0] == '-' or label[label.len - 1] == '-') return error.InvalidUrl;
        for (label) |c| if (!std.ascii.isAlphanumeric(c) and c != '-') return error.InvalidUrl;
        last = label;
    }
    // Reject parser-dependent IPv4 spellings: short, octal, hex, or single
    // integer addresses. WHATWG-like parsers interpret numeric final labels as IPs.
    const numeric_host = for (last) |c| {
        if (!std.ascii.isDigit(c)) break false;
    } else true;
    const hex_host = last.len >= 2 and std.ascii.eqlIgnoreCase(last[0..2], "0x") and for (last[2..]) |c| {
        if (!std.ascii.isHex(c)) break false;
    } else true;
    if (numeric_host or hex_host) _ = std.Io.net.Ip4Address.parse(host, 0) catch return error.InvalidUrl;

    var result: Origin.Domain = .{ .len = @intCast(host.len) };
    for (host, result.bytes[0..host.len]) |c, *out| out.* = std.ascii.toLower(c);
    return result;
}

/// Parses the authority of an absolute HTTP(S) URL. Userinfo, ambiguous host
/// encodings, controls/whitespace and backslashes are rejected. Path, query and
/// fragment do not participate in the origin comparison.
pub fn normalizeOrigin(url: []const u8) OriginError!Origin {
    for (url) |c| if (c <= 0x20 or c == 0x7f or c == '\\') return error.InvalidUrl;
    const scheme_end = std.mem.find(u8, url, "://") orelse return error.InvalidUrl;
    const scheme = url[0..scheme_end];
    var origin: Origin = if (std.ascii.eqlIgnoreCase(scheme, "https"))
        .{ .scheme = .https, .host = undefined, .port = 443 }
    else if (std.ascii.eqlIgnoreCase(scheme, "http"))
        .{ .scheme = .http, .host = undefined, .port = 80 }
    else
        return error.UnsupportedScheme;
    const remainder = url[scheme_end + 3 ..];
    const authority = remainder[0..(std.mem.findAny(u8, remainder, "/?#") orelse remainder.len)];
    if (authority.len == 0) return error.InvalidUrl;

    if (authority[0] == '[') {
        const close = std.mem.findScalar(u8, authority, ']') orelse return error.InvalidUrl;
        origin.host = .{ .ipv6 = try parseIpv6(authority[1..close]) };
        const tail = authority[close + 1 ..];
        if (tail.len != 0) {
            if (tail[0] != ':') return error.InvalidUrl;
            origin.port = try parsePort(tail[1..]);
        }
    } else {
        const colon = std.mem.findScalar(u8, authority, ':') orelse authority.len;
        origin.host = .{ .dns = try parseDomain(authority[0..colon]) };
        if (colon != authority.len) origin.port = try parsePort(authority[colon + 1 ..]);
    }
    assert(origin.port != 0);
    return origin;
}

/// Matches the native credential rule: even same-origin HTTP is not eligible.
/// Provider-specific checks (e.g. Azure organization paths) belong above this.
pub fn validateCredentialOrigin(configured_origin: []const u8, request_url: []const u8) OriginError!void {
    const configured = try normalizeOrigin(configured_origin);
    const request = try normalizeOrigin(request_url);
    if (configured.scheme != .https or request.scheme != .https) return error.InsecureOrigin;
    if (!configured.eql(request)) return error.OriginMismatch;
}

/// Emit the native CLI's prefix/suffix mask only for printable ASCII tokens.
/// This is display-only, not a way to redact a token from arbitrary text.
pub fn maskToken(allocator: Allocator, token: []const u8) Allocator.Error![]u8 {
    if (std.mem.eql(u8, token, "****")) return allocator.dupe(u8, redaction_marker);
    if (token.len <= 8 or std.mem.eql(u8, token[4 .. token.len - 4], "..."))
        return allocator.dupe(u8, "****");
    for (token) |c| if (c < 0x21 or c > 0x7e) return allocator.dupe(u8, "****");
    return std.fmt.allocPrint(allocator, "{s}...{s}", .{ token[0..4], token[token.len - 4 ..] });
}

/// Removes exact occurrences of known secret bytes. Apply to raw text before
/// passing it to a JSON encoder (encoded variants are not searched). Empty
/// secrets are ignored. Overlapping matches are merged so no tail can leak.
/// If a marker or new boundary still spells a known secret, suppress the text.
pub fn redactSecrets(allocator: Allocator, text: []const u8, secrets: []const []const u8) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var copied: usize = 0;
    var covered_end: usize = 0;
    for (text, 0..) |_, i| {
        var match_end = i;
        for (secrets) |secret| {
            if (secret.len > match_end - i and std.mem.startsWith(u8, text[i..], secret)) match_end = i + secret.len;
        }
        if (match_end == i) continue;
        if (i >= covered_end) {
            assert(copied <= i);
            try out.appendSlice(allocator, text[copied..i]);
            try out.appendSlice(allocator, redaction_marker);
        }
        covered_end = @max(covered_end, match_end);
        copied = covered_end;
    }
    try out.appendSlice(allocator, text[copied..]);
    for (secrets) |secret| {
        if (secret.len != 0 and std.mem.find(u8, out.items, secret) != null) {
            out.deinit(allocator);
            return allocator.alloc(u8, 0);
        }
    }
    return out.toOwnedSlice(allocator);
}

/// Generic-password entries compatible with the native jarvinn store. The
/// value is the opaque payload supplied by the caller, not an encoded token.
pub const KeychainStore = struct {
    pub const service = "jarvinn";
    const supported = builtin.os.tag == .macos;

    pub fn asStore(self: *KeychainStore) CredentialStore {
        return .from(KeychainStore, self);
    }

    fn accountQuery(account: []const u8) StoreError!Darwin.Ref {
        if (!validCredentialText(account, max_account_bytes) or !std.unicode.utf8ValidateSlice(account))
            return error.InvalidAccount;
        const query = try serviceQuery();
        errdefer Darwin.CFRelease(query);
        const account_ref = try Darwin.string(account);
        defer Darwin.CFRelease(account_ref);
        Darwin.CFDictionarySetValue(query, Darwin.kSecAttrAccount, account_ref);
        return query;
    }

    fn serviceQuery() StoreError!Darwin.Ref {
        const service_ref = try Darwin.string(service);
        defer Darwin.CFRelease(service_ref);
        const query = try Darwin.dictionary();
        Darwin.CFDictionarySetValue(query, Darwin.kSecClass, Darwin.kSecClassGenericPassword);
        Darwin.CFDictionarySetValue(query, Darwin.kSecAttrService, service_ref);
        return query;
    }

    pub fn get(_: *const KeychainStore, allocator: Allocator, account: []const u8) StoreError!SecretString {
        if (!supported) return error.UnsupportedPlatform;
        const query = try accountQuery(account);
        defer Darwin.CFRelease(query);
        Darwin.CFDictionarySetValue(query, Darwin.kSecReturnData, Darwin.kCFBooleanTrue);
        var result: ?Darwin.Ref = null;
        defer if (result) |ref| Darwin.CFRelease(ref);
        try Darwin.check(Darwin.SecItemCopyMatching(query, &result));
        const data = result orelse return error.KeychainFailure;
        if (Darwin.CFGetTypeID(data) != Darwin.CFDataGetTypeID()) return error.KeychainFailure;
        const count = std.math.cast(usize, Darwin.CFDataGetLength(data)) orelse return error.KeychainFailure;
        if (count == 0) return .{};
        const bytes = Darwin.CFDataGetBytePtr(data) orelse return error.KeychainFailure;
        // CoreFoundation owns its result; only our copy can be scrubbed.
        return .init(allocator, bytes[0..count]);
    }

    pub fn set(_: *const KeychainStore, account: []const u8, value: []const u8) StoreError!void {
        if (!supported) return error.UnsupportedPlatform;
        const attrs = try accountQuery(account);
        defer Darwin.CFRelease(attrs);
        const len = std.math.cast(Darwin.Index, value.len) orelse return error.InvalidValue;
        const data = Darwin.CFDataCreateWithBytesNoCopy(null, value.ptr, len, Darwin.kCFAllocatorNull) orelse
            return error.OutOfMemory;
        defer Darwin.CFRelease(data);
        const access = try Darwin.callerOnlyAccess();
        defer Darwin.CFRelease(access);
        Darwin.CFDictionarySetValue(attrs, Darwin.kSecValueData, data);
        Darwin.CFDictionarySetValue(attrs, Darwin.kSecAttrAccessible, Darwin.kSecAttrAccessibleWhenUnlocked);
        Darwin.CFDictionarySetValue(attrs, Darwin.kSecAttrAccess, access);
        const status = Darwin.SecItemAdd(attrs, null);
        if (status != Darwin.duplicate_item) return Darwin.check(status);

        // Only class/service/account match the existing entry. Keep the old
        // entry intact if updating the payload or ACL fails.
        const query = try accountQuery(account);
        defer Darwin.CFRelease(query);
        const update = try Darwin.dictionary();
        defer Darwin.CFRelease(update);
        Darwin.CFDictionarySetValue(update, Darwin.kSecValueData, data);
        Darwin.CFDictionarySetValue(update, Darwin.kSecAttrAccess, access);
        try Darwin.check(Darwin.SecItemUpdate(query, update));
    }

    pub fn delete(_: *const KeychainStore, account: []const u8) StoreError!void {
        if (!supported) return error.UnsupportedPlatform;
        const query = try accountQuery(account);
        defer Darwin.CFRelease(query);
        try Darwin.check(Darwin.SecItemDelete(query));
    }

    pub fn listAccounts(_: *const KeychainStore, allocator: Allocator) StoreError![][]u8 {
        if (!supported) return error.UnsupportedPlatform;
        const query = try serviceQuery();
        defer Darwin.CFRelease(query);
        // Attribute-only enumeration: do not decrypt or fetch any secret value.
        Darwin.CFDictionarySetValue(query, Darwin.kSecMatchLimit, Darwin.kSecMatchLimitAll);
        Darwin.CFDictionarySetValue(query, Darwin.kSecReturnAttributes, Darwin.kCFBooleanTrue);
        var result: ?Darwin.Ref = null;
        defer if (result) |ref| Darwin.CFRelease(ref);
        Darwin.check(Darwin.SecItemCopyMatching(query, &result)) catch |err| switch (err) {
            error.NotFound => return allocator.alloc([]u8, 0),
            else => return err,
        };
        const array = result orelse return error.KeychainFailure;
        if (Darwin.CFGetTypeID(array) != Darwin.CFArrayGetTypeID()) return error.KeychainFailure;
        const count = Darwin.CFArrayGetCount(array);
        if (count < 0) return error.KeychainFailure;
        var accounts: AccountList = .{};
        errdefer accounts.deinit(allocator);
        var i: Darwin.Index = 0;
        while (i < count) : (i += 1) {
            const attrs = Darwin.CFArrayGetValueAtIndex(array, i) orelse return error.KeychainFailure;
            const account = try Darwin.decodeAccount(allocator, attrs);
            try accounts.add(allocator, account);
        }
        return accounts.finish(allocator);
    }
};

// Only the ABI surface used by the macOS backend. Keep declarations lazy so
// the MemoryStore and origin tests can also build without Apple frameworks.
const Darwin = struct {
    const Ref = *const anyopaque;
    const Index = c_long;
    const TypeId = c_ulong;
    const Boolean = u8;
    const Status = i32;
    const utf8: u32 = 0x0800_0100;
    const duplicate_item = -25299;
    const Range = extern struct { location: Index, length: Index };

    const TypeCallbacks = extern struct {
        version: Index,
        retain: ?*const fn (?Ref, Ref) callconv(.c) Ref,
        release: ?*const fn (?Ref, Ref) callconv(.c) void,
        copy_description: ?*const fn (Ref) callconv(.c) Ref,
        equal: ?*const fn (Ref, Ref) callconv(.c) Boolean,
    };
    const KeyCallbacks = extern struct {
        version: Index,
        retain: ?*const fn (?Ref, Ref) callconv(.c) Ref,
        release: ?*const fn (?Ref, Ref) callconv(.c) void,
        copy_description: ?*const fn (Ref) callconv(.c) Ref,
        equal: ?*const fn (Ref, Ref) callconv(.c) Boolean,
        hash: ?*const fn (Ref) callconv(.c) c_ulong,
    };

    extern const kCFAllocatorNull: Ref;
    extern const kCFBooleanTrue: Ref;
    extern const kCFTypeDictionaryKeyCallBacks: KeyCallbacks;
    extern const kCFTypeDictionaryValueCallBacks: TypeCallbacks;
    extern const kCFTypeArrayCallBacks: TypeCallbacks;
    extern const kSecClass: Ref;
    extern const kSecClassGenericPassword: Ref;
    extern const kSecAttrService: Ref;
    extern const kSecAttrAccount: Ref;
    extern const kSecAttrAccessible: Ref;
    extern const kSecAttrAccessibleWhenUnlocked: Ref;
    extern const kSecAttrAccess: Ref;
    extern const kSecValueData: Ref;
    extern const kSecReturnData: Ref;
    extern const kSecReturnAttributes: Ref;
    extern const kSecMatchLimit: Ref;
    extern const kSecMatchLimitAll: Ref;

    extern fn CFRelease(Ref) void;
    extern fn CFGetTypeID(Ref) TypeId;
    extern fn CFStringGetTypeID() TypeId;
    extern fn CFStringCreateWithBytes(?Ref, [*]const u8, Index, u32, Boolean) ?Ref;
    extern fn CFStringGetLength(Ref) Index;
    extern fn CFStringGetBytes(Ref, Range, u32, u8, Boolean, ?[*]u8, Index, *Index) Index;
    extern fn CFDataGetTypeID() TypeId;
    extern fn CFDataCreateWithBytesNoCopy(?Ref, [*]const u8, Index, ?Ref) ?Ref;
    extern fn CFDataGetLength(Ref) Index;
    extern fn CFDataGetBytePtr(Ref) ?[*]const u8;
    extern fn CFDictionaryGetTypeID() TypeId;
    extern fn CFDictionaryCreateMutable(?Ref, Index, *const KeyCallbacks, *const TypeCallbacks) ?Ref;
    extern fn CFDictionarySetValue(Ref, Ref, Ref) void;
    extern fn CFDictionaryGetValue(Ref, Ref) ?Ref;
    extern fn CFArrayGetTypeID() TypeId;
    extern fn CFArrayCreate(?Ref, [*]const Ref, Index, *const TypeCallbacks) ?Ref;
    extern fn CFArrayGetCount(Ref) Index;
    extern fn CFArrayGetValueAtIndex(Ref, Index) ?Ref;
    extern fn SecItemCopyMatching(Ref, *?Ref) Status;
    extern fn SecItemAdd(Ref, ?*?Ref) Status;
    extern fn SecItemUpdate(Ref, Ref) Status;
    extern fn SecItemDelete(Ref) Status;
    extern fn SecTrustedApplicationCreateFromPath(?[*:0]const u8, *?Ref) Status;
    extern fn SecAccessCreate(Ref, Ref, *?Ref) Status;

    fn check(status: Status) StoreError!void {
        return switch (status) {
            0 => {},
            -25300 => error.NotFound, // errSecItemNotFound
            duplicate_item => error.DuplicateItem,
            -128, -25293, -25308, -34018 => error.PermissionDenied, // canceled, auth, interaction, entitlement
            -108 => error.OutOfMemory, // errSecAllocate
            else => error.KeychainFailure,
        };
    }

    fn string(text: []const u8) StoreError!Ref {
        assert(text.len <= max_account_bytes);
        return CFStringCreateWithBytes(null, text.ptr, @intCast(text.len), utf8, 0) orelse error.OutOfMemory;
    }

    fn dictionary() StoreError!Ref {
        return CFDictionaryCreateMutable(null, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks) orelse
            error.OutOfMemory;
    }

    fn callerOnlyAccess() StoreError!Ref {
        var caller: ?Ref = null;
        defer if (caller) |ref| CFRelease(ref);
        try check(SecTrustedApplicationCreateFromPath(null, &caller));
        const values = [_]Ref{caller orelse return error.KeychainFailure};
        const apps = CFArrayCreate(null, &values, values.len, &kCFTypeArrayCallBacks) orelse return error.OutOfMemory;
        defer CFRelease(apps);
        const label = try string(KeychainStore.service);
        defer CFRelease(label);
        var access: ?Ref = null;
        errdefer if (access) |ref| CFRelease(ref);
        try check(SecAccessCreate(label, apps, &access));
        return access orelse error.KeychainFailure;
    }

    fn decodeAccount(allocator: Allocator, attrs: Ref) StoreError![]u8 {
        if (CFGetTypeID(attrs) != CFDictionaryGetTypeID()) return error.KeychainFailure;
        const value = CFDictionaryGetValue(attrs, kSecAttrAccount) orelse return error.KeychainFailure;
        if (CFGetTypeID(value) != CFStringGetTypeID()) return error.KeychainFailure;
        const len = CFStringGetLength(value);
        if (len <= 0 or len > max_account_bytes) return error.InvalidAccount;
        const range: Range = .{ .location = 0, .length = len };
        var size: Index = 0;
        if (CFStringGetBytes(value, range, utf8, 0, 0, null, 0, &size) != len) return error.KeychainFailure;
        if (size <= 0 or size > max_account_bytes) return error.InvalidAccount;
        const bytes = try allocator.alloc(u8, @intCast(size));
        errdefer allocator.free(bytes);
        var written: Index = 0;
        if (CFStringGetBytes(value, range, utf8, 0, 0, bytes.ptr, size, &written) != len or written != size)
            return error.KeychainFailure;
        if (!validCredentialText(bytes, max_account_bytes)) return error.InvalidAccount;
        return bytes;
    }
};

const testing = std.testing;

test "secret buffers scrub bytes before free and format safely" {
    const ScrubCheck = struct {
        backing: [@sizeOf(SecretBuffer.Header) + 12]u8 align(@alignOf(SecretBuffer.Header)) = undefined,
        freed: bool = false,

        fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, _: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            assert(len == self.backing.len and alignment == SecretBuffer.alignment);
            return &self.backing;
        }

        fn free(ctx: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, _: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            assert(bytes.ptr == &self.backing and bytes.len == self.backing.len and alignment == SecretBuffer.alignment);
            assert(!self.freed);
            // Checked again below through testing.expect for non-Debug builds.
            self.freed = true;
        }

        const vtable: Allocator.VTable = .{
            .alloc = alloc,
            .resize = Allocator.noResize,
            .remap = Allocator.noRemap,
            .free = free,
        };
    };
    var check: ScrubCheck = .{};
    var secret = try SecretString.init(.{ .ptr = &check, .vtable = &ScrubCheck.vtable }, "secret\x00bytes");
    defer secret.deinit();
    try testing.expectEqualStrings("secret\x00bytes", secret.reveal());
    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings(redaction_marker, try std.fmt.bufPrint(&buf, "{f}", .{secret}));
    const structural = try std.fmt.bufPrint(&buf, "{any}", .{secret});
    try testing.expect(std.mem.find(u8, structural, "secret") == null);
    const json = try std.json.Stringify.valueAlloc(testing.allocator, .{ .token = secret }, .{});
    defer testing.allocator.free(json);
    try testing.expectEqualStrings("{\"token\":\"[redacted]\"}", json);
    secret.deinit();
    try testing.expect(check.freed);
    try testing.expectEqualSlices(u8, &(@as([check.backing.len]u8, @splat(0))), &check.backing);
    try testing.expectEqual(@as(usize, 0), secret.reveal().len);
}

test "memory credential store owns and replaces binary credentials" {
    const allocator = testing.allocator;
    var memory = MemoryStore.init(allocator);
    defer memory.deinit();
    const store = memory.asStore();
    try testing.expectError(error.NotFound, store.get(allocator, "zulu"));
    try testing.expectError(error.InvalidAccount, store.set("bad\nname", "unused"));
    var value = "old-token\x00binary".*;
    try store.set("zulu", &value);
    @memset(&value, 'x');
    var old = try store.get(allocator, "zulu");
    defer old.deinit();
    try store.set("zulu", "new-token");
    try store.set("alpha", "other-token");
    const accounts = try store.listAccounts(allocator);
    defer freeAccounts(allocator, accounts);
    try testing.expectEqual(@as(usize, 2), accounts.len);
    try testing.expectEqualStrings("alpha", accounts[0]);
    try testing.expectEqualStrings("zulu", accounts[1]);
    var fresh = try store.get(allocator, "zulu");
    defer fresh.deinit();
    try store.delete("zulu");
    try testing.expectError(error.NotFound, store.delete("zulu"));
    try testing.expectError(error.NotFound, store.get(allocator, "zulu"));
    try testing.expectEqualStrings("old-token\x00binary", old.reveal());
    try testing.expectEqualStrings("new-token", fresh.reveal());
}

test "environment credentials use compatible normalization and bounded text" {
    if (!EnvStore.supported) return error.SkipZigTest;
    const allocator = testing.allocator;
    const account = "zig:test_fixture_a64296d1";
    const canonical = "ZIG_TEST_FIXTURE_A64296D1";
    const variable = EnvStore.prefix ++ canonical;
    // Never disturb a caller's existing environment entry.
    if (std.c.getenv(variable) != null) return error.SkipZigTest;
    var env = EnvStore.init(allocator);
    const store = env.asStore();
    defer store.delete(account) catch unreachable;

    try testing.expectError(error.NotFound, store.get(allocator, account));
    try testing.expectError(error.InvalidAccount, store.get(allocator, "bad=name"));
    try testing.expectError(error.InvalidValue, store.set(account, "bad\x00value"));
    try testing.expectError(error.InvalidValue, store.set(account, "bad\x7fvalue"));
    try testing.expectError(error.InvalidValue, store.set(account, ""));
    try store.set(account, "example-test-token");
    try testing.expectEqualStrings("example-test-token", std.mem.span(std.c.getenv(variable).?));
    var token = try store.get(allocator, canonical);
    defer token.deinit();
    try testing.expectEqualStrings("example-test-token", token.reveal());
    const accounts = try store.listAccounts(allocator);
    defer freeAccounts(allocator, accounts);
    for (accounts) |name| {
        if (std.mem.eql(u8, name, canonical)) break;
    } else return error.TestUnexpectedResult;

    try testing.expectEqual(@as(c_int, 0), EnvStore.setenv(variable, "inherited\nbad-value", 1));
    try testing.expectError(error.NotFound, store.get(allocator, account));
    try store.delete(account);
    try testing.expect(std.c.getenv(variable) == null);
    try testing.expectError(error.NotFound, store.get(allocator, account));

    const oversized = try allocator.allocSentinel(u8, max_env_value_bytes + 1, 0);
    defer allocator.free(oversized);
    @memset(oversized, 'x');
    try testing.expect(EnvStore.readValue(oversized) == null);
    oversized[max_env_value_bytes] = 0;
    try testing.expectEqual(max_env_value_bytes, EnvStore.readValue(oversized).?.len);
    try testing.expectError(error.InvalidValue, store.set(account, oversized));
}

test "normalize the scheme, host and effective port of absolute origins" {
    const origin = try normalizeOrigin("HTTPS://Dev.Example.COM:0443/org?auth=excluded#excluded");
    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings("https://dev.example.com", try std.fmt.bufPrint(&buf, "{f}", .{origin}));
    try testing.expect(origin.eql(try normalizeOrigin("https://dev.example.com/another")));
    try testing.expect(!origin.eql(try normalizeOrigin("https://dev.example.com:444/")));
    try testing.expect(!origin.eql(try normalizeOrigin("https://dev.example.com./")));
    try testing.expectEqualStrings("http://127.0.0.1:8080", try std.fmt.bufPrint(&buf, "{f}", .{try normalizeOrigin("http://127.0.0.1:8080")}));
    try validateCredentialOrigin("https://[2001:DB8::DEAD:beef]", "https://[2001:db8:0:0:0:0:dead:beef]:443/path");
    try validateCredentialOrigin("https://[::ffff:192.0.2.1]", "https://[::ffff:c000:201]");
    const ipv6 = try normalizeOrigin("https://[::1]:444");
    try testing.expectEqualStrings("https://[::1]:444", try std.fmt.bufPrint(&buf, "{f}", .{ipv6}));
}

test "reject malformed and ambiguous authorities" {
    const invalid = [_][]const u8{
        "//allowed.example/",                   "https:/allowed.example",               "https:///allowed.example",               "https://?allowed.example",
        "https://evil.example@allowed.example", "https://allowed.example@evil.example", "https://allowed.example\\@evil.example", "https://allowed.example/line\nbreak",
        " https://allowed.example",             "https://%61llowed.example",
        "https://é.example",
        "https://allowed..example",             "https://-allowed.example",             "https://allowed.example:",               "https://allowed.example:0",
        "https://allowed.example:+443",         "https://allowed.example:65_535",       "https://allowed.example:65536",          "https://allowed.example:443:444",
        "https://[::1]evil.example",            "https://[::1",                         "https://[fe80::1%25en0]",                "https://127.1",
        "https://[1:2:3:4:5:6::7:8]",           "https://0177.0.0.1",                   "https://2130706433",                     "https://0x7f000001",
        "https://127.0.0.1.",
    };
    for (invalid) |url| try testing.expectError(error.InvalidUrl, normalizeOrigin(url));
    try testing.expectError(error.UnsupportedScheme, normalizeOrigin("ftp://allowed.example"));
}

test "HTTPS binding precedes credential lookup and audits decisions without user text" {
    const Capture = struct {
        event: ?AuditEvent = null,
        count: usize = 0,

        fn callback(ctx: ?*anyopaque, event: AuditEvent) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.event = event;
            self.count += 1;
        }
    };
    const allocator = testing.allocator;
    var capture: Capture = .{};
    const audit: AuditLogger = .{ .context = &capture, .callback = Capture.callback };
    var memory = MemoryStore.init(allocator);
    defer memory.deinit();
    const store = memory.asStore();
    const binding: CredentialBinding = .{ .account = "account", .origin = "https://allowed.example/org" };
    try store.set(binding.account, "my-example-test-token");
    var failing = testing.FailingAllocator.init(allocator, .{ .fail_index = 0 });
    const denied = [_]struct { url: []const u8, err: OriginError }{
        .{ .url = "http://allowed.example/org", .err = error.InsecureOrigin },
        .{ .url = "https://allowed.example.evil.example/org", .err = error.OriginMismatch },
        .{ .url = "https://allowed.example:444/org", .err = error.OriginMismatch },
        .{ .url = "https://allowed.example/\x00evil", .err = error.InvalidUrl },
    };
    for (denied, 1..) |test_case, count| {
        // If a valid account were fetched before validation, this allocator
        // would force OutOfMemory rather than the expected origin rejection.
        try testing.expectError(test_case.err, store.getForRequest(failing.allocator(), binding, test_case.url, audit));
        try testing.expectEqual(count, capture.count);
        try testing.expect(capture.event.? == .denied);
        try testing.expectEqual(test_case.err, capture.event.?.denied);
    }
    try testing.expect(!failing.has_induced_failure);
    try testing.expectError(error.InsecureOrigin, validateCredentialOrigin("http://allowed.example", "http://allowed.example"));
    try testing.expectError(error.InsecureOrigin, validateCredentialOrigin("http://allowed.example", "https://allowed.example"));
    var token = try store.getForRequest(allocator, binding, "https://ALLOWED.example:443/org/api", audit);
    defer token.deinit();
    try testing.expectEqualStrings("my-example-test-token", token.reveal());
    try testing.expect(capture.event.? == .access);
    try store.delete(binding.account);
    try testing.expectError(error.NotFound, store.getForRequest(allocator, binding, "https://allowed.example", audit));
    try testing.expect(capture.event.? == .lookup_failed);
    try testing.expectEqual(error.NotFound, capture.event.?.lookup_failed);
    try testing.expectEqual(denied.len + 2, capture.count);
}

test "mask display and redact repeated and overlapping secret bytes before JSON encoding" {
    const allocator = testing.allocator;
    const long = try maskToken(allocator, "abcd-secret-9876");
    defer allocator.free(long);
    try testing.expectEqualStrings("abcd...9876", long);
    const literal_mask = try maskToken(allocator, "****");
    defer allocator.free(literal_mask);
    try testing.expectEqualStrings(redaction_marker, literal_mask);
    for ([_][]const u8{ "", "short", "abcd...9876", "abcd\x1b-test-9876", "abcd\xc2\xa0-9876" }) |token| {
        const masked = try maskToken(allocator, token);
        defer allocator.free(masked);
        try testing.expectEqualStrings("****", masked);
    }
    const redacted = try redactSecrets(allocator, "A 'abcde' \"tok\x00en\" and abcdef B", &.{ "", "abc", "bcd", "cde", "def", "tok\x00en" });
    defer allocator.free(redacted);
    try testing.expectEqualStrings("A '[redacted]' \"[redacted]\" and [redacted] B", redacted);
    const encoded = try std.json.Stringify.valueAlloc(allocator, redacted, .{});
    defer allocator.free(encoded);
    try testing.expectEqualStrings("\"A '[redacted]' \\\"[redacted]\\\" and [redacted] B\"", encoded);
    const suppressed = try redactSecrets(allocator, "log contains literal redacted", &.{"redacted"});
    defer allocator.free(suppressed);
    try testing.expectEqualStrings("", suppressed);
}

test "macOS Keychain bindings compile and build service queries without accessing any keychain" {
    if (!KeychainStore.supported) return error.SkipZigTest;
    testing.refAllDecls(KeychainStore);
    const query = try KeychainStore.accountQuery("https://münich.example/org");
    defer Darwin.CFRelease(query);
    try testing.expectEqualStrings("jarvinn", KeychainStore.service);
    const service_value = Darwin.CFDictionaryGetValue(query, Darwin.kSecAttrService) orelse return error.TestUnexpectedResult;
    const expected = try Darwin.string("jarvinn");
    defer Darwin.CFRelease(expected);
    const account = try Darwin.decodeAccount(testing.allocator, query);
    defer testing.allocator.free(account);
    try testing.expectEqual(Darwin.CFStringGetTypeID(), Darwin.CFGetTypeID(service_value));
    try testing.expectEqual(Darwin.CFStringGetLength(expected), Darwin.CFStringGetLength(service_value));
    try testing.expectEqualStrings("https://münich.example/org", account);
    try testing.expectError(error.NotFound, Darwin.check(-25300));
    try testing.expectError(error.PermissionDenied, Darwin.check(-25308));
    try testing.expectError(error.DuplicateItem, Darwin.check(-25299));
}
