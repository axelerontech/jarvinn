//! SQLite connections and the native Jarvinn storage schema.
const std = @import("std");
const assert = std.debug.assert;
// Generated from third_party/sqlite/sqlite3.h by Zig's translate-c step.
const c = @import("sqlite3");

pub const Error = error{
    SqliteError,
    Busy,
    Locked,
    OutOfMemory,
    ReadOnly,
    PermissionDenied,
    Interrupted,
    Io,
    Corrupt,
    Full,
    CannotOpen,
    TooBig,
    Constraint,
    TypeMismatch,
    InvalidPath,
    InvalidSql,
    MultipleStatements,
    WalUnavailable,
};

const log = std.log.scoped(.sqlite);
const busy_timeout_ms = 5000;

fn failure(rc: c_int, db: ?*c.sqlite3) Error {
    assert(rc != c.SQLITE_OK);
    assert(rc != c.SQLITE_ROW);
    assert(rc != c.SQLITE_DONE);
    // Do not log SQL or SQLite's diagnostic text: both can contain user data.
    log.debug("SQLite operation failed (return code {d})", .{rc});
    return switch (rc & 0xff) {
        c.SQLITE_BUSY => error.Busy,
        c.SQLITE_LOCKED => error.Locked,
        c.SQLITE_NOMEM => error.OutOfMemory,
        c.SQLITE_READONLY => error.ReadOnly,
        c.SQLITE_PERM, c.SQLITE_AUTH => error.PermissionDenied,
        c.SQLITE_INTERRUPT => error.Interrupted,
        c.SQLITE_IOERR => error.Io,
        c.SQLITE_CORRUPT, c.SQLITE_NOTADB => error.Corrupt,
        c.SQLITE_FULL => error.Full,
        c.SQLITE_CANTOPEN => error.CannotOpen,
        c.SQLITE_TOOBIG => error.TooBig,
        c.SQLITE_CONSTRAINT => error.Constraint,
        c.SQLITE_MISMATCH => error.TypeMismatch,
        c.SQLITE_MISUSE, c.SQLITE_RANGE => @panic(if (db) |handle|
            std.mem.span(c.sqlite3_errmsg(handle))
        else
            "SQLite API misuse"),
        else => error.SqliteError,
    };
}

/// One owning, non-copyable connection. Finalize all statements before close.
/// Serialize calls on the same connection in the caller, including statements.
pub const Db = struct {
    handle: ?*c.sqlite3,

    /// Open or create a file database. Fails if SQLite cannot enter WAL mode.
    /// Call initSchema explicitly to install Jarvinn's tables.
    pub fn open(path: [:0]const u8) Error!Db {
        if (path.len == 0 or std.mem.findScalar(u8, path, 0) != null or
            std.mem.eql(u8, path, ":memory:")) return error.InvalidPath;
        return openWithMode(path, .file);
    }

    pub fn openMemory() Error!Db {
        return openWithMode(":memory:", .memory);
    }

    const Mode = enum { file, memory };

    fn openWithMode(path: [:0]const u8, mode: Mode) Error!Db {
        assert(path.len != 0);
        assert((mode == .memory) == std.mem.eql(u8, path, ":memory:"));

        // The amalgamation is built with SQLITE_OMIT_AUTOINIT. Explicit
        // initialization is thread-safe and a no-op after the first success.
        const init_rc = c.sqlite3_initialize();
        if (init_rc != c.SQLITE_OK) return failure(init_rc, null);

        var raw: ?*c.sqlite3 = null;
        const flags = c.SQLITE_OPEN_READWRITE | c.SQLITE_OPEN_CREATE | c.SQLITE_OPEN_EXRESCODE;
        const rc = c.sqlite3_open_v2(path.ptr, &raw, flags, null);
        // SQLite can return an allocated connection even when opening fails.
        errdefer if (raw) |handle| closeHandle(handle);
        if (rc != c.SQLITE_OK) return failure(rc, raw);
        const handle = raw orelse unreachable;
        var db: Db = .{ .handle = handle };
        try db.exec("PRAGMA busy_timeout = " ++ std.fmt.comptimePrint("{d}", .{busy_timeout_ms}) ++ ";" ++
            "PRAGMA foreign_keys = ON;" ++
            "PRAGMA recursive_triggers = ON;");

        // In-memory databases can only use memory/off journaling, not WAL.
        var journal = try db.prepare(switch (mode) {
            .file => "PRAGMA journal_mode = WAL",
            .memory => "PRAGMA journal_mode = MEMORY",
        });
        defer journal.finalize();
        const expected = if (mode == .file) "wal" else "memory";
        if (try journal.step() != .row) return error.WalUnavailable;
        if (!std.mem.eql(u8, try journal.columnText(0), expected)) return error.WalUnavailable;
        if (try journal.step() != .done) return error.WalUnavailable;
        assert(c.sqlite3_stmt_busy(journal.live()) == 0);
        assert(c.sqlite3_get_autocommit(handle) != 0);
        log.debug("opened SQLite database with {s} journaling", .{expected});
        return db;
    }

    fn live(self: *const Db) *c.sqlite3 {
        return self.handle orelse @panic("SQLite connection is closed");
    }

    fn closeHandle(handle: *c.sqlite3) void {
        const rc = c.sqlite3_close(handle);
        if (rc != c.SQLITE_OK) @panic("cannot close SQLite connection: finalize all statements first");
    }

    pub fn close(self: *Db) void {
        closeHandle(self.live());
        self.handle = null;
        log.debug("closed SQLite database", .{});
    }

    /// Borrowed SQLite diagnostic; valid until the next call on this connection.
    pub fn lastErrorMessage(self: *const Db) []const u8 {
        const message = c.sqlite3_errmsg(self.live());
        assert(message != null);
        return std.mem.span(message);
    }

    /// Execute one or more statements, discarding any result rows.
    pub fn exec(self: *const Db, sql: [:0]const u8) Error!void {
        const handle = self.live();
        if (std.mem.findScalar(u8, sql, 0) != null) return error.InvalidSql;
        const rc = c.sqlite3_exec(handle, sql.ptr, null, null, null);
        if (rc != c.SQLITE_OK) return failure(rc, handle);
    }

    /// Prepare exactly one statement. The SQL buffer need not outlive this call.
    pub fn prepare(self: *const Db, sql: []const u8) Error!Stmt {
        const handle = self.live();
        if (sql.len == 0 or std.mem.findScalar(u8, sql, 0) != null) return error.InvalidSql;
        const len = std.math.cast(c_int, sql.len) orelse return error.TooBig;
        var raw: ?*c.sqlite3_stmt = null;
        var tail: [*c]const u8 = null;
        const rc = c.sqlite3_prepare_v2(handle, sql.ptr, len, &raw, &tail);
        if (rc != c.SQLITE_OK) {
            assert(raw == null);
            return failure(rc, handle);
        }
        var stmt: Stmt = .{ .handle = raw orelse return error.InvalidSql };
        errdefer stmt.finalize();
        assert(@intFromPtr(tail) >= @intFromPtr(sql.ptr));
        const consumed = @intFromPtr(tail) - @intFromPtr(sql.ptr);
        assert(consumed <= sql.len);
        if (!emptySqlTail(sql[consumed..])) return error.MultipleStatements;
        return stmt;
    }

    fn emptySqlTail(tail: []const u8) bool {
        // Never prepare a second statement to check its presence: some
        // PRAGMAs have side effects during preparation rather than step.
        var rest = tail;
        while (rest.len != 0) {
            const skipped: usize = switch (rest[0]) {
                ' ', '\t', '\r', '\n', '\x0c', ';' => 1,
                '-' => if (std.mem.startsWith(u8, rest, "--"))
                    std.mem.findScalar(u8, rest, '\n') orelse return true
                else
                    return false,
                '/' => if (std.mem.startsWith(u8, rest, "/*"))
                    (std.mem.find(u8, rest[2..], "*/") orelse return rest.len > 2) + 4
                else
                    return false,
                else => return false,
            };
            assert(skipped > 0);
            assert(skipped <= rest.len);
            rest = rest[skipped..];
        }
        return true;
    }

    /// Begin a deferred transaction.
    pub fn begin(self: *const Db) Error!void {
        const handle = self.live();
        try self.exec("BEGIN");
        assert(c.sqlite3_get_autocommit(handle) == 0);
    }

    pub fn commit(self: *const Db) Error!void {
        const handle = self.live();
        try self.exec("COMMIT");
        assert(c.sqlite3_get_autocommit(handle) != 0);
    }

    pub fn rollback(self: *const Db) Error!void {
        const handle = self.live();
        try self.exec("ROLLBACK");
        assert(c.sqlite3_get_autocommit(handle) != 0);
    }

    pub fn lastInsertRowId(self: *const Db) i64 {
        return c.sqlite3_last_insert_rowid(self.live());
    }

    /// Rows affected by the most recent direct INSERT, UPDATE, or DELETE.
    pub fn changes(self: *const Db) i64 {
        const count = c.sqlite3_changes64(self.live());
        assert(count >= 0);
        return count;
    }

    /// Install the core schema atomically. Safe to run again after reopening.
    pub fn initSchema(self: *const Db) Error!void {
        try self.begin();
        errdefer self.rollback() catch {};
        try self.exec(schema);
        try self.commit();
    }
};

pub const Step = enum { row, done };

/// Owning statement. Parameter indices are 1-based; column indices are 0-based.
pub const Stmt = struct {
    handle: ?*c.sqlite3_stmt,
    state: enum { ready, row, done, failed } = .ready,

    fn live(self: *const Stmt) *c.sqlite3_stmt {
        return self.handle orelse @panic("SQLite statement is finalized");
    }

    pub fn finalize(self: *Stmt) void {
        const handle = self.live();
        // Finalization always destroys the statement. Its return code repeats
        // the most recent execution error, already reported by step/reset.
        _ = c.sqlite3_finalize(handle);
        self.handle = null;
        self.state = .failed;
    }

    /// Rewind for reuse without clearing bindings. A previous execution error
    /// may be reported again, but the statement is reset even in that case.
    pub fn reset(self: *Stmt) Error!void {
        const handle = self.live();
        const rc = c.sqlite3_reset(handle);
        self.state = .ready;
        assert(c.sqlite3_stmt_busy(handle) == 0);
        if (rc != c.SQLITE_OK) return failure(rc, c.sqlite3_db_handle(handle));
    }

    pub fn clearBindings(self: *const Stmt) Error!void {
        const handle = self.live();
        assert(self.state == .ready);
        assert(c.sqlite3_stmt_busy(handle) == 0);
        try self.checkBind(c.sqlite3_clear_bindings(handle));
    }

    fn bindingHandle(self: *const Stmt, index: c_int) *c.sqlite3_stmt {
        const handle = self.live();
        assert(self.state == .ready);
        assert(index > 0);
        assert(index <= c.sqlite3_bind_parameter_count(handle));
        return handle;
    }

    fn checkBind(self: *const Stmt, rc: c_int) Error!void {
        assert(self.state == .ready);
        if (rc != c.SQLITE_OK) return failure(rc, c.sqlite3_db_handle(self.live()));
    }

    pub fn bindInt(self: *const Stmt, index: c_int, value: i64) Error!void {
        const handle = self.bindingHandle(index);
        try self.checkBind(c.sqlite3_bind_int64(handle, index, value));
    }

    pub fn bindText(self: *const Stmt, index: c_int, value: []const u8) Error!void {
        const handle = self.bindingHandle(index);
        if (value.len == 0) {
            // A non-null pointer represents empty text, not SQL NULL.
            return self.checkBind(c.sqlite3_bind_text64(handle, index, "", 0, c.SQLITE_STATIC, c.SQLITE_UTF8));
        }
        const bytes = try copyForBinding(handle, value, .text);
        try self.checkBind(c.sqlite3_bind_text64(handle, index, bytes, value.len, &c.sqlite3_free, c.SQLITE_UTF8));
    }

    pub fn bindBlob(self: *const Stmt, index: c_int, value: []const u8) Error!void {
        const handle = self.bindingHandle(index);
        if (value.len == 0) return self.checkBind(c.sqlite3_bind_zeroblob64(handle, index, 0));
        const bytes = try copyForBinding(handle, value, .blob);
        try self.checkBind(c.sqlite3_bind_blob64(handle, index, bytes, value.len, &c.sqlite3_free));
    }

    fn copyForBinding(handle: *c.sqlite3_stmt, value: []const u8, kind: enum { text, blob }) Error![*]u8 {
        assert(value.len > 0);
        const max_len = c.sqlite3_limit(c.sqlite3_db_handle(handle), c.SQLITE_LIMIT_LENGTH, -1);
        assert(max_len >= 0);
        if (value.len > @as(usize, @intCast(max_len))) return error.TooBig;
        // SQLITE_TRANSIENT is a deliberately invalid C function pointer; Zig
        // cannot represent it on all targets. Transfer an SQLite-allocated
        // copy instead. SQLite calls the destructor even if binding fails.
        const len = value.len + @intFromBool(kind == .text);
        const bytes: [*]u8 = @ptrCast(c.sqlite3_malloc64(len) orelse return error.OutOfMemory);
        @memcpy(bytes[0..value.len], value);
        if (kind == .text) bytes[value.len] = 0;
        return bytes;
    }

    pub fn bindNull(self: *const Stmt, index: c_int) Error!void {
        const handle = self.bindingHandle(index);
        try self.checkBind(c.sqlite3_bind_null(handle, index));
    }

    /// Advance the statement. After .done or an error, reset before stepping again.
    pub fn step(self: *Stmt) Error!Step {
        const handle = self.live();
        assert(self.state == .ready or self.state == .row);
        switch (c.sqlite3_step(handle)) {
            c.SQLITE_ROW => {
                self.state = .row;
                assert(c.sqlite3_data_count(handle) > 0);
                return .row;
            },
            c.SQLITE_DONE => {
                self.state = .done;
                assert(c.sqlite3_data_count(handle) == 0);
                return .done;
            },
            else => |rc| {
                self.state = .failed;
                return failure(rc, c.sqlite3_db_handle(handle));
            },
        }
    }

    fn columnHandle(self: *const Stmt, index: c_int) *c.sqlite3_stmt {
        const handle = self.live();
        assert(self.state == .row);
        assert(index >= 0);
        assert(index < c.sqlite3_data_count(handle));
        return handle;
    }

    pub fn columnInt(self: *const Stmt, index: c_int) i64 {
        return c.sqlite3_column_int64(self.columnHandle(index), index);
    }

    pub fn columnIsNull(self: *const Stmt, index: c_int) bool {
        return c.sqlite3_column_type(self.columnHandle(index), index) == c.SQLITE_NULL;
    }

    /// Borrowed bytes, valid until the next step, reset, finalize, or type
    /// conversion of the same column. NULL is empty; check columnIsNull first
    /// to distinguish it from empty text.
    pub fn columnText(self: *const Stmt, index: c_int) Error![]const u8 {
        const handle = self.columnHandle(index);
        const bytes = c.sqlite3_column_text(handle, index);
        return columnBytes(handle, index, bytes);
    }

    /// Same lifetime as columnText. SQL NULL and an empty blob both have length 0.
    pub fn columnBlob(self: *const Stmt, index: c_int) Error![]const u8 {
        const handle = self.columnHandle(index);
        const bytes: ?[*]const u8 = @ptrCast(c.sqlite3_column_blob(handle, index));
        return columnBytes(handle, index, bytes);
    }

    fn columnBytes(handle: *c.sqlite3_stmt, index: c_int, bytes: ?[*]const u8) Error![]const u8 {
        if (bytes == null) {
            // Check immediately: SQLite also returns null on allocation failure.
            const rc = c.sqlite3_errcode(c.sqlite3_db_handle(handle));
            if (rc == c.SQLITE_NOMEM) return error.OutOfMemory;
            return "";
        }
        const len = c.sqlite3_column_bytes(handle, index);
        assert(len >= 0);
        assert(index < c.sqlite3_data_count(handle));
        return bytes.?[0..@intCast(len)];
    }
};

// Standalone FTS5 indexes share rowids with their source tables. Base-table
// writes own index maintenance, including cascading deletes. Updates always
// delete the old FTS entry before inserting the new one.
const schema: [:0]const u8 =
    \\CREATE TABLE IF NOT EXISTS code_files (
    \\    id INTEGER PRIMARY KEY,
    \\    repo TEXT NOT NULL DEFAULT '',
    \\    path TEXT NOT NULL,
    \\    language TEXT NOT NULL DEFAULT '',
    \\    content_hash TEXT NOT NULL DEFAULT '',
    \\    indexed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    \\    UNIQUE (repo, path)
    \\);
    \\CREATE TABLE IF NOT EXISTS code_chunks (
    \\    id INTEGER PRIMARY KEY,
    \\    file_id INTEGER NOT NULL REFERENCES code_files(id) ON UPDATE CASCADE ON DELETE CASCADE,
    \\    start_line INTEGER NOT NULL CHECK (start_line >= 1),
    \\    end_line INTEGER NOT NULL CHECK (end_line >= start_line),
    \\    kind TEXT NOT NULL DEFAULT '',
    \\    name TEXT NOT NULL DEFAULT '',
    \\    signature TEXT NOT NULL DEFAULT '',
    \\    content TEXT NOT NULL
    \\);
    \\CREATE INDEX IF NOT EXISTS code_chunks_file ON code_chunks(file_id, start_line);
    \\CREATE VIRTUAL TABLE IF NOT EXISTS code_chunks_fts USING fts5(name, signature, content);
    \\CREATE TRIGGER IF NOT EXISTS code_chunks_fts_insert AFTER INSERT ON code_chunks BEGIN
    \\    INSERT INTO code_chunks_fts(rowid, name, signature, content)
    \\        VALUES (new.id, new.name, new.signature, new.content);
    \\END;
    \\CREATE TRIGGER IF NOT EXISTS code_chunks_fts_delete AFTER DELETE ON code_chunks BEGIN
    \\    DELETE FROM code_chunks_fts WHERE rowid = old.id;
    \\END;
    \\CREATE TRIGGER IF NOT EXISTS code_chunks_fts_update AFTER UPDATE OF id, name, signature, content ON code_chunks BEGIN
    \\    DELETE FROM code_chunks_fts WHERE rowid = old.id;
    \\    INSERT INTO code_chunks_fts(rowid, name, signature, content)
    \\        VALUES (new.id, new.name, new.signature, new.content);
    \\END;
    \\CREATE TABLE IF NOT EXISTS symbols (
    \\    id INTEGER PRIMARY KEY,
    \\    file_id INTEGER NOT NULL REFERENCES code_files(id) ON UPDATE CASCADE ON DELETE CASCADE,
    \\    name TEXT NOT NULL,
    \\    kind TEXT NOT NULL DEFAULT '',
    \\    line INTEGER NOT NULL CHECK (line >= 1),
    \\    column INTEGER NOT NULL DEFAULT 0 CHECK (column >= 0),
    \\    signature TEXT NOT NULL DEFAULT '',
    \\    UNIQUE (file_id, line, column, name)
    \\);
    \\CREATE INDEX IF NOT EXISTS symbols_name ON symbols(name);
    \\CREATE TABLE IF NOT EXISTS imports (
    \\    file_id INTEGER NOT NULL REFERENCES code_files(id) ON UPDATE CASCADE ON DELETE CASCADE,
    \\    line INTEGER NOT NULL CHECK (line >= 1),
    \\    target TEXT NOT NULL,
    \\    PRIMARY KEY (file_id, line, target)
    \\);
    \\CREATE INDEX IF NOT EXISTS imports_target ON imports(target);
    \\CREATE TABLE IF NOT EXISTS call_edges (
    \\    file_id INTEGER NOT NULL REFERENCES code_files(id) ON UPDATE CASCADE ON DELETE CASCADE,
    \\    line INTEGER NOT NULL CHECK (line >= 1),
    \\    column INTEGER NOT NULL DEFAULT 0 CHECK (column >= 0),
    \\    caller TEXT NOT NULL,
    \\    callee TEXT NOT NULL,
    \\    PRIMARY KEY (file_id, line, column, caller, callee)
    \\);
    \\CREATE INDEX IF NOT EXISTS call_edges_callee ON call_edges(callee);
    \\CREATE INDEX IF NOT EXISTS call_edges_caller ON call_edges(caller);
    \\CREATE TABLE IF NOT EXISTS tickets (
    \\    id INTEGER PRIMARY KEY,
    \\    provider TEXT NOT NULL,
    \\    scope TEXT NOT NULL DEFAULT '',
    \\    external_id TEXT NOT NULL,
    \\    title TEXT NOT NULL DEFAULT '',
    \\    description TEXT NOT NULL DEFAULT '',
    \\    type TEXT NOT NULL DEFAULT '',
    \\    state TEXT NOT NULL DEFAULT '',
    \\    assignee TEXT NOT NULL DEFAULT '',
    \\    url TEXT NOT NULL DEFAULT '',
    \\    created_at TEXT,
    \\    updated_at TEXT,
    \\    UNIQUE (provider, scope, external_id)
    \\);
    \\CREATE TABLE IF NOT EXISTS ticket_comments (
    \\    ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON UPDATE CASCADE ON DELETE CASCADE,
    \\    external_id TEXT NOT NULL,
    \\    author TEXT NOT NULL DEFAULT '',
    \\    body TEXT NOT NULL,
    \\    created_at TEXT,
    \\    updated_at TEXT,
    \\    PRIMARY KEY (ticket_id, external_id)
    \\);
    \\CREATE TABLE IF NOT EXISTS ticket_revisions (
    \\    ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON UPDATE CASCADE ON DELETE CASCADE,
    \\    revision INTEGER NOT NULL CHECK (revision >= 0),
    \\    author TEXT NOT NULL DEFAULT '',
    \\    changed_at TEXT,
    \\    payload TEXT NOT NULL,
    \\    PRIMARY KEY (ticket_id, revision)
    \\);
    \\CREATE TABLE IF NOT EXISTS ticket_links (
    \\    ticket_id INTEGER NOT NULL REFERENCES tickets(id) ON UPDATE CASCADE ON DELETE CASCADE,
    \\    kind TEXT NOT NULL,
    \\    target TEXT NOT NULL,
    \\    PRIMARY KEY (ticket_id, kind, target)
    \\);
    \\CREATE VIRTUAL TABLE IF NOT EXISTS tickets_fts USING fts5(title, description);
    \\CREATE TRIGGER IF NOT EXISTS tickets_fts_insert AFTER INSERT ON tickets BEGIN
    \\    INSERT INTO tickets_fts(rowid, title, description) VALUES (new.id, new.title, new.description);
    \\END;
    \\CREATE TRIGGER IF NOT EXISTS tickets_fts_delete AFTER DELETE ON tickets BEGIN
    \\    DELETE FROM tickets_fts WHERE rowid = old.id;
    \\END;
    \\CREATE TRIGGER IF NOT EXISTS tickets_fts_update AFTER UPDATE OF id, title, description ON tickets BEGIN
    \\    DELETE FROM tickets_fts WHERE rowid = old.id;
    \\    INSERT INTO tickets_fts(rowid, title, description) VALUES (new.id, new.title, new.description);
    \\END;
    \\CREATE TABLE IF NOT EXISTS sync_state (
    \\    provider TEXT NOT NULL,
    \\    scope TEXT NOT NULL,
    \\    cursor TEXT NOT NULL,
    \\    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    \\    PRIMARY KEY (provider, scope)
    \\);
    \\CREATE TABLE IF NOT EXISTS pr_tracking (
    \\    provider TEXT NOT NULL,
    \\    repo TEXT NOT NULL,
    \\    pr_id INTEGER NOT NULL CHECK (pr_id > 0),
    \\    branch TEXT NOT NULL DEFAULT '',
    \\    issue_id TEXT NOT NULL DEFAULT '',
    \\    url TEXT NOT NULL DEFAULT '',
    \\    status TEXT NOT NULL DEFAULT '',
    \\    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    \\    PRIMARY KEY (provider, repo, pr_id)
    \\);
;

const testing = std.testing;

fn expectScalarInt(db: *const Db, sql: []const u8, expected: i64) !void {
    var stmt = try db.prepare(sql);
    defer stmt.finalize();
    try testing.expectEqual(Step.row, try stmt.step());
    try testing.expectEqual(expected, stmt.columnInt(0));
    try testing.expectEqual(Step.done, try stmt.step());
}

fn expectScalarText(db: *const Db, sql: []const u8, expected: []const u8) !void {
    var stmt = try db.prepare(sql);
    defer stmt.finalize();
    try testing.expectEqual(Step.row, try stmt.step());
    try testing.expectEqualStrings(expected, try stmt.columnText(0));
    try testing.expectEqual(Step.done, try stmt.step());
}

test "in-memory connection and prepared statement bindings" {
    var db = try Db.openMemory();
    defer db.close();
    try expectScalarText(&db, "PRAGMA journal_mode", "memory");
    try expectScalarInt(&db, "PRAGMA busy_timeout", busy_timeout_ms);
    try expectScalarInt(&db, "PRAGMA foreign_keys", 1);
    try expectScalarInt(&db, "SELECT sqlite_compileoption_used('OMIT_AUTOINIT')", 1);
    try db.exec("CREATE TABLE example (id INTEGER PRIMARY KEY, label TEXT, payload BLOB, note TEXT)");

    var insert = try db.prepare("INSERT INTO example VALUES (?, ?, ?, ?); -- one statement");
    defer insert.finalize();
    var label = [_]u8{ 'a', 0, 'b' };
    var payload = [_]u8{ 0xff, 0, 0xab };
    try insert.bindInt(1, 0x1_0000_0000);
    try insert.bindText(2, &label);
    try insert.bindBlob(3, &payload);
    try insert.bindNull(4);
    label[0] = 'z';
    payload[0] = 0;
    try testing.expectEqual(Step.done, try insert.step());
    try testing.expectEqual(@as(i64, 0x1_0000_0000), db.lastInsertRowId());
    try testing.expectEqual(@as(i64, 1), db.changes());

    try insert.reset();
    try testing.expectError(error.Constraint, insert.step()); // reset retained the primary key
    try testing.expectError(error.Constraint, insert.reset()); // reset reports the prior failure
    try insert.clearBindings();
    try insert.bindText(2, "");
    try insert.bindBlob(3, "");
    try testing.expectEqual(Step.done, try insert.step());

    var read = try db.prepare("SELECT id, label, payload, note FROM example ORDER BY id");
    defer read.finalize();
    try testing.expectEqual(Step.row, try read.step());
    try testing.expectEqual(@as(i64, 0x1_0000_0000), read.columnInt(0));
    try testing.expectEqualSlices(u8, "a\x00b", try read.columnText(1));
    try testing.expectEqualSlices(u8, &.{ 0xff, 0, 0xab }, try read.columnBlob(2));
    try testing.expect(read.columnIsNull(3));
    try testing.expectEqualStrings("", try read.columnText(3));
    try testing.expectEqual(Step.row, try read.step());
    try testing.expect(!read.columnIsNull(1));
    try testing.expect(!read.columnIsNull(2));
    try testing.expectEqualStrings("", try read.columnText(1));
    try testing.expectEqualStrings("", try read.columnBlob(2));
    try testing.expect(read.columnIsNull(3));
    try testing.expectEqual(Step.done, try read.step());

    try expectScalarInt(&db, "SELECT 1; /* trailing */ ; -- comment\n\t", 1);
    try testing.expectError(error.MultipleStatements, db.prepare("SELECT 1; SELECT 2"));
    try testing.expectError(error.MultipleStatements, db.prepare("SELECT 1; PRAGMA foreign_keys = OFF"));
    try expectScalarInt(&db, "PRAGMA foreign_keys", 1);
    try testing.expectError(error.InvalidSql, db.prepare("-- no statement"));
    try testing.expectError(error.InvalidSql, db.exec("SELECT 1;\x00SELECT 2"));
    try testing.expectError(error.SqliteError, db.prepare("SELECT FROM"));
    try testing.expect(db.lastErrorMessage().len > 0);
}

test "file WAL keeps readers on their snapshot and survives reopening" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir_len = try tmp.dir.realPath(testing.io, &dir_buf);
    const path = try std.fmt.allocPrintSentinel(testing.allocator, "{s}/jarvinn.db", .{dir_buf[0..dir_len]}, 0);
    defer testing.allocator.free(path);

    {
        var writer = try Db.open(path);
        defer writer.close();
        try expectScalarText(&writer, "PRAGMA journal_mode", "wal");
        try expectScalarInt(&writer, "PRAGMA busy_timeout", busy_timeout_ms);
        try expectScalarInt(&writer, "PRAGMA foreign_keys", 1);
        try writer.initSchema();
        var reader = try Db.open(path);
        defer reader.close();
        try reader.begin();
        try expectScalarInt(&reader, "SELECT count(*) FROM code_files", 0);
        try writer.begin();
        try writer.exec("INSERT INTO code_files(path) VALUES ('sqlite.zig')");
        try writer.commit();
        try expectScalarInt(&reader, "SELECT count(*) FROM code_files", 0);
        try reader.commit();
        try expectScalarInt(&reader, "SELECT count(*) FROM code_files", 1);
    }

    var reopened = try Db.open(path);
    defer reopened.close();
    try reopened.initSchema();
    try expectScalarText(&reopened, "PRAGMA journal_mode", "wal");
    try expectScalarText(&reopened, "SELECT path FROM code_files", "sqlite.zig");
}

test "a schema error rolls back partial installation" {
    var db = try Db.openMemory();
    defer db.close();
    try db.exec("CREATE VIEW tickets AS SELECT 1 AS id");
    try testing.expectError(error.SqliteError, db.initSchema());
    try expectScalarInt(&db, "SELECT count(*) FROM sqlite_schema WHERE name IN ('code_files', 'code_chunks_fts')", 0);
    try db.exec("DROP VIEW tickets");
    try db.initSchema();
    try expectScalarInt(&db, "SELECT count(*) FROM code_files", 0);
}

test "core schema creates all tables and enforces foreign keys" {
    var db = try Db.openMemory();
    defer db.close();
    try db.initSchema();
    try db.initSchema();
    try expectScalarInt(&db,
        \\SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name IN (
        \\  'code_files', 'code_chunks', 'code_chunks_fts', 'symbols', 'imports', 'call_edges',
        \\  'tickets', 'ticket_comments', 'ticket_revisions', 'ticket_links', 'tickets_fts', 'sync_state', 'pr_tracking'
        \\)
    , 13);
    try testing.expectError(error.Constraint, db.exec("INSERT INTO code_chunks(file_id, start_line, end_line, content) VALUES (1, 1, 1, 'orphan')"));
    try testing.expectError(error.Constraint, db.exec("INSERT INTO ticket_links(ticket_id, kind, target) VALUES (1, 'relates', '42')"));
    try expectScalarInt(&db, "SELECT count(*) FROM code_chunks_fts", 0);
}

test "both FTS indexes delete old entries before inserting updates" {
    var db = try Db.openMemory();
    defer db.close();
    try db.initSchema();
    try db.exec(
        \\INSERT INTO code_files(id, path) VALUES (1, 'tools.zig');
        \\INSERT INTO code_chunks(id, file_id, start_line, end_line, name, content) VALUES (17, 1, 10, 15, 'indexer', 'quasar');
        \\INSERT INTO tickets(id, provider, external_id, title, description) VALUES (29, 'github', 'GH-1', 'nebula', 'Search tickets');
    );
    try expectScalarInt(&db, "SELECT rowid FROM code_chunks_fts WHERE code_chunks_fts MATCH 'quasar'", 17);
    try expectScalarInt(&db, "SELECT rowid FROM tickets_fts WHERE tickets_fts MATCH 'nebula'", 29);

    try db.begin();
    try db.exec(
        \\UPDATE code_chunks SET content = 'pulsar' WHERE id = 17;
        \\UPDATE tickets SET id = 30, title = 'supernova' WHERE id = 29;
    );
    try expectScalarInt(&db, "SELECT count(*) FROM code_chunks_fts WHERE code_chunks_fts MATCH 'quasar'", 0);
    try expectScalarInt(&db, "SELECT rowid FROM code_chunks_fts WHERE code_chunks_fts MATCH 'pulsar'", 17);
    try expectScalarInt(&db, "SELECT count(*) FROM tickets_fts WHERE tickets_fts MATCH 'nebula'", 0);
    try expectScalarInt(&db, "SELECT rowid FROM tickets_fts WHERE tickets_fts MATCH 'supernova'", 30);
    try db.rollback();
    try expectScalarInt(&db, "SELECT rowid FROM code_chunks_fts WHERE code_chunks_fts MATCH 'quasar'", 17);
    try expectScalarInt(&db, "SELECT count(*) FROM code_chunks_fts WHERE code_chunks_fts MATCH 'pulsar'", 0);
    try expectScalarInt(&db, "SELECT rowid FROM tickets_fts WHERE tickets_fts MATCH 'nebula'", 29);
    try expectScalarInt(&db, "SELECT count(*) FROM tickets_fts WHERE tickets_fts MATCH 'supernova'", 0);

    try db.begin();
    try db.exec("DELETE FROM code_files WHERE id = 1; DELETE FROM tickets WHERE id = 29;");
    try db.commit();
    try expectScalarInt(&db, "SELECT count(*) FROM code_chunks", 0);
    try expectScalarInt(&db, "SELECT count(*) FROM code_chunks_fts", 0);
    try expectScalarInt(&db, "SELECT count(*) FROM tickets_fts", 0);
}
