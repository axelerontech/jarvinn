const std = @import("std");
/// The used subset of vendored tree_sitter/api.h. Zig 0.17 removed @cImport;
/// keep the C ABI declarations here so this module also works with `zig test`.
pub const c = struct {
    pub const TSLanguage = opaque {};
    pub const TSParser = opaque {};
    pub const TSTree = opaque {};
    pub const TSPoint = extern struct { row: u32, column: u32 };
    pub const TSNode = extern struct { context: [4]u32, id: ?*const anyopaque, tree: ?*const TSTree };
    pub const TSTreeCursor = extern struct { tree: ?*const anyopaque, id: ?*const anyopaque, context: [3]u32 };

    pub extern fn ts_parser_new() ?*TSParser;
    pub extern fn ts_parser_delete(parser: *TSParser) void;
    pub extern fn ts_parser_set_language(parser: *TSParser, language: *const TSLanguage) bool;
    pub extern fn ts_parser_reset(parser: *TSParser) void;
    pub extern fn ts_parser_parse_string(parser: *TSParser, old_tree: ?*const TSTree, source: [*]const u8, len: u32) ?*TSTree;
    pub extern fn ts_tree_delete(tree: *TSTree) void;
    pub extern fn ts_tree_root_node(tree: *const TSTree) TSNode;
    pub extern fn ts_tree_cursor_new(node: TSNode) TSTreeCursor;
    pub extern fn ts_tree_cursor_delete(cursor: *TSTreeCursor) void;
    pub extern fn ts_tree_cursor_current_node(cursor: *const TSTreeCursor) TSNode;
    pub extern fn ts_tree_cursor_goto_first_child(cursor: *TSTreeCursor) bool;
    pub extern fn ts_tree_cursor_goto_next_sibling(cursor: *TSTreeCursor) bool;
    pub extern fn ts_tree_cursor_goto_parent(cursor: *TSTreeCursor) bool;
    pub extern fn ts_node_is_null(node: TSNode) bool;
    pub extern fn ts_node_is_missing(node: TSNode) bool;
    pub extern fn ts_node_is_named(node: TSNode) bool;
    pub extern fn ts_node_is_extra(node: TSNode) bool;
    pub extern fn ts_node_has_error(node: TSNode) bool;
    pub extern fn ts_node_type(node: TSNode) [*:0]const u8;
    pub extern fn ts_node_start_byte(node: TSNode) u32;
    pub extern fn ts_node_end_byte(node: TSNode) u32;
    pub extern fn ts_node_start_point(node: TSNode) TSPoint;
    pub extern fn ts_node_end_point(node: TSNode) TSPoint;
    pub extern fn ts_node_child_count(node: TSNode) u32;
    pub extern fn ts_node_named_child_count(node: TSNode) u32;
    pub extern fn ts_node_child(node: TSNode, index: u32) TSNode;
    pub extern fn ts_node_named_child(node: TSNode, index: u32) TSNode;
    pub extern fn ts_node_child_by_field_name(node: TSNode, name: [*]const u8, len: u32) TSNode;
    pub extern fn ts_node_field_name_for_named_child(node: TSNode, index: u32) ?[*:0]const u8;
    pub extern fn ts_node_parent(node: TSNode) TSNode;
    pub extern fn ts_node_prev_named_sibling(node: TSNode) TSNode;
    pub extern fn ts_node_next_named_sibling(node: TSNode) TSNode;
    pub extern fn ts_node_eq(a: TSNode, b: TSNode) bool;
};

extern fn tree_sitter_go() *const c.TSLanguage;
extern fn tree_sitter_typescript() *const c.TSLanguage;
extern fn tree_sitter_java() *const c.TSLanguage;
extern fn tree_sitter_dart() *const c.TSLanguage;
extern fn tree_sitter_cpp() *const c.TSLanguage;

pub const Language = enum {
    go,
    typescript,
    java,
    dart,
    cpp,
    zig,
    generic,

    fn grammar(self: Language) ?*const c.TSLanguage {
        return switch (self) {
            .go => tree_sitter_go(),
            .typescript => tree_sitter_typescript(),
            .java => tree_sitter_java(),
            .dart => tree_sitter_dart(),
            .cpp => tree_sitter_cpp(),
            .zig, .generic => null,
        };
    }
};

pub fn detectLanguage(path: []const u8) Language {
    const base = if (std.mem.lastIndexOfAny(u8, path, "/\\")) |i| path[i + 1 ..] else path;
    const ext = std.fs.path.extension(base);
    if (oneOf(ext, &.{".zig"})) return .zig;
    if (oneOf(ext, &.{".go"})) return .go;
    if (oneOf(ext, &.{ ".ts", ".tsx", ".mts", ".cts", ".js", ".mjs", ".cjs", ".jsx" })) return .typescript;
    if (oneOf(ext, &.{".java"})) return .java;
    if (oneOf(ext, &.{".dart"})) return .dart;
    if (oneOf(ext, &.{ ".c", ".h", ".cc", ".hh", ".cpp", ".hpp", ".cxx", ".hxx", ".c++", ".h++", ".C", ".H", ".ixx", ".cppm" })) return .cpp;
    return .generic;
}

pub const Tree = struct {
    handle: *c.TSTree,

    pub fn deinit(self: *Tree) void {
        c.ts_tree_delete(self.handle);
        self.* = undefined;
    }

    pub fn rootNode(self: Tree) c.TSNode {
        return c.ts_tree_root_node(self.handle);
    }
};

pub const Parser = struct {
    language: Language,
    handle: ?*c.TSParser,

    pub fn init(language: Language) !Parser {
        const grammar = language.grammar() orelse return .{ .language = language, .handle = null };
        const handle = c.ts_parser_new() orelse return error.OutOfMemory;
        errdefer c.ts_parser_delete(handle);
        if (!c.ts_parser_set_language(handle, grammar)) return error.IncompatibleGrammar;
        return .{ .language = language, .handle = handle };
    }

    pub fn deinit(self: *Parser) void {
        if (self.handle) |handle| c.ts_parser_delete(handle);
        self.* = undefined;
    }

    /// Returns an owned CST, including error nodes when the input is incomplete.
    /// Zig and generic source do not have a vendored grammar; use analyze instead.
    pub fn parse(self: Parser, source: []const u8) !?Tree {
        const handle = self.handle orelse return null;
        const len = std.math.cast(u32, source.len) orelse return error.SourceTooLarge;
        c.ts_parser_reset(handle);
        return .{ .handle = c.ts_parser_parse_string(handle, null, source.ptr, len) orelse return error.ParseFailed };
    }

    pub fn analyze(self: Parser, allocator: std.mem.Allocator, source: []const u8) !Analysis {
        var b: Builder = .{ .arena = std.heap.ArenaAllocator.init(allocator), .source = source, .language = self.language };
        errdefer b.arena.deinit();
        if (try self.parse(source)) |tree_value| {
            var tree = tree_value;
            defer tree.deinit();
            try b.walkTree(allocator, tree.rootNode());
        } else {
            try b.walkTokens(allocator);
        }
        return .{
            .arena = b.arena,
            .chunks = b.chunks.items,
            .symbols = b.symbols.items,
            .imports = b.imports.items,
            .calls = b.calls.items,
        };
    }
};

pub const Kind = enum { function, method, class, @"struct", interface, @"enum", @"union", type_alias, variable, field, namespace };

/// Line numbers are one-based; end_line is inclusive. Signatures exclude bodies.
pub const Chunk = struct {
    name: []const u8,
    kind: Kind,
    start_line: usize,
    end_line: usize,
    signature: []const u8,
};

pub const Symbol = struct {
    name: []const u8,
    kind: Kind,
    line: usize,
    /// Name of the closest named enclosing declaration, or empty at file scope.
    enclosing_scope: []const u8,
};

pub const Import = struct { path: []const u8, line: usize };

/// A syntactically named call (not a resolved reference). Top-level calls have
/// an empty caller_name. Member calls record the final member name.
pub const CallSite = struct { callee_name: []const u8, caller_name: []const u8, line: usize };

/// Owns result storage, but borrows text from the input; keep the source alive.
pub const Analysis = struct {
    arena: std.heap.ArenaAllocator,
    chunks: []const Chunk,
    symbols: []const Symbol,
    imports: []const Import,
    calls: []const CallSite,

    pub fn deinit(self: *Analysis) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub fn extractAnalysis(allocator: std.mem.Allocator, language: Language, source: []const u8) !Analysis {
    var parser = try Parser.init(language);
    defer parser.deinit();
    return parser.analyze(allocator, source);
}

const eq = struct {
    fn eql(a: []const u8, b: []const u8) bool {
        return std.mem.eql(u8, a, b);
    }
}.eql;

fn oneOf(value: []const u8, choices: []const []const u8) bool {
    for (choices) |choice| if (eq(value, choice)) return true;
    return false;
}

fn trim(text: []const u8) []const u8 {
    return std.mem.trim(u8, text, " \t\r\n");
}

fn unquote(text: []const u8) []const u8 {
    const s = trim(text);
    if (s.len < 2) return s;
    const quote = s[0];
    if ((quote == '"' or quote == '\'' or quote == '`') and s[s.len - 1] == quote) return s[1 .. s.len - 1];
    if (quote == '<' and s[s.len - 1] == '>') return s[1 .. s.len - 1];
    return s;
}

const Node = c.TSNode;
const ts = c;

fn present(node: Node) bool {
    return !ts.ts_node_is_null(node) and !ts.ts_node_is_missing(node);
}

fn tag(node: Node) []const u8 {
    return if (present(node)) std.mem.span(ts.ts_node_type(node)) else "";
}

fn field(node: Node, name: []const u8) Node {
    if (!present(node)) return node;
    return ts.ts_node_child_by_field_name(node, name.ptr, @intCast(name.len));
}

fn childWith(node: Node, kinds: []const []const u8) Node {
    if (present(node)) {
        for (0..ts.ts_node_named_child_count(node)) |i| {
            const child = ts.ts_node_named_child(node, @intCast(i));
            if (oneOf(tag(child), kinds)) return child;
        }
    }
    return std.mem.zeroes(Node);
}

fn lastField(node: Node, name: []const u8) Node {
    var result = field(node, name);
    if (!present(result)) return result;
    for (0..ts.ts_node_named_child_count(node)) |i| {
        const key = ts.ts_node_field_name_for_named_child(node, @intCast(i));
        if (key != null and eq(std.mem.span(key.?), name)) result = ts.ts_node_named_child(node, @intCast(i));
    }
    return result;
}

fn nextNamed(node: Node) Node {
    var n = ts.ts_node_next_named_sibling(node);
    while (present(n) and ts.ts_node_is_extra(n)) n = ts.ts_node_next_named_sibling(n);
    return n;
}

fn prevNamed(node: Node) Node {
    var n = ts.ts_node_prev_named_sibling(node);
    while (present(n) and ts.ts_node_is_extra(n)) n = ts.ts_node_prev_named_sibling(n);
    return n;
}

fn startLine(node: Node) usize {
    return @as(usize, ts.ts_node_start_point(node).row) + 1;
}

fn endLine(node: Node) usize {
    const point = ts.ts_node_end_point(node);
    return @max(startLine(node), @as(usize, point.row) + @intFromBool(point.column != 0));
}

fn nameLeaf(node: Node) Node {
    var current = node;
    while (present(current)) {
        const k = tag(current);
        if (oneOf(k, &.{ "identifier", "field_identifier", "property_identifier", "private_property_identifier", "type_identifier", "namespace_identifier", "operator_name", "operator_cast", "destructor_name", "this", "super", "primitive_type", "string", "number" })) return current;
        current = if (oneOf(k, &.{ "qualified_identifier", "scoped_identifier", "template_function", "template_method", "template_type" }))
            field(current, "name")
        else if (oneOf(k, &.{ "selector_expression", "field_expression" }))
            field(current, "field")
        else if (eq(k, "member_expression"))
            field(current, "property")
        else if (eq(k, "subscript_expression") and eq(tag(field(current, "index")), "string"))
            field(current, "index")
        else if (eq(k, "generic_type")) blk: {
            const ty = field(current, "type");
            break :blk if (present(ty)) ty else ts.ts_node_named_child(current, 0);
        } else if (eq(k, "scoped_type_identifier"))
            ts.ts_node_named_child(current, ts.ts_node_named_child_count(current) - 1)
        else if (eq(k, "parenthesized_expression") and ts.ts_node_named_child_count(current) == 1)
            ts.ts_node_named_child(current, 0)
        else
            return std.mem.zeroes(Node);
    }
    return current;
}

const Scope = struct {
    name: []const u8 = "",
    caller: []const u8 = "",
    container: bool = false,
};

const Declaration = struct {
    name: Node,
    kind: Kind,
    start: Node,
    end: Node,
    body: Node,
    scope_override: Node = std.mem.zeroes(Node),

    fn init(node: Node, name: Node, kind: Kind, body: Node) Declaration {
        return .{ .name = name, .kind = kind, .start = node, .end = node, .body = body };
    }
};

fn dartSignature(node: Node) Node {
    const k = tag(node);
    if (oneOf(k, &.{ "method_signature", "declaration" })) {
        return childWith(node, &.{ "function_signature", "getter_signature", "setter_signature", "operator_signature", "constructor_signature", "constant_constructor_signature", "factory_constructor_signature", "redirecting_factory_constructor_signature" });
    }
    if (oneOf(k, &.{ "function_signature", "getter_signature", "setter_signature" })) return node;
    return std.mem.zeroes(Node);
}

fn dartName(signature: Node) Node {
    const name = lastField(signature, "name");
    return if (present(name)) name else childWith(signature, &.{ "identifier", "operator" });
}

fn cppDeclarator(node: Node) Node {
    var n = field(node, "declarator");
    while (present(n)) {
        const k = tag(n);
        if (!oneOf(k, &.{ "function_declarator", "pointer_declarator", "reference_declarator", "parenthesized_declarator", "attributed_declarator", "array_declarator" })) return n;
        const inner = field(n, "declarator");
        n = if (present(inner)) inner else ts.ts_node_named_child(n, 0);
    }
    return n;
}

fn cppQualifier(node: Node) Node {
    var n = node;
    var qualifier = std.mem.zeroes(Node);
    while (eq(tag(n), "qualified_identifier")) : (n = field(n, "name")) qualifier = field(n, "scope");
    return qualifier;
}

const Builder = struct {
    arena: std.heap.ArenaAllocator,
    source: []const u8,
    language: Language,
    chunks: std.ArrayList(Chunk) = .empty,
    symbols: std.ArrayList(Symbol) = .empty,
    imports: std.ArrayList(Import) = .empty,
    calls: std.ArrayList(CallSite) = .empty,

    fn text(self: *const Builder, node: Node) []const u8 {
        return if (present(node)) self.bytes(ts.ts_node_start_byte(node), ts.ts_node_end_byte(node)) else "";
    }

    fn bytes(self: *const Builder, start: usize, end: usize) []const u8 {
        std.debug.assert(start <= end and end <= self.source.len);
        return self.source[start..end];
    }

    fn addSymbol(self: *Builder, name: []const u8, kind: Kind, line: usize, scope: []const u8) !void {
        if (name.len == 0) return;
        std.debug.assert(line > 0);
        try self.symbols.append(self.arena.allocator(), .{ .name = name, .kind = kind, .line = line, .enclosing_scope = scope });
    }

    fn addChunk(self: *Builder, chunk: Chunk, symbol_line: usize, scope: Scope) !Scope {
        if (chunk.name.len == 0) return scope;
        std.debug.assert(chunk.start_line <= symbol_line and symbol_line <= chunk.end_line);
        std.debug.assert(chunk.signature.len > 0);
        try self.chunks.append(self.arena.allocator(), chunk);
        try self.addSymbol(chunk.name, chunk.kind, symbol_line, scope.name);
        return declarationScope(chunk.name, chunk.kind, scope);
    }

    fn addImport(self: *Builder, path: []const u8, line: usize) !void {
        if (path.len == 0) return;
        std.debug.assert(line > 0);
        try self.imports.append(self.arena.allocator(), .{ .path = path, .line = line });
    }

    fn addCall(self: *Builder, name: []const u8, scope: Scope, line: usize) !void {
        if (name.len == 0) return;
        std.debug.assert(line > 0);
        try self.calls.append(self.arena.allocator(), .{ .callee_name = name, .caller_name = scope.caller, .line = line });
    }

    fn walkTree(self: *Builder, scratch: std.mem.Allocator, root: Node) !void {
        if (!present(root)) return;
        var cursor = ts.ts_tree_cursor_new(root);
        defer ts.ts_tree_cursor_delete(&cursor);
        var parents: std.ArrayList(Scope) = .empty;
        defer parents.deinit(scratch);
        var inherited: Scope = .{};
        while (true) {
            const node = ts.ts_tree_cursor_current_node(&cursor);
            const nested = if (present(node) and ts.ts_node_is_named(node) and !ts.ts_node_is_extra(node)) try self.visit(node, inherited) else inherited;
            if (ts.ts_tree_cursor_goto_first_child(&cursor)) {
                try parents.append(scratch, inherited);
                inherited = nested;
                continue;
            }
            while (!ts.ts_tree_cursor_goto_next_sibling(&cursor)) {
                if (!ts.ts_tree_cursor_goto_parent(&cursor)) {
                    std.debug.assert(parents.items.len == 0);
                    return;
                }
                inherited = parents.pop().?;
            }
        }
    }

    fn declaration(self: *const Builder, node: Node, k: []const u8, scope: Scope) ?Declaration {
        const body = field(node, "body");
        const name = field(node, "name");
        switch (self.language) {
            .go => {
                if (eq(k, "function_declaration")) return .init(node, name, .function, body);
                if (eq(k, "method_declaration")) {
                    const receiver = ts.ts_node_named_child(field(node, "receiver"), 0);
                    const ty = field(receiver, "type");
                    const pointer = if (eq(tag(ty), "pointer_type")) ts.ts_node_named_child(ty, 0) else ty;
                    var d: Declaration = .init(node, name, .method, body);
                    d.scope_override = nameLeaf(pointer);
                    return d;
                }
                if (eq(k, "type_spec")) {
                    const ty = field(node, "type");
                    if (oneOf(tag(ty), &.{ "struct_type", "interface_type" })) {
                        const kind: Kind = if (eq(tag(ty), "struct_type")) .@"struct" else .interface;
                        const decl = ts.ts_node_parent(node);
                        const start = if (ts.ts_node_named_child_count(decl) == 1 and eq(tag(decl), "type_declaration")) decl else node;
                        const brace = childWith(ty, &.{"field_declaration_list"});
                        // struct has a field list; interface has an anonymous '{'.
                        return .init(start, name, kind, if (present(brace)) brace else directBrace(ty));
                    }
                }
            },
            .typescript => {
                if (oneOf(k, &.{ "function_declaration", "generator_function_declaration" })) {
                    const parent = ts.ts_node_parent(node);
                    return .init(if (eq(tag(parent), "export_statement")) parent else node, name, .function, body);
                }
                if (oneOf(k, &.{ "method_definition", "method_signature", "abstract_method_signature" })) return .init(node, name, .method, body);
                if (oneOf(k, &.{ "arrow_function", "function_expression", "generator_function" })) {
                    const parent = ts.ts_node_parent(node);
                    const pk = tag(parent);
                    if (oneOf(pk, &.{ "variable_declarator", "public_field_definition", "pair" }) and ts.ts_node_eq(field(parent, "value"), node)) {
                        const binding = if (eq(pk, "pair")) field(parent, "key") else field(parent, "name");
                        return .init(parent, nameLeaf(binding), if (eq(pk, "variable_declarator")) .function else .method, body);
                    }
                    if (present(name)) return .init(node, name, .function, body);
                    if (eq(pk, "export_statement")) return .init(parent, directChild(parent, "default"), .function, body);
                }
                if (oneOf(k, &.{ "class_declaration", "abstract_class_declaration", "class", "interface_declaration", "enum_declaration" })) {
                    const kind: Kind = if (eq(k, "interface_declaration")) .interface else if (eq(k, "enum_declaration")) .@"enum" else .class;
                    const parent = ts.ts_node_parent(node);
                    if (eq(tag(parent), "export_statement")) return .init(parent, if (present(name)) name else directChild(parent, "default"), kind, body);
                    if (!present(name) and eq(tag(parent), "variable_declarator")) return .init(parent, nameLeaf(field(parent, "name")), kind, body);
                    return .init(node, name, kind, body);
                }
            },
            .java => {
                if (oneOf(k, &.{ "method_declaration", "constructor_declaration", "compact_constructor_declaration", "annotation_type_element_declaration" })) return .init(node, name, .method, body);
                if (oneOf(k, &.{ "class_declaration", "record_declaration", "enum_declaration", "interface_declaration", "annotation_type_declaration" })) {
                    const kind: Kind = if (eq(k, "enum_declaration")) .@"enum" else if (oneOf(k, &.{ "interface_declaration", "annotation_type_declaration" })) .interface else .class;
                    return .init(node, name, kind, body);
                }
            },
            .dart => {
                if (oneOf(k, &.{ "class_definition", "enum_declaration", "extension_declaration", "extension_type_declaration", "mixin_declaration", "mixin_application_class" })) {
                    return .init(node, if (present(name)) name else childWith(node, &.{"identifier"}), if (eq(k, "enum_declaration")) .@"enum" else .class, if (present(body)) body else childWith(node, &.{ "class_body", "enum_body", "extension_body" }));
                }
                if (eq(k, "local_function_declaration")) {
                    const lambda = childWith(node, &.{"lambda_expression"});
                    return .init(node, dartName(field(lambda, "parameters")), .function, field(lambda, "body"));
                }
                const parent_kind = tag(ts.ts_node_parent(node));
                const in_type = oneOf(parent_kind, &.{ "class_body", "extension_body", "enum_body" });
                if ((in_type and oneOf(k, &.{ "method_signature", "declaration" })) or (eq(parent_kind, "program") and oneOf(k, &.{ "function_signature", "getter_signature", "setter_signature" }))) {
                    const sig = dartSignature(node);
                    const next = nextNamed(node);
                    const has_body = eq(tag(next), "function_body");
                    var d: Declaration = .init(node, dartName(sig), if (in_type) .method else .function, if (has_body) next else std.mem.zeroes(Node));
                    if (has_body) d.end = next;
                    return d;
                }
            },
            .cpp => {
                if (eq(k, "function_definition")) {
                    const declarator = cppDeclarator(node);
                    const qualifier = cppQualifier(declarator);
                    var d: Declaration = .init(node, nameLeaf(declarator), if (scope.container or present(qualifier)) .method else .function, body);
                    d.scope_override = nameLeaf(qualifier);
                    if (!present(d.scope_override)) d.scope_override = qualifier;
                    const parent = ts.ts_node_parent(node);
                    if (oneOf(tag(parent), &.{ "template_declaration", "export_declaration" })) d.start = parent;
                    return d;
                }
                if (present(body) and oneOf(k, &.{ "class_specifier", "struct_specifier", "union_specifier", "enum_specifier" })) {
                    const kind: Kind = if (eq(k, "class_specifier")) .class else if (eq(k, "struct_specifier")) .@"struct" else if (eq(k, "union_specifier")) .@"union" else .@"enum";
                    return .init(node, nameLeaf(name), kind, body);
                }
            },
            .zig, .generic => unreachable,
        }
        return null;
    }

    fn visit(self: *Builder, node: Node, scope: Scope) !Scope {
        const k = tag(node);
        try self.treeImports(node, k);
        try self.treeCalls(node, k, scope);
        if (self.declaration(node, k, scope)) |d| {
            if (!present(d.name)) return scope;
            const start = ts.ts_node_start_byte(d.start);
            const end = ts.ts_node_end_byte(d.end);
            const signature_end = if (present(d.body)) ts.ts_node_start_byte(d.body) else end;
            if (signature_end <= start or end < signature_end) return scope;
            var enclosing = scope;
            if (present(d.scope_override)) enclosing.name = self.text(d.scope_override);
            return self.addChunk(.{
                .name = unquote(self.text(d.name)),
                .kind = d.kind,
                .start_line = startLine(d.start),
                .end_line = endLine(d.end),
                .signature = trim(self.bytes(start, signature_end)),
            }, startLine(d.name), enclosing);
        }
        if (self.language == .dart and eq(k, "function_body")) {
            // Dart represents a method or top-level function as two sibling nodes.
            const name = self.text(dartName(dartSignature(prevNamed(node))));
            if (name.len != 0) return declarationScope(name, .function, scope);
        }
        if (self.language == .cpp and eq(k, "namespace_definition")) {
            const name = field(node, "name");
            if (present(name)) {
                try self.addSymbol(self.text(name), .namespace, startLine(name), scope.name);
                return declarationScope(self.text(name), .namespace, scope);
            }
        }
        try self.treeSymbols(node, k, scope);
        return scope;
    }

    fn treeSymbols(self: *Builder, node: Node, k: []const u8, scope: Scope) !void {
        const kind: Kind = switch (self.language) {
            .go => if (oneOf(k, &.{ "type_spec", "type_alias" })) .type_alias else if (eq(k, "field_declaration")) .field else if (oneOf(k, &.{ "const_spec", "var_spec", "short_var_declaration" })) .variable else return,
            .typescript => if (eq(k, "type_alias_declaration")) .type_alias else if (oneOf(k, &.{ "public_field_definition", "property_signature" })) .field else if (eq(k, "variable_declarator")) .variable else return,
            .java => if (eq(k, "enum_constant") or (eq(k, "variable_declarator") and eq(tag(ts.ts_node_parent(node)), "field_declaration"))) .field else if (eq(k, "variable_declarator")) .variable else return,
            .dart => if (eq(k, "type_alias")) .type_alias else if (eq(k, "enum_constant") or (scope.container and eq(k, "initialized_identifier"))) .field else if (eq(k, "initialized_identifier")) .variable else return,
            .cpp => if (oneOf(k, &.{ "alias_declaration", "type_definition" })) .type_alias else if (oneOf(k, &.{ "enumerator", "field_declaration" })) .field else if (eq(k, "declaration")) .variable else return,
            .zig, .generic => unreachable,
        };
        if (self.language == .go and eq(k, "short_var_declaration")) {
            const list = field(node, "left");
            if (!present(list)) return;
            for (0..ts.ts_node_named_child_count(list)) |i| {
                const name = ts.ts_node_named_child(list, @intCast(i));
                if (eq(tag(name), "identifier") and !eq(self.text(name), "_")) try self.addSymbol(self.text(name), kind, startLine(name), scope.name);
            }
            return;
        }
        if (self.language == .typescript and oneOf(tag(field(node, "value")), &.{ "arrow_function", "function_expression", "generator_function", "class" })) return;
        const key = if (self.language == .cpp and !oneOf(k, &.{ "alias_declaration", "enumerator" })) "declarator" else "name";
        for (0..ts.ts_node_named_child_count(node)) |i| {
            const child = ts.ts_node_named_child(node, @intCast(i));
            const child_key = ts.ts_node_field_name_for_named_child(node, @intCast(i));
            const is_dart_name = self.language == .dart and !present(field(node, key)) and eq(tag(child), "identifier");
            if (!is_dart_name and (child_key == null or !eq(std.mem.span(child_key.?), key))) continue;
            var n = child;
            if (self.language == .cpp) {
                while (oneOf(tag(n), &.{ "init_declarator", "array_declarator", "pointer_declarator", "reference_declarator" })) {
                    const next = field(n, "declarator");
                    n = if (present(next)) next else ts.ts_node_named_child(n, 0);
                }
            }
            n = nameLeaf(n);
            if (present(n) and !(self.language == .go and eq(self.text(n), "_"))) try self.addSymbol(self.text(n), kind, startLine(n), scope.name);
            if (is_dart_name) break;
        }
    }

    fn treeImports(self: *Builder, node: Node, k: []const u8) !void {
        const path = switch (self.language) {
            .go => if (eq(k, "import_spec")) field(node, "path") else return,
            .typescript => if (oneOf(k, &.{ "import_statement", "export_statement", "import_require_clause" })) field(node, "source") else return,
            .java => blk: {
                if (!eq(k, "import_declaration")) return;
                const path = childWith(node, &.{ "identifier", "scoped_identifier" });
                if (!present(path)) return;
                const wildcard = childWith(node, &.{"asterisk"});
                if (present(wildcard)) return self.addImport(self.bytes(ts.ts_node_start_byte(path), ts.ts_node_end_byte(wildcard)), startLine(node));
                break :blk path;
            },
            .dart => if (eq(k, "uri")) blk: {
                // Imports, re-exports, conditional alternatives and part files,
                // but not the reverse ownership reference in a `part of` file.
                var ancestor = ts.ts_node_parent(node);
                while (oneOf(tag(ancestor), &.{ "configuration_uri", "configurable_uri", "import_specification" })) ancestor = ts.ts_node_parent(ancestor);
                if (!oneOf(tag(ancestor), &.{ "library_import", "library_export", "part_directive" })) return;
                break :blk childWith(node, &.{"string_literal"});
            } else return,
            .cpp => if (eq(k, "preproc_include")) field(node, "path") else if (eq(k, "import_declaration")) blk: {
                const name = field(node, "name");
                break :blk if (present(name)) name else childWith(node, &.{ "system_lib_string", "string_literal" });
            } else return,
            .zig, .generic => unreachable,
        };
        if (present(path)) try self.addImport(unquote(self.text(path)), startLine(if (self.language == .dart) path else node));
    }

    fn treeCalls(self: *Builder, node: Node, k: []const u8, scope: Scope) !void {
        const target = switch (self.language) {
            .go, .cpp, .typescript => if (eq(k, "call_expression")) field(node, "function") else if (self.language == .go and eq(k, "type_conversion_expression") and eq(tag(field(node, "type")), "generic_type")) field(node, "type") else if (eq(k, "new_expression")) blk: {
                const ctor = field(node, "constructor");
                break :blk if (present(ctor)) ctor else field(node, "type");
            } else return,
            .java => if (eq(k, "method_invocation")) field(node, "name") else if (eq(k, "object_creation_expression")) field(node, "type") else if (eq(k, "explicit_constructor_invocation")) field(node, "constructor") else return,
            .dart => if (eq(k, "selector") and present(childWith(node, &.{"argument_part"}))) blk: {
                const prev = prevNamed(node);
                if (!eq(tag(prev), "selector")) break :blk prev;
                const member = childWith(prev, &.{ "unconditional_assignable_selector", "conditional_assignable_selector" });
                break :blk childWith(member, &.{"identifier"});
            } else if (oneOf(k, &.{ "new_expression", "const_object_expression", "constructor_invocation" })) blk: {
                const name = childWith(node, &.{"identifier"});
                break :blk if (present(name)) name else childWith(node, &.{"type_identifier"});
            } else return,
            .zig, .generic => unreachable,
        };
        const name = nameLeaf(target);
        if (!present(name)) return;
        try self.addCall(unquote(self.text(name)), scope, startLine(name));
        if (self.language == .typescript and oneOf(self.text(name), &.{ "import", "require" }) and ts.ts_node_eq(name, target)) {
            const args = field(node, "arguments");
            const first = ts.ts_node_named_child(args, 0);
            if (eq(tag(first), "string")) try self.addImport(unquote(self.text(first)), startLine(node));
        }
    }

    fn walkTokens(self: *Builder, scratch: std.mem.Allocator) !void {
        try scanTokens(self, scratch);
    }
};

fn directChild(node: Node, kind: []const u8) Node {
    if (present(node)) {
        for (0..ts.ts_node_child_count(node)) |i| {
            const child = ts.ts_node_child(node, @intCast(i));
            if (eq(tag(child), kind)) return child;
        }
    }
    return std.mem.zeroes(Node);
}

fn directBrace(node: Node) Node {
    return directChild(node, "{");
}

const no_token = std.math.maxInt(usize);
const Token = struct {
    start: usize,
    end: usize,
    line: usize,
    end_line: usize,
    indent: usize,
    first_on_line: bool,
    kind: enum { identifier, string, other },
    mate: usize = no_token,

    fn text(self: Token, source: []const u8) []const u8 {
        return source[self.start..self.end];
    }

    fn name(self: Token, source: []const u8) []const u8 {
        const t = self.text(source);
        return if (std.mem.startsWith(u8, t, "@\"")) unquote(t[1..]) else t;
    }
};

const Lexer = struct {
    source: []const u8,
    tokens: std.ArrayList(Token) = .empty,
    delimiters: std.ArrayList(usize) = .empty,
    scanned: usize = 0,
    line: usize = 1,
    line_start: usize = 0,

    fn advance(self: *Lexer, end: usize) void {
        std.debug.assert(self.scanned <= end and end <= self.source.len);
        while (self.scanned < end) : (self.scanned += 1) {
            if (self.source[self.scanned] == '\n') {
                self.line += 1;
                self.line_start = self.scanned + 1;
            }
        }
    }

    fn add(self: *Lexer, allocator: std.mem.Allocator, start: usize, end: usize, kind: @FieldType(Token, "kind")) !void {
        self.advance(start);
        const line = self.line;
        const indent = start - self.line_start;
        const first = self.tokens.items.len == 0 or self.tokens.items[self.tokens.items.len - 1].end_line < line;
        self.advance(end);
        const i = self.tokens.items.len;
        try self.tokens.append(allocator, .{ .start = start, .end = end, .kind = kind, .line = line, .end_line = self.line, .indent = indent, .first_on_line = first });
        if (kind != .other or end - start != 1) return;
        switch (self.source[start]) {
            '(', '{', '[' => try self.delimiters.append(allocator, i),
            ')', '}', ']' => if (self.delimiters.items.len > 0) {
                const opening = self.delimiters.items[self.delimiters.items.len - 1];
                const expected: u8 = switch (self.source[start]) {
                    ')' => '(',
                    '}' => '{',
                    ']' => '[',
                    else => unreachable,
                };
                if (self.source[self.tokens.items[opening].start] == expected) {
                    _ = self.delimiters.pop();
                    self.tokens.items[opening].mate = i;
                    self.tokens.items[i].mate = opening;
                }
            },
            else => {},
        }
    }

    fn zig(self: *Lexer, allocator: std.mem.Allocator) !void {
        const input = try allocator.dupeSentinel(u8, self.source, 0);
        defer allocator.free(input);
        var tokenizer = std.zig.Tokenizer.init(input);
        while (true) {
            const token = tokenizer.next();
            const kind: @FieldType(Token, "kind") = switch (token.tag) {
                .eof => return,
                .identifier, .builtin => .identifier,
                .string_literal, .multiline_string_literal_line, .char_literal => .string,
                .doc_comment, .container_doc_comment => continue,
                else => .other,
            };
            if (token.loc.start < token.loc.end) try self.add(allocator, token.loc.start, token.loc.end, kind);
        }
    }

    fn generic(self: *Lexer, allocator: std.mem.Allocator) !void {
        const source = self.source;
        var end: usize = 0;
        while (end < source.len) {
            const start = end;
            const tail = source[start..];
            end += 1;
            if (std.ascii.isWhitespace(tail[0])) continue;
            if (std.mem.startsWith(u8, tail, "/*")) {
                end = if (std.mem.indexOf(u8, tail[2..], "*/")) |i| start + i + 4 else source.len;
                continue;
            }
            const include = std.mem.startsWith(u8, tail, "#include");
            if (std.mem.startsWith(u8, tail, "//") or (tail[0] == '#' and !include)) {
                while (end < source.len and source[end] != '\n') : (end += 1) {}
                continue;
            }
            if (tail[0] == '"' or tail[0] == '\'' or tail[0] == '`') {
                const triple = tail.len >= 3 and tail[1] == tail[0] and tail[2] == tail[0] and tail[0] != '`';
                const quote = if (triple) tail[0..3] else tail[0..1];
                end = start + quote.len;
                while (end < source.len) {
                    if (std.mem.startsWith(u8, source[end..], quote)) {
                        end += quote.len;
                        break;
                    }
                    if (source[end] == '\\' and end + 1 < source.len) end += 1;
                    end += 1;
                }
                try self.add(allocator, start, end, .string);
            } else if (asciiIdentStart(tail[0]) or include) {
                while (end < source.len and (asciiIdentStart(source[end]) or std.ascii.isDigit(source[end]))) : (end += 1) {}
                try self.add(allocator, start, end, .identifier);
            } else {
                try self.add(allocator, start, end, .other);
            }
        }
    }
};

fn asciiIdentStart(ch: u8) bool {
    return std.ascii.isAlphabetic(ch) or ch == '_' or ch == '$' or ch >= 0x80;
}

const TokenDecl = struct {
    kind: Kind,
    start: usize,
    name: usize,
    header_end: usize,
    end: usize,
    body: enum { none, braces, indented },
};

fn tokenText(tokens: []const Token, i: usize, source: []const u8) []const u8 {
    return if (i < tokens.len) tokens[i].text(source) else "";
}

fn tokenDecl(tokens: []const Token, i: usize, b: *const Builder, scope: Scope) ?TokenDecl {
    const source = b.source;
    const is_zig = b.language == .zig;
    const word = tokens[i].text(source);
    var start = i;
    while (start > 0) {
        const prev = tokens[start - 1].text(source);
        if (!oneOf(prev, &.{ "pub", "extern", "export", "inline", "noinline", "async", "public", "private", "protected", "static", "abstract", "final", "unsafe" }) and
            !(start > 1 and tokens[start - 1].kind == .string and eq(tokens[start - 2].text(source), "extern"))) break;
        start -= 1;
    }
    var name = i + 1;
    var head = i + 2;
    var kind: Kind = undefined;
    if (eq(word, "fn") or (!is_zig and oneOf(word, &.{ "def", "function", "func", "fun" }))) {
        if (!eq(tokenText(tokens, head, source), "(")) return null;
        const close = tokens[head].mate;
        if (close == no_token) return null;
        head = close + 1;
        kind = if (scope.container) .method else .function;
    } else if (is_zig and eq(word, "const")) {
        if (!eq(tokenText(tokens, head, source), "=")) return null;
        head += 1;
        if (oneOf(tokenText(tokens, head, source), &.{ "packed", "extern" })) head += 1;
        kind = containerKind(tokenText(tokens, head, source)) orelse return null;
        head += 1;
    } else if (!is_zig) {
        kind = containerKind(word) orelse return null;
        if (eq(tokenText(tokens, name, source), "class") and eq(word, "enum")) {
            name += 1;
            head += 1;
        }
    } else return null;
    if (name >= tokens.len or tokens[name].kind != .identifier) return null;
    const is_python = !is_zig and oneOf(word, &.{ "def", "class" });
    while (head < tokens.len) : (head += 1) {
        const t = tokens[head];
        const spelling = t.text(source);
        if (!is_zig and t.first_on_line and t.indent <= tokens[start].indent) return null;
        if (eq(spelling, "{")) {
            if (is_zig and (kind == .function or kind == .method) and head > 0 and containerKind(tokens[head - 1].text(source)) != null and t.mate != no_token) {
                head = t.mate;
                continue;
            }
            const end = if (t.mate == no_token) tokens.len - 1 else t.mate;
            return .{ .kind = kind, .start = start, .name = name, .header_end = head, .end = end, .body = .braces };
        }
        if (is_python and eq(spelling, ":")) return .{ .kind = kind, .start = start, .name = name, .header_end = head, .end = head, .body = .indented };
        if (eq(spelling, ";") and (kind == .function or kind == .method)) return .{ .kind = kind, .start = start, .name = name, .header_end = head, .end = head, .body = .none };
        if (oneOf(spelling, &.{ "}", ";", "=" })) return null;
        if (oneOf(spelling, &.{ "(", "[" }) and t.mate != no_token) head = t.mate;
    }
    return null;
}

fn containerKind(word: []const u8) ?Kind {
    if (eq(word, "struct")) return .@"struct";
    if (oneOf(word, &.{ "class", "opaque" })) return .class;
    if (oneOf(word, &.{ "interface", "trait" })) return .interface;
    if (eq(word, "enum")) return .@"enum";
    if (eq(word, "union")) return .@"union";
    return null;
}

fn genericImports(b: *Builder, tokens: []const Token, i: usize) !void {
    const t = tokens[i];
    const word = t.text(b.source);
    // Python, Rust and preprocessor-style directives. Avoid 'import' within
    // 'from ... import ...' and 'from' within 'import ... from ...'.
    const after_pub = i > 0 and tokens[i - 1].first_on_line and eq(tokens[i - 1].text(b.source), "pub");
    if (!(t.first_on_line or after_pub) or !oneOf(word, &.{ "import", "from", "use", "#include", "include", "require" })) return;
    var j = i + 1;
    while (j < tokens.len and tokens[j].line == t.line) {
        const first = tokens[j];
        const first_text = first.text(b.source);
        if (first.kind == .string) return b.addImport(unquote(first_text), t.line);
        if (eq(first_text, "<")) {
            var end = j + 1;
            while (end < tokens.len and tokens[end].line == t.line) : (end += 1) {
                if (eq(tokens[end].text(b.source), ">")) return b.addImport(b.bytes(first.end, tokens[end].start), t.line);
            }
            return;
        }
        if (eq(first_text, "(")) {
            j += 1;
            continue;
        }
        if (first.kind != .identifier and !eq(first_text, ".")) return;
        j += 1;
        while (j < tokens.len and tokens[j].line == t.line and tokens[j].start == tokens[j - 1].end) : (j += 1) {
            const part = tokens[j].text(b.source);
            if (tokens[j].kind != .identifier and !oneOf(part, &.{ ".", ":" })) break;
        }
        const path = b.bytes(first.start, tokens[j - 1].end);
        try b.addImport(std.mem.trimEnd(u8, path, ":"), t.line);
        if (!eq(word, "import")) break;
        while (j < tokens.len and tokens[j].line == t.line and !eq(tokens[j].text(b.source), ",")) : (j += 1) {}
        j += 1;
    }
}

fn scanTokens(b: *Builder, scratch: std.mem.Allocator) !void {
    var lexer: Lexer = .{ .source = b.source };
    defer lexer.tokens.deinit(scratch);
    defer lexer.delimiters.deinit(scratch);
    const is_zig = b.language == .zig;
    if (is_zig) try lexer.zig(scratch) else try lexer.generic(scratch);
    const tokens = lexer.tokens.items;
    const Frame = struct { d: TokenDecl, scope: Scope, chunk: usize };
    var frames: std.ArrayList(Frame) = .empty;
    defer frames.deinit(scratch);
    var i: usize = 0;
    while (i < tokens.len) : (i += 1) {
        const t = tokens[i];
        while (frames.items.len > 0) {
            const frame = frames.items[frames.items.len - 1];
            const start = tokens[frame.d.start];
            if (frame.d.body == .braces and i <= frame.d.end) break;
            if (frame.d.body == .indented) {
                if (!(t.first_on_line and t.line > start.line and t.indent <= start.indent)) break;
                b.chunks.items[frame.chunk].end_line = tokens[i - 1].end_line;
            }
            _ = frames.pop();
        }
        const scope: Scope = if (frames.items.len == 0) .{} else frames.items[frames.items.len - 1].scope;
        if (tokenDecl(tokens, i, b, scope)) |d| {
            const chunk_index = b.chunks.items.len;
            const name = tokens[d.name].name(b.source);
            if (name.len == 0) continue;
            const nested = try b.addChunk(.{
                .name = name,
                .kind = d.kind,
                .start_line = tokens[d.start].line,
                .end_line = tokens[d.end].end_line,
                .signature = trim(b.bytes(tokens[d.start].start, tokens[d.header_end].start)),
            }, tokens[d.name].line, scope);
            if (d.body != .none) try frames.append(scratch, .{ .d = d, .scope = nested, .chunk = chunk_index });
            i = d.header_end;
            continue;
        }
        const word = t.text(b.source);
        if (is_zig) {
            if (oneOf(word, &.{ "const", "var" }) and i + 1 < tokens.len and tokens[i + 1].kind == .identifier) {
                const name = tokens[i + 1];
                try b.addSymbol(name.name(b.source), .variable, name.line, scope.name);
            }
            if (eq(word, "@import") and eq(tokenText(tokens, i + 1, b.source), "(") and i + 2 < tokens.len and tokens[i + 2].kind == .string and eq(tokenText(tokens, i + 3, b.source), ")")) {
                try b.addImport(unquote(tokens[i + 2].text(b.source)), t.line);
            }
        } else {
            try genericImports(b, tokens, i);
        }
        if (t.kind == .identifier and eq(tokenText(tokens, i + 1, b.source), "(") and
            !oneOf(word, &.{ "if", "for", "while", "switch", "return", "case", "match", "with", "except", "catch", "sizeof", "typeof", "function", "assert", "import", "require", "include", "@import" }))
        {
            try b.addCall(t.name(b.source), scope, t.line);
        }
    }
    if (tokens.len > 0) for (frames.items) |frame| {
        if (frame.d.body == .indented) b.chunks.items[frame.chunk].end_line = tokens[tokens.len - 1].end_line;
    };
}

fn declarationScope(name: []const u8, kind: Kind, scope: Scope) Scope {
    return switch (kind) {
        .function, .method => .{ .name = name, .caller = name },
        .class, .@"struct", .interface, .@"enum", .@"union" => .{ .name = name, .caller = scope.caller, .container = true },
        else => .{ .name = name, .caller = scope.caller },
    };
}

const testing = std.testing;

fn expectChunk(result: Analysis, name: []const u8, kind: Kind, start: usize, end: usize, signature: []const u8) !void {
    for (result.chunks) |chunk| {
        if (eq(chunk.name, name) and chunk.start_line == start) {
            try testing.expectEqual(kind, chunk.kind);
            try testing.expectEqual(end, chunk.end_line);
            try testing.expectEqualStrings(signature, chunk.signature);
            return;
        }
    }
    std.debug.print("missing chunk {s} on line {d}; got {any}\n", .{ name, start, result.chunks });
    return error.TestExpectedEqual;
}

fn expectSymbol(result: Analysis, name: []const u8, kind: Kind, line: usize, enclosing: []const u8) !void {
    for (result.symbols) |symbol| {
        if (eq(symbol.name, name) and symbol.line == line) {
            try testing.expectEqual(kind, symbol.kind);
            try testing.expectEqualStrings(enclosing, symbol.enclosing_scope);
            return;
        }
    }
    std.debug.print("missing symbol {s} on line {d}; got {any}\n", .{ name, line, result.symbols });
    return error.TestExpectedEqual;
}

fn expectImport(result: Analysis, index: usize, path: []const u8, line: usize) !void {
    try testing.expect(index < result.imports.len);
    try testing.expectEqualStrings(path, result.imports[index].path);
    try testing.expectEqual(line, result.imports[index].line);
}

fn expectCall(result: Analysis, index: usize, callee: []const u8, caller: []const u8, line: usize) !void {
    try testing.expect(index < result.calls.len);
    try testing.expectEqualStrings(callee, result.calls[index].callee_name);
    try testing.expectEqualStrings(caller, result.calls[index].caller_name);
    try testing.expectEqual(line, result.calls[index].line);
}

fn analyzeValid(lang: Language, source: []const u8) !Analysis {
    var parser = try Parser.init(lang);
    defer parser.deinit();
    var tree = (try parser.parse(source)).?;
    defer tree.deinit();
    try testing.expect(!c.ts_node_has_error(tree.rootNode()));
    return parser.analyze(testing.allocator, source);
}

test "language detection handles competing extensions and path separators" {
    try testing.expectEqual(Language.go, detectLanguage("/repo/a.go"));
    try testing.expectEqual(Language.typescript, detectLanguage("C:\\repo\\a.tsx"));
    try testing.expectEqual(Language.java, detectLanguage("a.java"));
    try testing.expectEqual(Language.dart, detectLanguage("a.dart"));
    try testing.expectEqual(Language.cpp, detectLanguage("a.C"));
    try testing.expectEqual(Language.zig, detectLanguage("build.zig"));
    try testing.expectEqual(Language.generic, detectLanguage("/dir.go/README"));
    try testing.expectEqual(Language.generic, detectLanguage(""));
}

test "Go CST: grouped imports, receiver scope and nested selector calls" {
    const source =
        \\package demo
        \\import (
        \\  out "fmt"
        \\  `os`
        \\)
        \\type Runner struct { value int }
        \\func (r *Runner) Run() {
        \\  out.Println(helper())
        \\}
        \\func helper() int { return 1 }
    ;
    var result = try analyzeValid(.go, source);
    defer result.deinit();
    try testing.expectEqual(3, result.chunks.len);
    try expectChunk(result, "Runner", .@"struct", 6, 6, "type Runner struct");
    try expectChunk(result, "Run", .method, 7, 9, "func (r *Runner) Run()");
    try expectChunk(result, "helper", .function, 10, 10, "func helper() int");
    try expectSymbol(result, "Run", .method, 7, "Runner");
    try expectSymbol(result, "value", .field, 6, "Runner");
    try testing.expectEqual(2, result.imports.len);
    try expectImport(result, 0, "fmt", 3);
    try expectImport(result, 1, "os", 4);
    try testing.expectEqual(2, result.calls.len);
    try expectCall(result, 0, "Println", "Run", 8);
    try expectCall(result, 1, "helper", "Run", 8);
}

test "TypeScript CST: reexports, arrow binding, method and object calls" {
    const source =
        \\import { lib } from './lib';
        \\export { x } from './other';
        \\const invoke = (n: number) => lib(n);
        \\export class Widget {
        \\  run() { this.finish(invoke(1)); }
        \\  finish(n: number) {}
        \\}
    ;
    var result = try analyzeValid(.typescript, source);
    defer result.deinit();
    try testing.expectEqual(4, result.chunks.len);
    try expectChunk(result, "invoke", .function, 3, 3, "invoke = (n: number) =>");
    try expectChunk(result, "Widget", .class, 4, 7, "export class Widget");
    try expectChunk(result, "run", .method, 5, 5, "run()");
    try expectSymbol(result, "run", .method, 5, "Widget");
    try expectSymbol(result, "invoke", .function, 3, "");
    try testing.expectEqual(2, result.imports.len);
    try expectImport(result, 0, "./lib", 1);
    try expectImport(result, 1, "./other", 2);
    try testing.expectEqual(3, result.calls.len);
    try expectCall(result, 0, "lib", "invoke", 3);
    try expectCall(result, 1, "finish", "run", 5);
    try expectCall(result, 2, "invoke", "run", 5);
}

test "Java CST: wildcard import, constructor, fields and invocation" {
    const source =
        \\import java.util.*;
        \\class Runner {
        \\  private int count = 0;
        \\  Runner() { count = seed(); }
        \\  void run() { new ArrayList<>(); this.seed(); }
        \\  int seed() { return 1; }
        \\}
    ;
    var result = try analyzeValid(.java, source);
    defer result.deinit();
    try testing.expectEqual(4, result.chunks.len);
    try expectChunk(result, "Runner", .class, 2, 7, "class Runner");
    try expectChunk(result, "Runner", .method, 4, 4, "Runner()");
    try expectChunk(result, "run", .method, 5, 5, "void run()");
    try expectSymbol(result, "count", .field, 3, "Runner");
    try expectSymbol(result, "run", .method, 5, "Runner");
    try testing.expectEqual(1, result.imports.len);
    try expectImport(result, 0, "java.util.*", 1);
    try testing.expectEqual(3, result.calls.len);
    try expectCall(result, 0, "seed", "Runner", 4);
    try expectCall(result, 1, "ArrayList", "run", 5);
    try expectCall(result, 2, "seed", "run", 5);
}

test "Dart CST: split bodies inherit caller and local functions shadow it" {
    const source =
        \\import 'package:demo/util.dart' as util;
        \\part 'part.dart';
        \\class Runner {
        \\  Runner.named() { setup(); }
        \\  void go() {
        \\    util.prepare();
        \\    print('ok');
        \\  }
        \\}
        \\void outer() {
        \\  void inner() { helper(); }
        \\  inner();
        \\}
    ;
    var result = try analyzeValid(.dart, source);
    defer result.deinit();
    try testing.expectEqual(5, result.chunks.len);
    try expectChunk(result, "Runner", .class, 3, 9, "class Runner");
    try expectChunk(result, "named", .method, 4, 4, "Runner.named()");
    try expectChunk(result, "go", .method, 5, 8, "void go()");
    try expectChunk(result, "outer", .function, 10, 13, "void outer()");
    try expectChunk(result, "inner", .function, 11, 11, "void inner()");
    try expectSymbol(result, "go", .method, 5, "Runner");
    try expectSymbol(result, "inner", .function, 11, "outer");
    try testing.expectEqual(2, result.imports.len);
    try expectImport(result, 0, "package:demo/util.dart", 1);
    try expectImport(result, 1, "part.dart", 2);
    try testing.expectEqual(5, result.calls.len);
    try expectCall(result, 0, "setup", "named", 4);
    try expectCall(result, 1, "prepare", "go", 6);
    try expectCall(result, 2, "print", "go", 7);
    try expectCall(result, 3, "helper", "inner", 11);
    try expectCall(result, 4, "inner", "outer", 12);
}

test "C++ CST: namespaces, qualified definitions, includes and templates" {
    const source =
        \\#include <vector>
        \\#include "local.hpp"
        \\namespace app {
        \\struct Runner {
        \\  int value = 0;
        \\  void run() { obj.work(); }
        \\};
        \\}
        \\void app::Runner::finish() { helper<int>(); }
        \\int *helper() { return nullptr; }
    ;
    var result = try analyzeValid(.cpp, source);
    defer result.deinit();
    try testing.expectEqual(4, result.chunks.len);
    try expectChunk(result, "Runner", .@"struct", 4, 7, "struct Runner");
    try expectChunk(result, "run", .method, 6, 6, "void run()");
    try expectChunk(result, "finish", .method, 9, 9, "void app::Runner::finish()");
    try expectChunk(result, "helper", .function, 10, 10, "int *helper()");
    try expectSymbol(result, "Runner", .@"struct", 4, "app");
    try expectSymbol(result, "value", .field, 5, "Runner");
    try expectSymbol(result, "finish", .method, 9, "Runner");
    try testing.expectEqual(2, result.imports.len);
    try expectImport(result, 0, "vector", 1);
    try expectImport(result, 1, "local.hpp", 2);
    try testing.expectEqual(2, result.calls.len);
    try expectCall(result, 0, "work", "run", 6);
    try expectCall(result, 1, "helper", "finish", 9);
}

test "Zig tokenizer: strings and comments cannot create symbols or calls" {
    const source =
        \\const std = @import("std");
        \\// fn nope() void { never(); }
        \\pub const Runner = struct {
        \\    pub fn run() void {
        \\        const text = "other_call() { }";
        \\        std.debug.print(text, .{});
        \\        helper();
        \\    }
        \\};
        \\fn helper() void {}
    ;
    var result = try extractAnalysis(testing.allocator, .zig, source);
    defer result.deinit();
    try testing.expectEqual(3, result.chunks.len);
    try expectChunk(result, "Runner", .@"struct", 3, 9, "pub const Runner = struct");
    try expectChunk(result, "run", .method, 4, 8, "pub fn run() void");
    try expectChunk(result, "helper", .function, 10, 10, "fn helper() void");
    try expectSymbol(result, "std", .variable, 1, "");
    try expectSymbol(result, "run", .method, 4, "Runner");
    try expectSymbol(result, "text", .variable, 5, "run");
    try testing.expectEqual(1, result.imports.len);
    try expectImport(result, 0, "std", 1);
    try testing.expectEqual(2, result.calls.len);
    try expectCall(result, 0, "print", "run", 6);
    try expectCall(result, 1, "helper", "run", 7);
}

test "generic tokenizer: indentation boundaries, nested scopes and strings" {
    const source =
        \\from demo.tools import run
        \\class Runner:
        \\    def start(self):
        \\        """def nothing(): never()"""
        \\        self.work()
        \\    def work(self):
        \\        run()
        \\done()
    ;
    var result = try extractAnalysis(testing.allocator, .generic, source);
    defer result.deinit();
    try testing.expectEqual(3, result.chunks.len);
    try expectChunk(result, "Runner", .class, 2, 7, "class Runner");
    try expectChunk(result, "start", .method, 3, 5, "def start(self)");
    try expectSymbol(result, "work", .method, 6, "Runner");
    try testing.expectEqual(1, result.imports.len);
    try expectImport(result, 0, "demo.tools", 1);
    try testing.expectEqual(3, result.calls.len);
    try expectCall(result, 0, "work", "start", 5);
    try expectCall(result, 1, "run", "work", 7);
    try expectCall(result, 2, "done", "", 8);
}

test "incomplete and empty files are safe to analyze" {
    var parser = try Parser.init(.typescript);
    defer parser.deinit();
    const source = "function good() { use(); }\nfunction unfinished(";
    var tree = (try parser.parse(source)).?;
    defer tree.deinit();
    try testing.expect(c.ts_node_has_error(tree.rootNode()));
    var partial = try parser.analyze(testing.allocator, source);
    defer partial.deinit();
    try expectChunk(partial, "good", .function, 1, 1, "function good()");
    try expectCall(partial, 0, "use", "good", 1);
    for ([_]Language{ .go, .typescript, .java, .dart, .cpp, .zig, .generic }) |lang| {
        var empty = try extractAnalysis(testing.allocator, lang, "");
        defer empty.deinit();
        try testing.expectEqual(0, empty.chunks.len + empty.symbols.len + empty.imports.len + empty.calls.len);
    }
}
