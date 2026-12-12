pub const cli = @import("cli.zig");
pub const config = @import("config.zig");
pub const cred = @import("cred.zig");
pub const sqlite = @import("sqlite.zig");
pub const ts = @import("ts.zig");
pub const codeidx = @import("codeidx.zig");
pub const codequery = @import("codequery.zig");
pub const daemon = @import("daemon.zig");
pub const providers = @import("providers.zig");
pub const tickets = @import("tickets.zig");
pub const ops_ci = @import("ops_ci.zig");
pub const ops_azdo = @import("ops_azdo.zig");
pub const pr = @import("pr.zig");
pub const llm = @import("llm.zig");
pub const taste = @import("taste.zig");
pub const dst = @import("dst.zig");

pub const term = @import("term");
pub const seg = @import("seg");
pub const sim = @import("sim");
pub const net = @import("net");
pub const git = @import("git");

test {
    _ = cli;
    _ = config;
    _ = cred;
    _ = sqlite;
    _ = ts;
    _ = codeidx;
    _ = codequery;
    _ = daemon;
    _ = providers;
    _ = tickets;
    _ = ops_ci;
    _ = ops_azdo;
    _ = pr;
    _ = llm;
    _ = taste;
    _ = dst;
}
