//! Headless runner for the local proxy, for testing the data plane without
//! the UI:  blackwall-proxy <listen-port> [link]
//!          blackwall-proxy check <link>   connect time, whether a real
//!                                         request gets through and the
//!                                         country the server exits in,
//!                                         and the reserve's measurement
//!                                         (response time, download speed)
//!          blackwall-proxy pool <link>    what the simple mode's check
//!                                         says: a real request, the sites
//!                                         that must open, the exit
//!          blackwall-proxy udp <link> <ip:port>   one datagram through the
//!                                         server and its answer (port 53:
//!                                         a DNS query for example.com);
//!                                         <name:port> sends to a name, as
//!                                         the tunnel does for fake IPs
//! A link is vless://, trojan://, ss://, vmess:// or tt://. `--trust <ca.pem>` in
//! front of either form adds a certificate authority to the system's, for
//! tests against a local server with a throwaway certificate.
//! `--bind <interface>` (first) sends the tool's own connections out of that
//! interface, past a VPN that captures the default route, as the service
//! does: `blackwall-proxy --bind en0 check <link>`.

const std = @import("std");
const core = @import("core");

pub fn main(init: std.process.Init) !void {
    var args = try init.minimal.args.toSlice(init.arena.allocator());
    var bind: core.sys.Bind = .none;
    if (args.len > 2 and std.mem.eql(u8, args[1], "--bind")) {
        bind = .interface(args[2]);
        args = args[2..];
    }
    // names are then asked of public resolvers through the same interface:
    // the system's resolver may be the VPN's
    var resolver: core.ipstack.dns.Resolver = .{ .gpa = init.gpa, .io = init.io, .servers = &.{}, .bind = bind };
    defer resolver.deinit();
    const dialer: core.proxy.Dialer = .{ .bind = bind, .resolver = if (bind == .none) null else &resolver };
    if (args.len > 2 and std.mem.eql(u8, args[1], "--trust")) {
        if (!std.fs.path.isAbsolute(args[2])) {
            std.debug.print("--trust takes an absolute path\n", .{});
            return;
        }
        try core.tls13.addTestRoot(init.io, args[2]);
        args = args[2..];
    }
    if (args.len < 2) {
        std.debug.print("usage: blackwall-proxy [--trust <ca.pem>] <listen-port> [link]\n", .{});
        return;
    }
    if (std.mem.eql(u8, args[1], "check")) {
        if (args.len < 3) return;
        const sv = try core.sublink.parseLink(init.arena.allocator(), args[2]);
        const ob = try core.proxy.outboundFromLink(args[2], sv.host, sv.port);
        const r = core.failover.check(init.io, dialer, &ob);
        if (r.ping_ms) |ms| std.debug.print("connects in {d} ms, ", .{ms}) else std.debug.print("does not accept a connection, ", .{});
        std.debug.print("{s}", .{if (r.carries) "carries traffic" else "carries nothing"});
        if (core.failover.known(r.exit)) std.debug.print(", exits in {s}", .{&r.exit});
        std.debug.print("\n", .{});
        switch (r.mark.state) {
            .ok => std.debug.print("measured: answers in {d} ms, {d} KB/s, a megabyte in {d} ms\n", .{ r.mark.reply_ms, r.mark.speed / 1024, r.mark.cost() }),
            else => std.debug.print("measured: no answer\n", .{}),
        }
        return;
    }
    if (std.mem.eql(u8, args[1], "pool")) {
        if (args.len < 3) return;
        const sv = try core.sublink.parseLink(init.arena.allocator(), args[2]);
        const ob = try core.proxy.outboundFromLink(args[2], sv.host, sv.port);
        const t0 = std.Io.Clock.awake.now(init.io).toMilliseconds();
        const r = core.failover.checkPool(init.io, dialer, &ob);
        const ms = std.Io.Clock.awake.now(init.io).toMilliseconds() - t0;
        std.debug.print("{s} in {d} ms", .{ if (r.carries) "taken" else "refused", ms });
        if (core.failover.known(r.exit)) std.debug.print(", exits in {s}", .{&r.exit});
        std.debug.print("\n", .{});
        return;
    }
    if (std.mem.eql(u8, args[1], "udp")) {
        if (args.len < 4) return;
        const sv = try core.sublink.parseLink(init.arena.allocator(), args[2]);
        const ob = try core.proxy.outboundFromLink(args[2], sv.host, sv.port);
        return udpCheck(init, dialer, ob, args[3]);
    }
    var proxy: core.proxy.Proxy = .{ .io = init.io };
    proxy.dialer = dialer;
    // as the service does: XHTTP flows share connections
    var shared: core.mux.Pool = .{ .io = init.io };
    proxy.mux = &shared;
    if (args.len > 2 and std.mem.startsWith(u8, args[2], "dpi")) {
        // the DPI bypass route; "dpi:segments" fixes one way for every host
        proxy.setOutbound(.dpi);
        if (args[2].len > 4) core.dpi.force = std.meta.stringToEnum(core.dpi.Strategy, args[2][4..]) orelse return error.UnknownStrategy;
    } else if (args.len > 2) {
        const sv = try core.sublink.parseLink(init.arena.allocator(), args[2]);
        proxy.setOutbound(try core.proxy.outboundFromLink(args[2], sv.host, sv.port));
    }
    try proxy.start(try std.fmt.parseInt(u16, args[1], 10));
    const o = proxy.outbound;
    // how the server is reached, without anything of the link itself
    const via = o.via();
    std.debug.print("socks5 on 127.0.0.1:{d}, outbound {t}{s}{s}{s}{s}\n", .{
        proxy.port,
        o,
        if (via) |v| (if (v.reality != null) " +reality" else if (v.tls != null) " +tls" else "") else "",
        if (via != null) " +" else "",
        if (via) |v| @tagName(v.transport.*) else "",
        if (o == .vless and o.vless.vision) " +vision" else "",
    });
    while (true) {
        try init.io.sleep(.fromSeconds(2), .awake);
        std.debug.print("down {d} up {d} active {d} failed {d} direct up/down {d}/{d} fault {t}\n", .{
            proxy.meter.down.load(.monotonic),      proxy.meter.up.load(.monotonic),
            proxy.meter.active.load(.monotonic),    proxy.meter.failed.load(.monotonic),
            proxy.meter.direct_up.load(.monotonic), proxy.meter.direct_down.load(.monotonic),
            proxy.meter.fault.load(.monotonic),
        });
    }
}

/// One datagram to `to` through the server of `ob`, and what comes back.
fn udpCheck(init: std.process.Init, dialer: core.proxy.Dialer, ob: core.proxy.Outbound, to: []const u8) !void {
    var name: ?[]const u8 = null;
    var addr: core.ipstack.packet.Addr = undefined;
    var port: u16 = undefined;
    if (std.Io.net.IpAddress.parseLiteral(to)) |ip| {
        addr, port = core.sys.fromIpAddress(ip);
    } else |_| {
        const colon = std.mem.lastIndexOfScalar(u8, to, ':') orelse return std.debug.print("give ip:port or name:port\n", .{});
        name = to[0..colon];
        port = try std.fmt.parseInt(u16, to[colon + 1 ..], 10);
    }
    const c = try init.gpa.create(core.udp_out.Conn);
    defer init.gpa.destroy(c);
    c.* = core.udp_out.Conn.init(init.io, ob) orelse return std.debug.print("this server carries no UDP\n", .{});
    const f: core.proxy.Flow = .{ .io = init.io, .dialer = dialer };
    const t0 = std.Io.Clock.awake.now(init.io).toMilliseconds();
    c.open(&f) catch |err| return std.debug.print("does not open: {t}\n", .{err});
    defer c.deinit();
    defer c.close();
    // a stream with no answer would be read for ever: end it after a while
    const watchdog = try std.Thread.spawn(.{}, struct {
        fn run(io: std.Io, conn: *core.udp_out.Conn) void {
            io.sleep(.fromSeconds(8), .awake) catch {};
            conn.close();
        }
    }.run, .{ init.io, c });
    watchdog.detach();
    const query = [_]u8{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7 } ++ "example".* ++ [_]u8{3} ++ "com".* ++ [_]u8{ 0, 0, 1, 0, 1 };
    const payload: []const u8 = if (port == 53) &query else "ping through blackwall";
    const peer: core.udp_out.Peer = .{ .port = port, .addr = if (name) |n| .{ .domain = n } else if (core.ipstack.packet.isV4(&addr)) .{ .ip4 = addr[12..16].* } else .{ .ip6 = addr } };
    // the answer is read on a thread of its own, as the tunnel does: a
    // name may need an answer of its own first (TrustTunnel)
    const Answer = struct {
        mutex: std.Io.Mutex = .init,
        cond: std.Io.Condition = .init,
        got: ?[]u8 = null,
        buf: [2048]u8 = undefined,
        fn run(a: *@This(), io: std.Io, conn: *core.udp_out.Conn) void {
            const d = (conn.recv(8000) catch return) orelse return;
            const n = @min(d.payload.len, a.buf.len);
            @memcpy(a.buf[0..n], d.payload[0..n]);
            a.mutex.lockUncancelable(io);
            a.got = a.buf[0..n];
            a.cond.signal(io);
            a.mutex.unlock(io);
        }
    };
    var answer: Answer = .{};
    const reader = try std.Thread.spawn(.{}, Answer.run, .{ &answer, init.io, c });
    reader.detach();
    for (0..3) |_| {
        c.send(peer, payload) catch |err| return std.debug.print("send: {t}\n", .{err});
        answer.mutex.lockUncancelable(init.io);
        if (answer.got == null) answer.cond.waitTimeout(init.io, &answer.mutex, .{ .duration = .{ .raw = .fromMilliseconds(3000), .clock = .awake } }) catch {};
        const got = answer.got;
        answer.mutex.unlock(init.io);
        const p = got orelse continue;
        const ms = std.Io.Clock.awake.now(init.io).toMilliseconds() - t0;
        if (port == 53) {
            const ok = p.len > 12 and p[0] == 0x12 and p[1] == 0x34 and std.mem.readInt(u16, p[6..8], .big) > 0;
            std.debug.print("{s}: a DNS answer of {d} bytes in {d} ms\n", .{ if (ok) "ok" else "BAD", p.len, ms });
        } else std.debug.print("answer in {d} ms: {s}\n", .{ ms, p });
        return;
    }
    std.debug.print("no answer\n", .{});
}
