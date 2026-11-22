//! BLACKWALL as a home network's gateway (Linux: OpenWrt and its kin).
//!
//! The devices of the network are not applications of this machine, so
//! nothing here goes through a TUN device and our own TCP/IP stack. The
//! kernel sorts their traffic (router_nft.zig) and hands what the service
//! must carry to transparent sockets (TPROXY): a TCP connection arrives
//! accepted, with the device's address as its peer and the real
//! destination as its local address; a datagram arrives with both. The
//! flows then take the tunnel's ordinary path (`Tunnel.serveStream`,
//! `udpIn`), with the device in the place an application has on a
//! computer: its hardware address is its identity, found through the
//! kernel's neighbour table.
//!
//! Name lookups of the whole network are redirected to a resolver of our
//! own (`dnsLoop`), which answers with fake addresses for names the
//! service routes.
//!
//! Needs CAP_NET_ADMIN (transparent sockets, the rules, the routing rule)
//! and the nft and ip tools the system has anyway.

const std = @import("std");
const builtin = @import("builtin");
const core = @import("core");
const nft = @import("router_nft.zig");

const Io = std.Io;
const c = std.c;
const net = std.Io.net;
const tunnel = core.tunnel;
const proxy = core.proxy;
const packet = core.ipstack.packet;
const Endpoint = packet.Endpoint;

const log = std.log.scoped(.router);

const linux = builtin.os.tag == .linux;

const SOL_IP = 0;
const SOL_IPV6 = 41;
const IP_TRANSPARENT = 19;
const IP_RECVORIGDSTADDR = 20;
const IPV6_V6ONLY = 26;
const IPV6_RECVORIGDSTADDR = 74;
const IPV6_TRANSPARENT = 75;

pub const Options = struct {
    tproxy_port: u16 = 7893,
    dns_port: u16 = 5353,
    /// TCP flows carried at once; more are refused (each costs memory)
    max_flows: u32 = 2048,
};

pub const Router = struct {
    gpa: std.mem.Allocator,
    io: Io,
    opts: Options,
    t: ?*tunnel.Tunnel = null,
    devices: Devices,
    replies: Replies,
    tcp: [2]c.fd_t = .{ -1, -1 },
    udp: [2]c.fd_t = .{ -1, -1 },
    dns: c.fd_t = -1,
    threads: [5]?std.Thread = @splat(null),
    flows: std.atomic.Value(u32) = .init(0),
    refused: std.atomic.Value(u32) = .init(0),
    dns_inflight: std.atomic.Value(u32) = .init(0),
    stopping: std.atomic.Value(bool) = .init(false),

    pub fn create(gpa: std.mem.Allocator, io: Io, opts: Options) !*Router {
        const r = try gpa.create(Router);
        r.* = .{ .gpa = gpa, .io = io, .opts = opts, .devices = .{ .gpa = gpa, .io = io }, .replies = .{ .io = io } };
        return r;
    }

    /// What the tunnel needs to know its flows' devices and to answer them.
    pub fn lookup(r: *Router) tunnel.AppLookup {
        return .{ .ctx = &r.devices, .find = Devices.find };
    }

    pub fn sink(r: *Router) tunnel.UdpSink {
        return .{ .ctx = &r.replies, .send = Replies.send };
    }

    /// Open the sockets and start carrying for `t`.
    pub fn start(r: *Router, t: *tunnel.Tunnel) !void {
        if (comptime !linux) return error.Unsupported;
        r.t = t;
        errdefer r.closeAll();
        r.tcp[0] = try listener(false, false, r.opts.tproxy_port);
        r.tcp[1] = listener(true, false, r.opts.tproxy_port) catch -1;
        r.udp[0] = try listener(false, true, r.opts.tproxy_port);
        r.udp[1] = listener(true, true, r.opts.tproxy_port) catch -1;
        r.dns = try dnsSocket(r.opts.dns_port);
        r.threads[0] = try std.Thread.spawn(.{ .stack_size = core.sys.stackSize(64 * 1024) }, acceptLoop, .{ r, r.tcp[0] });
        if (r.tcp[1] >= 0) r.threads[1] = try std.Thread.spawn(.{ .stack_size = core.sys.stackSize(64 * 1024) }, acceptLoop, .{ r, r.tcp[1] });
        r.threads[2] = try std.Thread.spawn(.{ .stack_size = core.sys.stackSize(256 * 1024) }, udpLoop, .{ r, r.udp[0] });
        if (r.udp[1] >= 0) r.threads[3] = try std.Thread.spawn(.{ .stack_size = core.sys.stackSize(256 * 1024) }, udpLoop, .{ r, r.udp[1] });
        r.threads[4] = try std.Thread.spawn(.{ .stack_size = core.sys.stackSize(64 * 1024) }, dnsLoop, .{r});
    }

    /// Stop taking traffic. The tunnel ends the flows in progress.
    pub fn stop(r: *Router) void {
        r.stopping.store(true, .release);
        // a shutdown wakes the threads blocked in accept and recvmsg
        for (r.tcp ++ r.udp ++ [1]c.fd_t{r.dns}) |fd| if (fd >= 0) {
            _ = c.shutdown(fd, 2);
        };
        for (&r.threads) |*th| if (th.*) |x| {
            x.join();
            th.* = null;
        };
        r.closeAll();
        var waited: u32 = 0;
        while ((r.flows.load(.acquire) > 0 or r.dns_inflight.load(.acquire) > 0) and waited < 5000) : (waited += 5)
            r.io.sleep(.fromMilliseconds(5), .awake) catch break;
    }

    pub fn destroy(r: *Router) void {
        r.replies.deinit();
        r.devices.deinit();
        r.gpa.destroy(r);
    }

    fn closeAll(r: *Router) void {
        for (&r.tcp) |*fd| closeFd(fd);
        for (&r.udp) |*fd| closeFd(fd);
        closeFd(&r.dns);
    }

    fn acceptLoop(r: *Router, fd: c.fd_t) void {
        while (!r.stopping.load(.acquire)) {
            var peer: Sockaddr = undefined;
            var peer_len: c.socklen_t = @sizeOf(Sockaddr);
            const conn = c.accept4(fd, &peer.any, &peer_len, c.SOCK.CLOEXEC);
            if (conn < 0) {
                if (r.stopping.load(.acquire)) return;
                switch (c.errno(conn)) {
                    .INTR, .CONNABORTED => {},
                    // out of descriptors, say: wait instead of spinning on it
                    else => r.io.sleep(.fromMilliseconds(20), .awake) catch return,
                }
                continue;
            }
            var local: Sockaddr = undefined;
            var local_len: c.socklen_t = @sizeOf(Sockaddr);
            const src = endpointOf(&peer);
            const dst = if (c.getsockname(conn, &local.any, &local_len) == 0) endpointOf(&local) else null;
            if (src == null or dst == null or r.flows.load(.acquire) >= r.opts.max_flows) {
                if (r.refused.fetchAdd(1, .monotonic) % 256 == 0 and src != null and dst != null)
                    log.warn("{d} flows at once: new ones are refused", .{r.opts.max_flows});
                core.sys.resetOnClose(conn);
                _ = c.close(conn);
                continue;
            }
            _ = r.flows.fetchAdd(1, .acq_rel);
            const th = std.Thread.spawn(.{ .stack_size = core.sys.stackSize(proxy.dial_stack_size) }, serve, .{ r, conn, src.?, dst.? }) catch {
                _ = r.flows.fetchSub(1, .acq_rel);
                core.sys.resetOnClose(conn);
                _ = c.close(conn);
                continue;
            };
            th.detach();
        }
    }

    fn serve(r: *Router, fd: c.fd_t, src: Endpoint, dst: Endpoint) void {
        defer _ = r.flows.fetchSub(1, .acq_rel);
        defer _ = c.close(fd);
        const one: c_int = 1;
        _ = c.setsockopt(fd, c.IPPROTO.TCP, c.TCP.NODELAY, &one, @sizeOf(c_int));
        const stream: net.Stream = .{ .socket = .{ .handle = fd, .address = core.sys.toIpAddress(&src.addr, src.port) } };
        r.t.?.serveStream(stream, src, dst);
    }

    fn udpLoop(r: *Router, fd: c.fd_t) void {
        var buf: [65535]u8 = undefined;
        var control: [128]u8 align(@alignOf(usize)) = undefined;
        while (!r.stopping.load(.acquire)) {
            var from: Sockaddr = undefined;
            var iov = [1]c.iovec{.{ .base = &buf, .len = buf.len }};
            var msg: c.msghdr = std.mem.zeroes(c.msghdr);
            msg.name = &from.any;
            msg.namelen = @sizeOf(Sockaddr);
            msg.iov = &iov;
            msg.iovlen = 1;
            msg.control = &control;
            msg.controllen = control.len;
            const n = c.recvmsg(fd, &msg, 0);
            if (n < 0) {
                if (r.stopping.load(.acquire)) return;
                if (c.errno(n) != .INTR) r.io.sleep(.fromMilliseconds(20), .awake) catch return;
                continue;
            }
            // a shutdown socket reads as empty
            if (r.stopping.load(.acquire)) return;
            const src = endpointOf(&from) orelse continue;
            const dst = originalDst(control[0..@intCast(msg.controllen)]) orelse continue;
            r.t.?.udpIn(src, dst, buf[0..@intCast(n)]);
        }
    }

    fn dnsLoop(r: *Router) void {
        var buf: [1500]u8 = undefined;
        var out: [1500]u8 = undefined;
        while (!r.stopping.load(.acquire)) {
            var from: Sockaddr = undefined;
            var from_len: c.socklen_t = @sizeOf(Sockaddr);
            const n = c.recvfrom(r.dns, &buf, buf.len, 0, &from.any, &from_len);
            if (n < 0) {
                if (r.stopping.load(.acquire)) return;
                if (c.errno(n) != .INTR) r.io.sleep(.fromMilliseconds(20), .awake) catch return;
                continue;
            }
            if (r.stopping.load(.acquire)) return;
            if (n < 12) continue;
            const query = buf[0..@intCast(n)];
            const src = endpointOf(&from) orelse continue;
            switch (r.t.?.dnsVerdict(query, &out, src)) {
                .answered => |len| if (len > 0) {
                    _ = c.sendto(r.dns, &out, len, 0, &from.any, from_len);
                },
                .forward => {
                    if (r.dns_inflight.load(.acquire) >= 64) continue; // the device asks again
                    const job = r.gpa.create(DnsJob) catch continue;
                    job.* = .{ .r = r, .from = from, .from_len = from_len, .len = query.len };
                    @memcpy(job.query[0..query.len], query);
                    _ = r.dns_inflight.fetchAdd(1, .acq_rel);
                    const th = std.Thread.spawn(.{ .stack_size = core.sys.stackSize(64 * 1024) }, DnsJob.run, .{job}) catch {
                        _ = r.dns_inflight.fetchSub(1, .acq_rel);
                        r.gpa.destroy(job);
                        continue;
                    };
                    th.detach();
                },
            }
        }
    }

    const DnsJob = struct {
        r: *Router,
        from: Sockaddr,
        from_len: c.socklen_t,
        query: [1500]u8 = undefined,
        len: usize,

        fn run(j: *DnsJob) void {
            const r = j.r;
            defer _ = r.dns_inflight.fetchSub(1, .acq_rel);
            defer r.gpa.destroy(j);
            var out: [1500]u8 = undefined;
            const n = r.t.?.resolver.forward(j.query[0..j.len], &out) catch return;
            if (r.stopping.load(.acquire)) return;
            _ = c.sendto(r.dns, &out, n, 0, &j.from.any, j.from_len);
        }
    };
};

const Sockaddr = extern union {
    any: c.sockaddr,
    in: c.sockaddr.in,
    in6: c.sockaddr.in6,
};

fn endpointOf(sa: *const Sockaddr) ?Endpoint {
    return switch (sa.any.family) {
        c.AF.INET => .{ .addr = packet.v4(@bitCast(sa.in.addr)), .port = std.mem.bigToNative(u16, sa.in.port) },
        c.AF.INET6 => .{ .addr = sa.in6.addr, .port = std.mem.bigToNative(u16, sa.in6.port) },
        else => null,
    };
}

fn sockaddrOf(e: Endpoint, v6_socket: bool) struct { Sockaddr, c.socklen_t } {
    if (!v6_socket) return .{
        .{ .in = .{ .port = std.mem.nativeToBig(u16, e.port), .addr = @bitCast(e.addr[12..16].*) } },
        @sizeOf(c.sockaddr.in),
    };
    return .{
        .{ .in6 = .{ .port = std.mem.nativeToBig(u16, e.port), .flowinfo = 0, .addr = e.addr, .scope_id = 0 } },
        @sizeOf(c.sockaddr.in6),
    };
}

fn closeFd(fd: *c.fd_t) void {
    if (fd.* >= 0) _ = c.close(fd.*);
    fd.* = -1;
}

fn setOpt(fd: c.fd_t, level: i32, name: u32, value: c_int) bool {
    return c.setsockopt(fd, level, name, &value, @sizeOf(c_int)) == 0;
}

/// A transparent socket on the loopback: TPROXY delivers to it whatever
/// the packet's own destination was.
fn listener(v6: bool, udp: bool, port: u16) !c.fd_t {
    const kind: u32 = if (udp) c.SOCK.DGRAM else c.SOCK.STREAM;
    const fd = c.socket(if (v6) c.AF.INET6 else c.AF.INET, kind | c.SOCK.CLOEXEC, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer _ = c.close(fd);
    _ = setOpt(fd, c.SOL.SOCKET, c.SO.REUSEADDR, 1);
    if (v6) {
        _ = setOpt(fd, SOL_IPV6, IPV6_V6ONLY, 1);
        if (!setOpt(fd, SOL_IPV6, IPV6_TRANSPARENT, 1)) return error.NeedsAdministrator;
        if (udp and !setOpt(fd, SOL_IPV6, IPV6_RECVORIGDSTADDR, 1)) return error.SocketFailed;
    } else {
        if (!setOpt(fd, SOL_IP, IP_TRANSPARENT, 1)) return error.NeedsAdministrator;
        if (udp and !setOpt(fd, SOL_IP, IP_RECVORIGDSTADDR, 1)) return error.SocketFailed;
    }
    const loopback: Endpoint = .{ .addr = if (v6) @as(packet.Addr, @splat(0)) else packet.v4(.{ 127, 0, 0, 1 }), .port = port };
    var sa, const len = sockaddrOf(loopback, v6);
    if (v6) sa.in6.addr[15] = 1;
    if (c.bind(fd, &sa.any, len) != 0) return error.BindFailed;
    if (!udp and c.listen(fd, 512) != 0) return error.ListenFailed;
    return fd;
}

/// The network's resolver: every address of this machine, both families.
fn dnsSocket(port: u16) !c.fd_t {
    const fd = c.socket(c.AF.INET6, c.SOCK.DGRAM | c.SOCK.CLOEXEC, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer _ = c.close(fd);
    _ = setOpt(fd, c.SOL.SOCKET, c.SO.REUSEADDR, 1);
    _ = setOpt(fd, SOL_IPV6, IPV6_V6ONLY, 0);
    const sa, const len = sockaddrOf(.{ .addr = @splat(0), .port = port }, true);
    if (c.bind(fd, &sa.any, len) != 0) return error.BindFailed;
    return fd;
}

/// struct cmsghdr; its data follows, aligned as a long.
const Cmsg = extern struct { len: usize, level: c_int, kind: c_int };

/// Where a datagram taken by TPROXY was going (IP_ORIGDSTADDR).
fn originalDst(control: []align(@alignOf(usize)) const u8) ?Endpoint {
    var off: usize = 0;
    while (off + @sizeOf(Cmsg) <= control.len) {
        const h: *const Cmsg = @ptrCast(@alignCast(control[off..].ptr));
        if (h.len < @sizeOf(Cmsg) or off + h.len > control.len) return null;
        const data = control[off + @sizeOf(Cmsg) .. off + h.len];
        if (h.level == SOL_IP and h.kind == IP_RECVORIGDSTADDR and data.len >= @sizeOf(c.sockaddr.in)) {
            var sa: Sockaddr = undefined;
            @memcpy(std.mem.asBytes(&sa.in), data[0..@sizeOf(c.sockaddr.in)]);
            return endpointOf(&sa);
        }
        if (h.level == SOL_IPV6 and h.kind == IPV6_RECVORIGDSTADDR and data.len >= @sizeOf(c.sockaddr.in6)) {
            var sa: Sockaddr = undefined;
            @memcpy(std.mem.asBytes(&sa.in6), data[0..@sizeOf(c.sockaddr.in6)]);
            return endpointOf(&sa);
        }
        off += std.mem.alignForward(usize, h.len, @sizeOf(usize));
    }
    return null;
}

/// Answers to the devices' datagrams. A device must see them come from
/// the address it wrote to, so each is sent from a transparent socket
/// bound to that address; the sockets are kept for the next answers, the
/// one unused the longest giving way when all are taken.
const Replies = struct {
    io: Io,
    mutex: Io.Mutex = .init,
    slots: [256]Slot = @splat(.{}),
    clock: u64 = 0,

    const Slot = struct { fd: c.fd_t = -1, from: Endpoint = undefined, used: u64 = 0 };

    fn send(ctx: *anyopaque, from: Endpoint, to: Endpoint, payload: []const u8) void {
        if (comptime !linux) return;
        const x: *Replies = @ptrCast(@alignCast(ctx));
        const v6 = !packet.isV4(&from.addr);
        x.mutex.lockUncancelable(x.io);
        defer x.mutex.unlock(x.io);
        x.clock += 1;
        const slot = for (&x.slots) |*s| {
            if (s.fd >= 0 and s.from.port == from.port and std.mem.eql(u8, &s.from.addr, &from.addr)) break s;
        } else blk: {
            // a free one, else the one unused the longest
            var pick = &x.slots[0];
            for (&x.slots) |*s| {
                if (s.fd < 0) {
                    pick = s;
                    break;
                }
                if (s.used < pick.used) pick = s;
            }
            closeFd(&pick.fd);
            pick.fd = bound(from, v6) catch return;
            pick.from = from;
            break :blk pick;
        };
        slot.used = x.clock;
        const sa, const len = sockaddrOf(to, v6);
        _ = c.sendto(slot.fd, payload.ptr, payload.len, c.MSG.DONTWAIT, &sa.any, len);
    }

    fn bound(from: Endpoint, v6: bool) !c.fd_t {
        const fd = c.socket(if (v6) c.AF.INET6 else c.AF.INET, c.SOCK.DGRAM | c.SOCK.CLOEXEC, 0);
        if (fd < 0) return error.SocketFailed;
        errdefer _ = c.close(fd);
        _ = setOpt(fd, c.SOL.SOCKET, c.SO.REUSEADDR, 1);
        if (v6) {
            _ = setOpt(fd, SOL_IPV6, IPV6_V6ONLY, 1);
            if (!setOpt(fd, SOL_IPV6, IPV6_TRANSPARENT, 1)) return error.NeedsAdministrator;
        } else if (!setOpt(fd, SOL_IP, IP_TRANSPARENT, 1)) return error.NeedsAdministrator;
        const sa, const len = sockaddrOf(from, v6);
        if (c.bind(fd, &sa.any, len) != 0) return error.BindFailed;
        return fd;
    }

    fn deinit(x: *Replies) void {
        for (&x.slots) |*s| closeFd(&s.fd);
    }
};

/// Which device has an address: the kernel's neighbour table (ARP and
/// IPv6 neighbour discovery), read over netlink when an address is not
/// known yet, and no more often than every two seconds.
pub const Devices = struct {
    gpa: std.mem.Allocator,
    io: Io,
    mutex: Io.Mutex = .init,
    map: std.AutoHashMapUnmanaged(packet.Addr, nft.Mac) = .empty,
    read_ms: i64 = 0,

    fn deinit(d: *Devices) void {
        d.map.deinit(d.gpa);
    }

    /// `tunnel.AppLookup.find`: the identity of the device at `local`.
    fn find(ctx: *anyopaque, _: bool, local: Endpoint, _: Endpoint, buf: []u8) ?[]u8 {
        const d: *Devices = @ptrCast(@alignCast(ctx));
        const mac = d.of(local.addr) orelse return null;
        if (buf.len < 17) return null;
        return @constCast(nft.formatMac(mac, buf[0..17]));
    }

    pub fn of(d: *Devices, addr: packet.Addr) ?nft.Mac {
        d.mutex.lockUncancelable(d.io);
        defer d.mutex.unlock(d.io);
        if (d.map.get(addr)) |m| return m;
        const now = nowMs();
        if (now - d.read_ms < 2000) return null;
        d.read_ms = now;
        d.refresh() catch |err| log.warn("neighbour table: {t}", .{err});
        return d.map.get(addr);
    }

    /// Every device seen so far, for the list the owner picks from.
    pub fn each(d: *Devices, ctx: anytype, comptime f: fn (@TypeOf(ctx), packet.Addr, nft.Mac) void) void {
        d.mutex.lockUncancelable(d.io);
        defer d.mutex.unlock(d.io);
        d.refresh() catch {};
        var it = d.map.iterator();
        while (it.next()) |e| f(ctx, e.key_ptr.*, e.value_ptr.*);
    }

    fn refresh(d: *Devices) !void {
        if (comptime !linux) return;
        const fd = c.socket(16, c.SOCK.RAW | c.SOCK.CLOEXEC, 0); // AF_NETLINK, NETLINK_ROUTE
        if (fd < 0) return error.SocketFailed;
        defer _ = c.close(fd);
        // RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, every family
        var req: extern struct { h: NlHdr, nd: NdMsg } = .{
            .h = .{ .len = @sizeOf(NlHdr) + @sizeOf(NdMsg), .kind = 30, .flags = 0x1 | 0x300, .seq = 1, .pid = 0 },
            .nd = std.mem.zeroes(NdMsg),
        };
        if (c.send(fd, std.mem.asBytes(&req), @sizeOf(@TypeOf(req)), 0) < 0) return error.SendFailed;
        var fresh: std.AutoHashMapUnmanaged(packet.Addr, nft.Mac) = .empty;
        errdefer fresh.deinit(d.gpa);
        var buf: [16 * 1024]u8 align(4) = undefined;
        if (!core.sys.waitFd(fd, false, 1000)) return error.Timeout;
        outer: while (true) {
            const n = c.recv(fd, &buf, buf.len, 0);
            if (n <= 0) return error.RecvFailed;
            if (try parseNeighbours(d.gpa, buf[0..@intCast(n)], &fresh)) break :outer;
            if (!core.sys.waitFd(fd, false, 1000)) return error.Timeout;
        }
        d.map.deinit(d.gpa);
        d.map = fresh;
    }
};

const NlHdr = extern struct { len: u32, kind: u16, flags: u16, seq: u32, pid: u32 };
const NdMsg = extern struct { family: u8, pad1: u8, pad2: u16, ifindex: i32, state: u16, flags: u8, kind: u8 };

/// One datagram of a neighbour dump into `into`; true when it was the last.
fn parseNeighbours(gpa: std.mem.Allocator, data: []align(4) const u8, into: *std.AutoHashMapUnmanaged(packet.Addr, nft.Mac)) !bool {
    var off: usize = 0;
    while (off + @sizeOf(NlHdr) <= data.len) {
        const h: *const NlHdr = @ptrCast(@alignCast(data[off..].ptr));
        if (h.len < @sizeOf(NlHdr) or off + h.len > data.len) return error.BadMessage;
        defer off += std.mem.alignForward(usize, h.len, 4);
        switch (h.kind) {
            3 => return true, // NLMSG_DONE
            2 => return error.Refused, // NLMSG_ERROR
            28 => {}, // RTM_NEWNEIGH
            else => continue,
        }
        const body = data[off + @sizeOf(NlHdr) .. off + h.len];
        if (body.len < @sizeOf(NdMsg)) continue;
        const nd: *const NdMsg = @ptrCast(@alignCast(body.ptr));
        var addr: ?packet.Addr = null;
        var mac: ?nft.Mac = null;
        var a: usize = @sizeOf(NdMsg);
        while (a + 4 <= body.len) {
            const alen = std.mem.readInt(u16, body[a..][0..2], builtin.cpu.arch.endian());
            const kind = std.mem.readInt(u16, body[a + 2 ..][0..2], builtin.cpu.arch.endian());
            if (alen < 4 or a + alen > body.len) break;
            const value = body[a + 4 .. a + alen];
            if (kind == 1) { // NDA_DST
                if (nd.family == c.AF.INET and value.len == 4) addr = packet.v4(value[0..4].*);
                if (nd.family == c.AF.INET6 and value.len == 16) addr = value[0..16].*;
            } else if (kind == 2 and value.len == 6) mac = value[0..6].*; // NDA_LLADDR
            a += std.mem.alignForward(usize, alen, 4);
        }
        if (addr != null and mac != null and !std.mem.allEqual(u8, &mac.?, 0)) try into.put(gpa, addr.?, mac.?);
    }
    return false;
}

fn nowMs() i64 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(c.CLOCK.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

// ------------------------------------------------------------ the system's side

/// Put `script` (router_nft.zig) into the kernel.
pub fn applyRules(io: Io, script: []const u8) !void {
    if (comptime !linux) return error.Unsupported;
    const exe = for ([_][]const u8{ "/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft" }) |p| {
        std.Io.Dir.cwd().access(io, p, .{}) catch continue;
        break p;
    } else return error.NftMissing;
    var pipe: [2]c.fd_t = undefined;
    // close-on-exec: nft must not inherit the write end, or it never sees
    // the end of its input (its stdin is a dup, which drops the flag)
    if (c.pipe2(&pipe, .{ .CLOEXEC = true }) != 0) return error.PipeFailed;
    var child = std.process.spawn(io, .{
        .argv = &.{ exe, "-f", "-" },
        .stdin = .{ .file = .{ .handle = pipe[0], .flags = .{ .nonblocking = false } } },
        .stdout = .ignore,
        .stderr = .inherit,
    }) catch |err| {
        _ = c.close(pipe[0]);
        _ = c.close(pipe[1]);
        return err;
    };
    _ = c.close(pipe[0]);
    var off: usize = 0;
    while (off < script.len) {
        const n = c.write(pipe[1], script[off..].ptr, script.len - off);
        if (n <= 0) break;
        off += @intCast(n);
    }
    _ = c.close(pipe[1]);
    const term = try child.wait(io);
    if (term != .exited or term.exited != 0) return error.NftFailed;
}

/// The routing rule that brings what TPROXY marked to the loopback, where
/// our sockets are; `on` false takes it away. Done with the system's `ip`.
pub fn routing(io: Io, on: bool) void {
    if (comptime !linux) return;
    var mark_buf: [16]u8 = undefined;
    var table_buf: [16]u8 = undefined;
    const mark = std.fmt.bufPrint(&mark_buf, "0x{x}", .{nft.mark}) catch return;
    const table = std.fmt.bufPrint(&table_buf, "{d}", .{nft.route_table}) catch return;
    for ([_][]const u8{ "-4", "-6" }) |family| {
        // taken away first, so a second start does not stack the rule
        run(io, &.{ "ip", family, "rule", "del", "fwmark", mark, "lookup", table });
        run(io, &.{ "ip", family, "route", "flush", "table", table });
        if (!on) continue;
        run(io, &.{ "ip", family, "rule", "add", "fwmark", mark, "lookup", table });
        run(io, &.{ "ip", family, "route", "add", "local", "default", "dev", "lo", "table", table });
    }
}

fn run(io: Io, argv: []const []const u8) void {
    var child = std.process.spawn(io, .{ .argv = argv, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore }) catch return;
    _ = child.wait(io) catch {};
}

test "a neighbour dump: addresses of both families with their devices, the end" {
    const gpa = std.testing.allocator;
    var map: std.AutoHashMapUnmanaged(packet.Addr, nft.Mac) = .empty;
    defer map.deinit(gpa);
    var buf: [256]u8 align(4) = @splat(0);
    var n: usize = 0;
    const endian = builtin.cpu.arch.endian();
    const Put = struct {
        fn neigh(b: []u8, at: *usize, family: u8, ip: []const u8, mac: ?nft.Mac, e: std.builtin.Endian) void {
            const start = at.*;
            const dst_len = 4 + ip.len;
            const total = @sizeOf(NlHdr) + @sizeOf(NdMsg) + std.mem.alignForward(usize, dst_len, 4) + if (mac != null) @as(usize, 12) else 0;
            std.mem.writeInt(u32, b[start..][0..4], @intCast(total), e);
            std.mem.writeInt(u16, b[start + 4 ..][0..2], 28, e);
            var o = start + @sizeOf(NlHdr);
            b[o] = family;
            o += @sizeOf(NdMsg);
            std.mem.writeInt(u16, b[o..][0..2], @intCast(dst_len), e);
            std.mem.writeInt(u16, b[o + 2 ..][0..2], 1, e);
            @memcpy(b[o + 4 ..][0..ip.len], ip);
            o += std.mem.alignForward(usize, dst_len, 4);
            if (mac) |m| {
                std.mem.writeInt(u16, b[o..][0..2], 10, e);
                std.mem.writeInt(u16, b[o + 2 ..][0..2], 2, e);
                @memcpy(b[o + 4 ..][0..6], &m);
            }
            at.* = start + total;
        }
    };
    Put.neigh(&buf, &n, c.AF.INET, &.{ 192, 168, 1, 7 }, .{ 0xaa, 0xbb, 0xcc, 0, 0, 7 }, endian);
    // no hardware address yet: not a device we can name
    Put.neigh(&buf, &n, c.AF.INET, &.{ 192, 168, 1, 9 }, null, endian);
    const six = [16]u8{ 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7 };
    Put.neigh(&buf, &n, c.AF.INET6, &six, .{ 0xaa, 0xbb, 0xcc, 0, 0, 7 }, endian);
    try std.testing.expect(!try parseNeighbours(gpa, buf[0..n], &map));
    try std.testing.expectEqual(2, map.count());
    try std.testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb, 0xcc, 0, 0, 7 }, &map.get(packet.v4(.{ 192, 168, 1, 7 })).?);
    try std.testing.expect(map.get(six) != null);
    // NLMSG_DONE
    var done: [16]u8 align(4) = @splat(0);
    std.mem.writeInt(u32, done[0..4], 16, endian);
    std.mem.writeInt(u16, done[4..6], 3, endian);
    try std.testing.expect(try parseNeighbours(gpa, &done, &map));
}

test "where a datagram was going, from the control message" {
    var control: [64]u8 align(@alignOf(usize)) = @splat(0);
    const h: *Cmsg = @ptrCast(&control);
    h.* = .{ .len = @sizeOf(Cmsg) + @sizeOf(c.sockaddr.in), .level = SOL_IP, .kind = IP_RECVORIGDSTADDR };
    const sa: c.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, 443), .addr = @bitCast([4]u8{ 198, 18, 0, 9 }) };
    @memcpy(control[@sizeOf(Cmsg)..][0..@sizeOf(c.sockaddr.in)], std.mem.asBytes(&sa));
    const dst = originalDst(control[0 .. @sizeOf(Cmsg) + @sizeOf(c.sockaddr.in)]).?;
    try std.testing.expectEqual(@as(u16, 443), dst.port);
    try std.testing.expectEqualSlices(u8, &packet.v4(.{ 198, 18, 0, 9 }), &dst.addr);
    try std.testing.expect(originalDst(control[0..8]) == null);
}

test {
    _ = nft;
}
