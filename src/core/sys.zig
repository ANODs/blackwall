//! Socket calls std.Io does not offer: binding a socket to one interface
//! (so the service's own traffic never loops back into its TUN), connect
//! with a timeout, and UDP request/response with a timeout.
//!
//! Sockets made here are plain file descriptors; a TCP one is wrapped into
//! `std.Io.net.Stream` and used with the normal readers and writers. On
//! Windows they are AFD handles of the kind std.Io.net opens (afd.zig).

const std = @import("std");
const builtin = @import("builtin");
const c = std.c;
const net = std.Io.net;
const packet = @import("ipstack/packet.zig");
const afd = @import("afd.zig");
const windows = builtin.os.tag == .windows;

pub const Addr = packet.Addr;

/// POSIX calls (pipes, socket pairs, peer credentials). The sockets below
/// work everywhere; on Windows through afd.zig.
pub const supported = !windows;

/// How outbound sockets leave the machine.
pub const Bind = union(enum) {
    /// normal routing
    none,
    /// macOS: IP_BOUND_IF / IPV6_BOUND_IF with this interface index;
    /// Windows: IP_UNICAST_IF / IPV6_UNICAST_IF
    index: u32,
    /// Linux: SO_BINDTODEVICE with this interface name (needs CAP_NET_RAW)
    name: [16:0]u8,

    pub fn interface(name: []const u8) Bind {
        // Windows names interfaces by index only (the service has it)
        if (comptime windows) return .none;
        if (builtin.os.tag == .linux) {
            var n: [16:0]u8 = @splat(0);
            @memcpy(n[0..@min(name.len, 15)], name[0..@min(name.len, 15)]);
            return .{ .name = n };
        }
        var z: [32:0]u8 = @splat(0);
        @memcpy(z[0..@min(name.len, 31)], name[0..@min(name.len, 31)]);
        const idx = c.if_nametoindex(&z);
        return if (idx > 0) .{ .index = @intCast(idx) } else .none;
    }
};

pub const Error = error{
    SocketFailed,
    BindFailed,
    ConnectionRefused,
    NetworkUnreachable,
    HostUnreachable,
    Timeout,
    ConnectFailed,
    SendFailed,
    RecvFailed,
};

const Sockaddr = extern union {
    in: c.sockaddr.in,
    in6: c.sockaddr.in6,
    any: c.sockaddr,
};

fn sockaddr(addr: *const Addr, port: u16) struct { Sockaddr, c.socklen_t, u32 } {
    if (packet.isV4(addr)) {
        return .{
            .{ .in = .{ .port = std.mem.nativeToBig(u16, port), .addr = @bitCast(addr[12..16].*) } },
            @sizeOf(c.sockaddr.in),
            c.AF.INET,
        };
    }
    return .{
        .{ .in6 = .{ .port = std.mem.nativeToBig(u16, port), .flowinfo = 0, .addr = addr.*, .scope_id = 0 } },
        @sizeOf(c.sockaddr.in6),
        c.AF.INET6,
    };
}

pub fn closeFd(fd: c.fd_t) void {
    if (comptime windows) return afd.close(fd);
    _ = c.close(fd);
}

fn applyBind(fd: c.fd_t, family: u32, bind: Bind) Error!void {
    if (comptime !supported) return error.BindFailed;
    switch (bind) {
        .none => {},
        .index => |idx| {
            if (builtin.os.tag.isDarwin()) {
                const v: u32 = idx;
                const rc = if (family == c.AF.INET)
                    c.setsockopt(fd, c.IPPROTO.IP, c.IP.BOUND_IF, &v, @sizeOf(u32))
                else
                    c.setsockopt(fd, c.IPPROTO.IPV6, c.IPV6.BOUND_IF, &v, @sizeOf(u32));
                if (rc != 0) return error.BindFailed;
            }
        },
        .name => |n| {
            if (builtin.os.tag == .linux) {
                const len: c.socklen_t = @intCast(std.mem.indexOfScalar(u8, &n, 0) orelse n.len);
                if (c.setsockopt(fd, c.SOL.SOCKET, c.SO.BINDTODEVICE, &n, len) != 0) return error.BindFailed;
            }
        },
    }
}

fn setNonblocking(fd: c.fd_t, on: bool) void {
    if (comptime !supported) return;
    const flags = c.fcntl(fd, c.F.GETFL);
    if (flags < 0) return;
    const nb: c_int = @bitCast(@as(u32, @bitCast(c.O{ .NONBLOCK = true })));
    _ = c.fcntl(fd, c.F.SETFL, if (on) flags | nb else flags & ~nb);
}

/// The stack size to ask for a thread whose own frames need `want` bytes.
///
/// glibc carves a thread's static TLS block (and its own bookkeeping) out
/// of the very mapping it is given as the stack, and refuses to create the
/// thread (EINVAL) when the size asked for does not hold both. So there
/// what glibc itself needs is added on top; everywhere else `want` is what
/// gets asked for. Only pages that are touched cost memory.
pub fn stackSize(want: usize) usize {
    if (comptime !(builtin.os.tag == .linux and builtin.abi.isGnu() and builtin.link_libc)) return want;
    const S = struct {
        var extra: std.atomic.Value(usize) = .init(0);
    };
    var e = S.extra.load(.monotonic);
    if (e == 0) {
        // glibc tells how much it needs, through a symbol made for runtimes
        // that size their own stacks (it is not in the headers)
        const Min = *const fn (?*const anyopaque) callconv(.c) usize;
        e = if (c.dlsym(null, "__pthread_get_minstack")) |f| @as(Min, @ptrCast(@alignCast(f)))(null) else 0;
        // unknown, or implausible: a margin that covers any TLS seen in practice
        if (e < 16 * 1024 or e > 16 * 1024 * 1024) e = 256 * 1024;
        S.extra.store(e, .monotonic);
    }
    return want + e;
}

/// The stack every thread keeps for the handler that prints a crash's
/// trace (`std.Options.signal_stack_size`). std reserves 256 KiB in every
/// thread's TLS; a service with two threads per connection then needs
/// half a megabyte of address space per connection for it alone, which a
/// 32-bit router runs out of. Nothing of it is touched until a crash.
pub const signal_stack_size = 32 * 1024;

/// Give the system back the pages of this thread's stack below the
/// caller's frame. A TLS handshake with its post-quantum key goes about
/// 175 KiB deep, and a flow's thread then carries data for minutes or
/// hours a few tens of KiB deep: without this, every connection through
/// the VPN keeps those pages (about 190 KiB a connection instead of 75 on
/// a router, measured with REALITY and Vision). The next deep call gets
/// fresh zeroed pages. Linux and Android only (glibc, musl and bionic all
/// tell a thread's stack); elsewhere it does nothing.
pub noinline fn releaseStack() void {
    if (comptime !(builtin.os.tag == .linux and builtin.link_libc)) return;
    const low, _ = stackBounds() orelse return;
    const page = std.heap.pageSize();
    // what this call and the madvise below still use, with room to spare
    const keep = 16 * 1024;
    const here = spHere();
    if (here < low + keep + page) return;
    const start = std.mem.alignForward(usize, low, page);
    const end = std.mem.alignBackward(usize, here - keep, page);
    if (end <= start) return;
    _ = c.madvise(@ptrFromInt(start), end - start, c.MADV.DONTNEED);
}

extern "c" fn pthread_getattr_np(thread: c.pthread_t, attr: *anyopaque) c_int;
extern "c" fn pthread_attr_getstack(attr: *const anyopaque, addr: *?*anyopaque, size: *usize) c_int;
extern "c" fn pthread_attr_destroy(attr: *anyopaque) c_int;

/// The lowest address of this thread's stack and its size, as its libc
/// keeps them (the guard page below is not part of it).
fn stackBounds() ?struct { usize, usize } {
    // larger than pthread_attr_t of any libc here (64 bytes at most)
    var attr: [128]u8 align(16) = undefined;
    if (pthread_getattr_np(c.pthread_self(), &attr) != 0) return null;
    defer _ = pthread_attr_destroy(&attr);
    var addr: ?*anyopaque = null;
    var size: usize = 0;
    if (pthread_attr_getstack(&attr, &addr, &size) != 0) return null;
    const low = @intFromPtr(addr orelse return null);
    // the caller's frame must be inside, or the numbers are not to be trusted
    const here = spHere();
    if (here <= low or here >= low + size) return null;
    return .{ low, size };
}

/// An address in the caller's stack frame, near its bottom (a local of a
/// function that is never inlined; @frameAddress may say 0 in a release
/// build without frame pointers).
noinline fn spHere() usize {
    var marker: u8 = 0;
    std.mem.doNotOptimizeAway(&marker);
    return @intFromPtr(&marker);
}

/// A 64-bit value shared between threads: byte counters, times in
/// milliseconds. On 64-bit targets it is `std.atomic.Value`. 32-bit ones
/// (the arm and mips of home routers) have no 64-bit atomic operations in
/// Zig, so there it is `Locked64`: the same layout and methods.
pub fn Atomic64(comptime T: type) type {
    comptime std.debug.assert(@bitSizeOf(T) == 64);
    return if (@bitSizeOf(usize) >= 64) std.atomic.Value(T) else Locked64(T);
}

/// A 64-bit value guarded by one of a few spin locks chosen by its
/// address (as libatomic does it), so the value itself stays one field and
/// costs no more memory than `std.atomic.Value`. Each operation holds the
/// lock for a few instructions; a thread that finds it taken for long yields.
pub fn Locked64(comptime T: type) type {
    return extern struct {
        raw: T,

        const Self = @This();
        const Order = std.builtin.AtomicOrder;

        pub fn init(value: T) Self {
            return .{ .raw = value };
        }

        pub fn load(a: *const Self, comptime _: Order) T {
            const l = lock64(a);
            defer unlock64(l);
            return a.raw;
        }

        pub fn store(a: *Self, value: T, comptime _: Order) void {
            const l = lock64(a);
            defer unlock64(l);
            a.raw = value;
        }

        pub fn swap(a: *Self, value: T, comptime _: Order) T {
            const l = lock64(a);
            defer unlock64(l);
            const old = a.raw;
            a.raw = value;
            return old;
        }

        pub fn cmpxchgStrong(a: *Self, expected: T, new: T, comptime _: Order, comptime _: Order) ?T {
            const l = lock64(a);
            defer unlock64(l);
            if (a.raw != expected) return a.raw;
            a.raw = new;
            return null;
        }

        pub fn cmpxchgWeak(a: *Self, expected: T, new: T, comptime s: Order, comptime f: Order) ?T {
            return a.cmpxchgStrong(expected, new, s, f);
        }

        pub fn fetchAdd(a: *Self, operand: T, comptime _: Order) T {
            const l = lock64(a);
            defer unlock64(l);
            const old = a.raw;
            a.raw = old +% operand;
            return old;
        }

        pub fn fetchSub(a: *Self, operand: T, comptime _: Order) T {
            const l = lock64(a);
            defer unlock64(l);
            const old = a.raw;
            a.raw = old -% operand;
            return old;
        }

        pub fn fetchMax(a: *Self, operand: T, comptime _: Order) T {
            const l = lock64(a);
            defer unlock64(l);
            const old = a.raw;
            a.raw = @max(old, operand);
            return old;
        }
    };
}

var locks64: [32]std.atomic.Value(u32) = @splat(.init(0));

fn lock64(p: *const anyopaque) *std.atomic.Value(u32) {
    const l = &locks64[(@intFromPtr(p) >> 3) % locks64.len];
    var spins: u32 = 0;
    while (l.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
        spins += 1;
        // the holder may have been preempted (one core): let it run
        if (spins < 100) std.atomic.spinLoopHint() else std.Thread.yield() catch {};
    }
    return l;
}

fn unlock64(l: *std.atomic.Value(u32)) void {
    l.store(0, .release);
}

/// Make closing `fd` send a reset instead of a clean end (SO_LINGER with
/// no time): how a connection that could not be served is refused once the
/// kernel has accepted it.
pub fn resetOnClose(fd: anytype) void {
    if (comptime windows) return;
    const Linger = extern struct { onoff: c_int, linger: c_int };
    const l: Linger = .{ .onoff = 1, .linger = 0 };
    _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.LINGER, &l, @sizeOf(Linger));
}

/// Wait until `fd` is readable (or writable); false on timeout.
pub fn waitFd(fd: c.fd_t, for_write: bool, ms: i32) bool {
    if (comptime windows) return afd.wait(fd, for_write, ms);
    var fds = [1]c.pollfd{.{ .fd = fd, .events = if (for_write) c.POLL.OUT else c.POLL.IN, .revents = 0 }};
    while (true) {
        const rc = c.poll(&fds, 1, ms);
        if (rc < 0 and c.errno(rc) == .INTR) continue;
        return rc > 0;
    }
}

const ttl_opt: struct { v4: u32, v6: u32 } = switch (builtin.os.tag) {
    .linux => .{ .v4 = 2, .v6 = 16 }, // IP_TTL, IPV6_UNICAST_HOPS
    else => .{ .v4 = 4, .v6 = 4 }, // macOS and Windows
};

/// The time to live (hop limit) of what a socket sends; null if unknown.
pub fn ttl(fd: c.fd_t, v6: bool) ?u32 {
    var v: u32 = 0;
    const level: i32 = if (v6) 41 else 0;
    const name = if (v6) ttl_opt.v6 else ttl_opt.v4;
    if (comptime windows) {
        afd.intOption(fd, level, name, &v, true) catch return null;
        return v;
    }
    var len: c.socklen_t = @sizeOf(u32);
    if (c.getsockopt(fd, level, name, &v, &len) != 0) return null;
    return v;
}

pub fn setTtl(fd: c.fd_t, v6: bool, value: u32) bool {
    var v = value;
    const level: i32 = if (v6) 41 else 0;
    const name = if (v6) ttl_opt.v6 else ttl_opt.v4;
    if (comptime windows) {
        afd.intOption(fd, level, name, &v, false) catch return false;
        return true;
    }
    return c.setsockopt(fd, level, name, &v, @sizeOf(u32)) == 0;
}

/// A readable TCP socket: data waits (true), or it ended or was reset
/// (false). Nothing is read.
pub fn hasData(fd: c.fd_t) bool {
    if (comptime windows) return afd.peekData(fd);
    var one: [1]u8 = undefined;
    while (true) {
        const n = c.recv(fd, &one, 1, c.MSG.PEEK);
        if (n < 0 and c.errno(n) == .INTR) continue;
        return n > 0;
    }
}

/// Two connected stream sockets of this process: a Unix socket pair, or on
/// Windows, which may have no AF_UNIX at all, a TCP connection over the
/// loopback. Null when they could not be made.
pub fn socketPair(io: std.Io) ?[2]c.fd_t {
    if (comptime windows) {
        const here: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        var server = here.listen(io, .{}) catch return null;
        defer server.deinit(io);
        const mine = afd.connectTcp(server.socket.address, 0, 2000) catch return null;
        const theirs = server.accept(io) catch {
            mine.close(io);
            return null;
        };
        return .{ theirs.socket.handle, mine.socket.handle };
    }
    var fds: [2]c.fd_t = undefined;
    if (c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &fds) != 0) return null;
    if (builtin.os.tag.isDarwin()) {
        const one: c_int = 1;
        for (fds) |fd| _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.NOSIGPIPE, &one, @sizeOf(c_int));
    }
    return fds;
}

/// Some bytes from a connected socket: 0 at its end, null on an error.
pub fn recvSome(fd: c.fd_t, buf: []u8) ?usize {
    if (comptime windows) return afd.recv(fd, buf) catch null;
    while (true) {
        const n = c.read(fd, buf.ptr, buf.len);
        if (n < 0) {
            if (c.errno(n) == .INTR) continue;
            return null;
        }
        return @intCast(n);
    }
}

/// Reads a socket like `net.Stream.Reader`, except that a read gives up
/// once `deadline_ms` (awake clock; 0 = never) has passed. A server that
/// accepts a connection and then says nothing would otherwise hold its
/// flow, and the flow's socket, forever.
pub const SockReader = struct {
    fd: c.fd_t,
    io: std.Io,
    deadline_ms: i64 = 0,
    timed_out: bool = false,
    /// Windows: the NTSTATUS a failed read ended with, for the log
    os_status: u32 = 0,
    interface: std.Io.Reader,

    pub fn init(fd: c.fd_t, io: std.Io, buffer: []u8) SockReader {
        return .{ .fd = fd, .io = io, .interface = .{ .vtable = &.{ .stream = stream }, .buffer = buffer, .seek = 0, .end = 0 } };
    }

    /// The peer has `ms` from now for everything read until `noDeadline`.
    pub fn setDeadline(r: *SockReader, ms: i64) void {
        r.deadline_ms = std.Io.Clock.awake.now(r.io).toMilliseconds() + ms;
    }

    pub fn noDeadline(r: *SockReader) void {
        r.deadline_ms = 0;
    }

    fn stream(io_r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const r: *SockReader = @alignCast(@fieldParentPtr("interface", io_r));
        const dest = limit.slice(try w.writableSliceGreedy(1));
        while (true) {
            if (r.deadline_ms != 0) {
                const left = r.deadline_ms - std.Io.Clock.awake.now(r.io).toMilliseconds();
                if (left <= 0 or !waitFd(r.fd, false, @intCast(@min(left, std.math.maxInt(i32))))) {
                    r.timed_out = true;
                    return error.ReadFailed;
                }
            }
            if (comptime windows) {
                const n = afd.recv(r.fd, dest) catch {
                    r.os_status = afd.last_status;
                    return error.ReadFailed;
                };
                if (n == 0) return error.EndOfStream;
                w.advance(n);
                return n;
            }
            const n = c.recv(r.fd, dest.ptr, dest.len, 0);
            if (n < 0) {
                if (c.errno(n) == .INTR) continue;
                return error.ReadFailed;
            }
            if (n == 0) return error.EndOfStream;
            w.advance(@intCast(n));
            return @intCast(n);
        }
    }
};

extern "c" fn getpeereid(fd: c.fd_t, uid: *c.uid_t, gid: *c.gid_t) c_int;

/// User id of the process at the other end of a Unix socket.
pub fn peerUid(fd: c.fd_t) ?u32 {
    if (comptime !supported) return null;
    if (builtin.os.tag == .linux) {
        const ucred = extern struct { pid: i32, uid: u32, gid: u32 };
        var cred: ucred = undefined;
        var len: c.socklen_t = @sizeOf(ucred);
        if (c.getsockopt(fd, c.SOL.SOCKET, c.SO.PEERCRED, &cred, &len) != 0) return null;
        return cred.uid;
    }
    var uid: c.uid_t = undefined;
    var gid: c.gid_t = undefined;
    if (getpeereid(fd, &uid, &gid) != 0) return null;
    return uid;
}

/// TCP connection to `addr` leaving through `bind`, within `timeout_ms`.
pub fn connectTcp(addr: *const Addr, port: u16, bind: Bind, timeout_ms: i32) Error!net.Stream {
    if (comptime windows) {
        const index: u32 = switch (bind) {
            .index => |i| i,
            else => 0,
        };
        return afd.connectTcp(toIpAddress(addr, port), index, @intCast(@max(timeout_ms, 1))) catch |err| switch (err) {
            error.RecvFailed => error.ConnectFailed,
            else => |e| e,
        };
    }
    const sa, const len, const family = sockaddr(addr, port);
    const fd = c.socket(family, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer closeFd(fd);
    try applyBind(fd, family, bind);
    if (builtin.os.tag.isDarwin()) {
        const one: c_int = 1;
        _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.NOSIGPIPE, &one, @sizeOf(c_int));
    }
    setNonblocking(fd, true);
    if (c.connect(fd, &sa.any, len) != 0) {
        switch (c.errno(@as(c_int, -1))) {
            .INPROGRESS, .INTR => {},
            else => |e| return mapConnectErrno(e),
        }
        if (!waitFd(fd, true, timeout_ms)) return error.Timeout;
        var err: c_int = 0;
        var elen: c.socklen_t = @sizeOf(c_int);
        if (c.getsockopt(fd, c.SOL.SOCKET, c.SO.ERROR, &err, &elen) != 0) return error.ConnectFailed;
        if (err != 0) return mapConnectErrno(@fromBackingInt(@intCast(err)));
    }
    setNonblocking(fd, false);
    const one: c_int = 1;
    _ = c.setsockopt(fd, c.IPPROTO.TCP, c.TCP.NODELAY, &one, @sizeOf(c_int));
    return .{ .socket = .{ .handle = fd, .address = toIpAddress(addr, port) } };
}

fn mapConnectErrno(e: c.E) Error {
    return switch (e) {
        .CONNREFUSED => error.ConnectionRefused,
        .NETUNREACH, .NETDOWN => error.NetworkUnreachable,
        .HOSTUNREACH, .HOSTDOWN => error.HostUnreachable,
        .TIMEDOUT => error.Timeout,
        else => error.ConnectFailed,
    };
}

pub fn toIpAddress(addr: *const Addr, port: u16) net.IpAddress {
    if (packet.isV4(addr)) return .{ .ip4 = .{ .bytes = addr[12..16].*, .port = port } };
    return .{ .ip6 = .{ .bytes = addr.*, .port = port } };
}

pub fn fromIpAddress(a: net.IpAddress) struct { Addr, u16 } {
    return switch (a) {
        .ip4 => |v| .{ packet.v4(v.bytes), v.port },
        .ip6 => |v| .{ v.bytes, v.port },
    };
}

/// One UDP socket aimed at a single peer.
pub const Udp = if (windows) WinUdp else PosixUdp;

/// Windows: a socket of afd.zig, sent and received through std.Io.net.
const WinUdp = struct {
    io: std.Io,
    sock: net.Socket,
    peer: net.IpAddress,

    pub fn open(io: std.Io, peer: *const Addr, port: u16, bind: Bind) Error!WinUdp {
        const to = toIpAddress(peer, port);
        const index: u32 = switch (bind) {
            .index => |i| i,
            else => 0,
        };
        const sock = afd.openUdp(to, index) catch |err| return switch (err) {
            error.BindFailed => error.BindFailed,
            else => error.SocketFailed,
        };
        return .{ .io = io, .sock = sock, .peer = to };
    }

    pub fn close(u: WinUdp) void {
        afd.close(u.sock.handle);
    }

    pub fn send(u: WinUdp, data: []const u8) Error!void {
        u.sock.send(u.io, &u.peer, data) catch return error.SendFailed;
    }

    /// Next datagram from the peer, or Timeout.
    pub fn recv(u: WinUdp, buf: []u8, timeout_ms: i32) Error!usize {
        const deadline = std.Io.Clock.awake.now(u.io).toMilliseconds() + timeout_ms;
        while (true) {
            const left = deadline - std.Io.Clock.awake.now(u.io).toMilliseconds();
            if (left <= 0 or !afd.wait(u.sock.handle, false, @intCast(left))) return error.Timeout;
            const msg = u.sock.receive(u.io, buf) catch |err| switch (err) {
                // an ICMP "port unreachable" from an earlier send
                error.PortUnreachable => continue,
                else => return error.RecvFailed,
            };
            // an unconnected socket hears anyone: keep only the peer's answers
            if (msg.from.eql(&u.peer)) return msg.data.len;
        }
    }
};

const PosixUdp = struct {
    fd: c.fd_t,

    pub fn open(io: std.Io, peer: *const Addr, port: u16, bind: Bind) Error!PosixUdp {
        _ = io;
        const sa, const len, const family = sockaddr(peer, port);
        const fd = c.socket(family, c.SOCK.DGRAM, 0);
        if (fd < 0) return error.SocketFailed;
        errdefer closeFd(fd);
        try applyBind(fd, family, bind);
        if (c.connect(fd, &sa.any, len) != 0) return error.ConnectFailed;
        return .{ .fd = fd };
    }

    pub fn close(u: PosixUdp) void {
        closeFd(u.fd);
    }

    pub fn send(u: PosixUdp, data: []const u8) Error!void {
        const rc = c.send(u.fd, data.ptr, data.len, 0);
        if (rc < 0) return error.SendFailed;
    }

    /// Next datagram, or Timeout.
    pub fn recv(u: PosixUdp, buf: []u8, timeout_ms: i32) Error!usize {
        if (!waitFd(u.fd, false, timeout_ms)) return error.Timeout;
        const rc = c.recv(u.fd, buf.ptr, buf.len, 0);
        if (rc < 0) return switch (c.errno(rc)) {
            // a signal, or an ICMP "port unreachable" from an earlier send:
            // the flow goes on, as WinUdp's does
            .INTR, .CONNREFUSED => error.Timeout,
            else => error.RecvFailed,
        };
        return @intCast(rc);
    }
};

test "connect with timeout to a closed and an open port" {
    const io = std.testing.io;
    const lo = packet.v4(.{ 127, 0, 0, 1 });
    // an open port
    const listen_addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try listen_addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const port = server.socket.address.getPort();
    const s = try connectTcp(&lo, port, .none, 1000);
    s.close(io);
    // a closed one (the listener's port after closing the listener is racy;
    // use port 1). Windows tries a refused connect again for about two
    // seconds before it gives up, so the deadline is above that.
    try std.testing.expectError(error.ConnectionRefused, connectTcp(&lo, 1, .none, 5000));
}

test "udp request and reply over loopback" {
    const io = std.testing.io;
    const lo = packet.v4(.{ 127, 0, 0, 1 });
    // echo peer: a bound UDP socket
    const here: net.IpAddress = .{ .ip4 = .loopback(0) };
    const srv = try here.bind(io, .{ .mode = .dgram });
    defer srv.close(io);
    const port = srv.address.getPort();

    const u = try Udp.open(io, &lo, port, .none);
    defer u.close();
    try u.send("ping");
    var buf: [16]u8 = undefined;
    try std.testing.expect(waitFd(srv.handle, false, 2000));
    const got = try srv.receive(io, &buf);
    try std.testing.expectEqualStrings("ping", got.data);
    try srv.send(io, &got.from, "pong");
    const m = try u.recv(&buf, 2000);
    try std.testing.expectEqualStrings("pong", buf[0..m]);
    try std.testing.expectError(error.Timeout, u.recv(&buf, 10));
}

test {
    _ = afd;
}

test "releaseStack gives back the pages a deep call touched, and the thread goes on" {
    if (comptime !(builtin.os.tag == .linux and builtin.link_libc)) return error.SkipZigTest;
    const T = struct {
        noinline fn deep(fill: u8) u8 {
            var big: [512 * 1024]u8 = undefined;
            @memset(&big, fill);
            std.mem.doNotOptimizeAway(&big);
            return big[big.len / 2];
        }
        fn resident() usize {
            var buf: [128]u8 = undefined;
            const fd = c.open("/proc/self/statm", .{ .ACCMODE = .RDONLY });
            if (fd < 0) return 0;
            defer _ = c.close(fd);
            const n = c.read(fd, &buf, buf.len);
            if (n <= 0) return 0;
            var it = std.mem.tokenizeScalar(u8, buf[0..@intCast(n)], ' ');
            _ = it.next();
            const pages = std.fmt.parseInt(usize, it.next() orelse return 0, 10) catch return 0;
            return pages * std.heap.pageSize();
        }
        fn run(out: *[3]usize) void {
            _ = deep(1);
            out[0] = resident();
            releaseStack();
            out[1] = resident();
            // the same depth again works: fresh pages
            out[2] = deep(2);
        }
    };
    var out: [3]usize = undefined;
    const th = try std.Thread.spawn(.{ .stack_size = 1024 * 1024 }, T.run, .{&out});
    th.join();
    try std.testing.expect(out[0] > out[1] and out[0] - out[1] >= 400 * 1024);
    try std.testing.expectEqual(@as(usize, 2), out[2]);
}

test "64-bit values behind locks: every addition from every thread counts, compare and swap" {
    const C = Locked64(u64);
    // a few counters next to each other, so some share a lock and some do not
    var counters: [5]C = @splat(.init(0));
    const Adder = struct {
        fn run(cs: *[5]C) void {
            for (0..20_000) |i| _ = cs[i % cs.len].fetchAdd(1 << 33, .monotonic);
        }
    };
    var threads: [4]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, Adder.run, .{&counters});
    for (threads) |t| t.join();
    var sum: u64 = 0;
    for (&counters) |*k| sum += k.load(.monotonic) >> 33;
    try std.testing.expectEqual(@as(u64, 4 * 20_000), sum);

    var t: Locked64(i64) = .init(-5);
    try std.testing.expectEqual(@as(?i64, -5), t.cmpxchgStrong(7, 9, .acq_rel, .monotonic));
    try std.testing.expectEqual(@as(?i64, null), t.cmpxchgStrong(-5, 9, .acq_rel, .monotonic));
    try std.testing.expectEqual(@as(i64, 9), t.swap(std.math.minInt(i64), .monotonic));
    try std.testing.expectEqual(std.math.minInt(i64), t.fetchMax(-1, .monotonic));
    try std.testing.expectEqual(@as(i64, -1), t.load(.monotonic));
    try std.testing.expectEqual(@sizeOf(u64), @sizeOf(Locked64(u64)));
}

test "socketPair: what one end writes, the other reads, and its end is seen" {
    const io = std.testing.io;
    const fds = socketPair(io) orelse return error.TestUnexpectedResult;
    const here: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const a: std.Io.net.Stream = .{ .socket = .{ .handle = fds[0], .address = here } };
    const b: std.Io.net.Stream = .{ .socket = .{ .handle = fds[1], .address = here } };
    defer b.close(io);
    {
        var wb: [64]u8 = undefined;
        var w = a.writer(io, &wb);
        try w.interface.writeAll("hello");
        try w.interface.flush();
    }
    try std.testing.expect(waitFd(fds[1], false, 2000));
    var buf: [16]u8 = undefined;
    const n = recvSome(fds[1], &buf) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("hello", buf[0..n]);
    a.close(io);
    try std.testing.expect(waitFd(fds[1], false, 2000));
    try std.testing.expectEqual(@as(?usize, 0), recvSome(fds[1], &buf));
}
