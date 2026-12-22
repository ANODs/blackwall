//! Many flows over few connections: one HTTP/2 connection to a server
//! carries a stream per flow, for the transports that are HTTP/2 inside
//! (XHTTP stream-one, TrustTunnel). A flow on a connection that is already there costs
//! no TCP and no TLS handshake: its request leaves at once. And the server
//! sees one to four connections from here, not one per flow: a page that
//! opens forty at once is what filters on the way count.
//!
//! `Pool` keeps the connections, per server. The first flow dials, those
//! that come meanwhile wait for that one dial and share its result, good or
//! bad. A connection takes `crowded` streams before a further one is dialed
//! (up to `most_sessions`, for lines where one TCP connection is slow), and
//! no new ones after some hundreds of requests or half an hour or more, as
//! Xray's client does. With no streams it closes after `idle_ms`.
//!
//! A connection shared by everything must not hang unnoticed. When something
//! was sent and nothing at all came back for `quiet_ms`, a PING asks; when
//! that stays unanswered for `dead_ms` more, the connection is closed, its
//! flows end, and the next ones dial afresh. One that has been silent for a
//! while (the device slept, the network changed) answers a PING before a
//! new flow is trusted to it. One thread per pool (`watch`) keeps those
//! times; it sleeps while nothing is expected.
//!
//! Threads: a connection has one that reads it and hands the payload to the
//! streams' queues. Flows write by themselves, one frame at a time under
//! `wm`. What a stream may receive is bounded by its window: a reader that
//! does not keep up holds back its own stream and no other. The window
//! starts at `first_window` and grows only for a stream it slows down.
//!
//! Locks: `Pool.mutex`, `Session.m` and `Session.wm` are never held
//! together, except `m` inside `wm`.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const h2 = @import("h2.zig");
const hpack = @import("hpack.zig");
const tls13 = @import("tls13.zig");
const xhttp = @import("xhttp.zig");
const trusttunnel = @import("trusttunnel.zig");
const outbound = @import("outbound.zig");
const proxy = @import("proxy.zig");
const sys = @import("sys.zig");

const Field = hpack.Field;
const gpa = std.heap.c_allocator;
const log = std.log.scoped(.mux);

/// Streams a connection takes before another one is dialed.
const crowded = 8;
/// Connections to one server, unless every one of them is full.
const most_sessions = 4;
/// Streams on one connection at most (Go's servers allow 250).
const most_streams = 100;
/// After a further connection could not be made, how long until the next try.
const hold_ms = 30_000;

// (the tests wait for these two)
const quiet_ms = if (builtin.is_test) 300 else 2_000;
const dead_ms = if (builtin.is_test) 700 else 5_000;
/// A PING through an open but silent connection, as Chrome sends them.
const keepalive_ms = 45_000;
const idle_ms = 120_000;
/// Silent for this long: asked before a new flow goes onto it.
const doubt_ms = 10_000;
/// How long that question may take before the flow dials instead.
const doubt_wait_ms = 1_200;

const first_window = 512 * 1024;
const most_window = 4 * 1024 * 1024;
/// The connection's own window never holds a stream back.
const session_window: u31 = 1 << 30;
const never = std.math.maxInt(i64);

pub const Error = h2.Error || error{
    /// the response's status was not 200 (`Stream.status`)
    Rejected,
};

/// What makes two servers the same connection: where it goes, what it is
/// wrapped in and how the server is known there. The account is not part of
/// it, as in Xray: every request names its own.
const Key = [16]u8;

fn keyOf(ob: *const outbound.Outbound, v: *const outbound.Via) Key {
    var b: std.crypto.hash.Blake3 = .init(.{});
    const add = struct {
        fn f(d: *std.crypto.hash.Blake3, s: []const u8) void {
            var n: [4]u8 = undefined;
            std.mem.writeInt(u32, &n, @intCast(s.len), .little);
            d.update(&n);
            d.update(s);
        }
    }.f;
    add(&b, v.host);
    add(&b, std.mem.asBytes(&v.port));
    if (v.reality) |*r| {
        add(&b, "reality");
        add(&b, r.server_name);
        add(&b, &r.public_key);
        add(&b, &r.short_id);
    } else if (v.tls) |t| {
        add(&b, "tls");
        add(&b, t.server_name.slice());
        add(&b, @tagName(t.alpn));
    }
    if (ob.* == .trusttunnel) {
        const t = &ob.trusttunnel;
        add(&b, "trusttunnel");
        add(&b, t.verify_name.slice());
        add(&b, std.mem.sliceAsBytes(t.pinned()));
        add(&b, t.auth_key[0..t.auth_key_len]);
        add(&b, t.prefix[0..t.prefix_len]);
        add(&b, t.mask[0..t.prefix_len]);
    }
    var key: Key = undefined;
    b.final(&key);
    return key;
}

/// Includes the time the device slept, where the system tells it.
fn clock(io: Io) i64 {
    return Io.Clock.boot.now(io).toMilliseconds();
}

fn waitFor(cond: *Io.Condition, io: Io, mutex: *Io.Mutex, ms: i64) void {
    cond.waitTimeout(io, mutex, .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } }) catch {};
}

const Server = struct {
    key: Key,
    sessions: std.ArrayList(*Session) = .empty,
    /// a flow is dialing; the others wait for it
    dialing: bool = false,
    /// dials that ended, and how the last one did
    dials: u32 = 0,
    err: ?anyerror = null,
    fault: proxy.Fault = .none,
    /// no further connection beside a working one before this time
    hold: i64 = 0,
};

pub const Pool = struct {
    io: Io,
    mutex: Io.Mutex = .init,
    /// a dial ended, or the pool closes
    dialed: Io.Condition = .init,
    servers: std.ArrayList(*Server) = .empty,
    closed: bool = false,
    /// sessions not freed yet
    alive: std.atomic.Value(u32) = .init(0),

    watcher: ?std.Thread = null,
    wake: Io.Condition = .init,
    /// when the watcher looks next
    next_ms: std.atomic.Value(i64) = .init(never),

    /// Connections open now, for tests and the log.
    pub fn count(p: *Pool) usize {
        p.mutex.lockUncancelable(p.io);
        defer p.mutex.unlock(p.io);
        var n: usize = 0;
        for (p.servers.items) |srv| n += srv.sessions.items.len;
        return n;
    }

    /// A stream to the server of `v` for one flow, its request head on the
    /// way (it leaves with the first flush). `st` must stay in place until
    /// `release`. On failure `u` has the fault, as after a dial.
    pub fn open(p: *Pool, f: *const proxy.Flow, ob: *const outbound.Outbound, v: *const outbound.Via, u: *proxy.Upstream, st: *Stream, read_buffer: []u8, write_buffer: []u8, x: xhttp.Options) !void {
        const key = keyOf(ob, v);
        var req: xhttp.Request = undefined;
        req.make(p.io, x) catch |err| {
            u.fault = .handshake;
            return err;
        };
        var tries: u8 = 0;
        while (true) : (tries += 1) {
            const s = try p.acquire(f, ob, v, u, key);
            st.init(s, read_buffer, write_buffer);
            s.openStream(st, req.fields()) catch |err| {
                p.giveBack(s);
                // it ended just now, nothing of ours reached the server
                if (tries < 3 and err != error.HeadersTooLarge) continue;
                u.fault = .handshake;
                return err;
            };
            return;
        }
    }

    /// Room for a stream to the TrustTunnel server of `v`; `Stream.connect`
    /// asks for the destination. Otherwise as `open`.
    pub fn take(p: *Pool, f: *const proxy.Flow, ob: *const outbound.Outbound, v: *const outbound.Via, u: *proxy.Upstream, st: *Stream, read_buffer: []u8, write_buffer: []u8) !void {
        st.init(try p.acquire(f, ob, v, u, keyOf(ob, v)), read_buffer, write_buffer);
        st.tunnel = true;
    }

    /// The connections there are take no new flows: a fresh one is known
    /// to work, or the server is another one now.
    pub fn renew(p: *Pool) void {
        p.mutex.lockUncancelable(p.io);
        defer p.mutex.unlock(p.io);
        for (p.servers.items) |srv| for (srv.sessions.items) |s| s.retire();
    }

    /// End every connection and wait until they are gone. The flows must
    /// have ended, or end by it.
    pub fn deinit(p: *Pool) void {
        p.mutex.lockUncancelable(p.io);
        p.closed = true;
        for (p.servers.items) |srv| for (srv.sessions.items) |s| s.hangup();
        p.dialed.broadcast(p.io);
        p.wake.broadcast(p.io);
        const w = p.watcher;
        p.watcher = null;
        p.mutex.unlock(p.io);
        if (w) |t| t.join();
        while (p.alive.load(.acquire) > 0) p.io.sleep(.fromMilliseconds(2), .awake) catch {};
        for (p.servers.items) |srv| {
            srv.sessions.deinit(gpa);
            gpa.destroy(srv);
        }
        p.servers.deinit(gpa);
        p.servers = .empty;
    }

    fn server(p: *Pool, key: Key) !*Server {
        for (p.servers.items) |srv| if (std.mem.eql(u8, &srv.key, &key)) return srv;
        const srv = try gpa.create(Server);
        errdefer gpa.destroy(srv);
        srv.* = .{ .key = key };
        try p.servers.append(gpa, srv);
        return srv;
    }

    /// A connection with room for one more stream, counted in its `load`.
    fn acquire(p: *Pool, f: *const proxy.Flow, ob: *const outbound.Outbound, v: *const outbound.Via, u: *proxy.Upstream, key: Key) !*Session {
        p.mutex.lockUncancelable(p.io);
        defer p.mutex.unlock(p.io);
        const srv = try p.server(key);
        while (true) {
            if (p.closed) return error.Closed;
            const now = clock(p.io);
            var n: usize = 0;
            var best: ?*Session = null;
            // one that works has room: this flow can go onto it
            var spare = false;
            for (srv.sessions.items) |s| {
                if (!s.usable(now)) continue;
                n += 1;
                if (best == null or s.load < best.?.load) best = s;
            }
            if (best) |s| {
                const full = s.load >= s.limit.load(.monotonic);
                spare = !full;
                const grow = !srv.dialing and (full or (s.load >= crowded and n < most_sessions and now >= srv.hold));
                if (!full and !grow) {
                    s.load += 1;
                    s.left -= 1;
                    s.ref();
                    if (now - s.heard_ms.load(.monotonic) < doubt_ms) return s;
                    p.mutex.unlock(p.io);
                    const ok = s.answers();
                    p.mutex.lockUncancelable(p.io);
                    if (ok) return s;
                    s.retire();
                    p.mutex.unlock(p.io);
                    p.giveBack(s);
                    p.mutex.lockUncancelable(p.io);
                    continue;
                }
            }
            if (srv.dialing) {
                const seen = srv.dials;
                while (srv.dials == seen and !p.closed) {
                    if (f.stop) |stop| if (stop.load(.acquire)) return error.Closed;
                    waitFor(&p.dialed, p.io, &p.mutex, 500);
                }
                if (p.closed) return error.Closed;
                const err = srv.err orelse continue;
                if (spare) continue;
                u.fault = srv.fault;
                return err;
            }
            srv.dialing = true;
            p.mutex.unlock(p.io);
            var fault: proxy.Fault = .none;
            const made = Session.dial(p, srv, f, ob, v, &fault);
            p.mutex.lockUncancelable(p.io);
            srv.dialing = false;
            srv.dials +%= 1;
            srv.fault = fault;
            p.dialed.broadcast(p.io);
            const s = made catch |err| {
                srv.err = err;
                srv.hold = clock(p.io) + hold_ms;
                if (spare) continue;
                u.fault = fault;
                return err;
            };
            srv.err = null;
            srv.sessions.append(gpa, s) catch {
                s.hangup();
                s.unref();
                return error.OutOfMemory;
            };
            if (p.closed) s.hangup();
            if (p.watcher == null and !p.closed)
                p.watcher = std.Thread.spawn(.{ .stack_size = sys.stackSize(128 * 1024) }, watch, .{p}) catch null;
            return s;
        }
    }

    /// A stream of `s` is over.
    fn giveBack(p: *Pool, s: *Session) void {
        p.mutex.lockUncancelable(p.io);
        s.load -= 1;
        if (s.load == 0) {
            s.idle_since = clock(p.io);
            if (s.retired) s.hangup();
        }
        p.mutex.unlock(p.io);
        s.unref();
    }

    fn forget(p: *Pool, s: *Session) void {
        p.mutex.lockUncancelable(p.io);
        defer p.mutex.unlock(p.io);
        for (s.srv.sessions.items, 0..) |o, i| if (o == s) {
            _ = s.srv.sessions.swapRemove(i);
            return;
        };
    }

    /// Have the watcher look at `at` or before.
    fn watchBy(p: *Pool, at: i64) void {
        if (p.next_ms.load(.seq_cst) <= at) return;
        p.mutex.lockUncancelable(p.io);
        p.wake.signal(p.io);
        p.mutex.unlock(p.io);
    }

    fn watch(p: *Pool) void {
        var list: std.ArrayList(*Session) = .empty;
        defer list.deinit(gpa);
        p.mutex.lockUncancelable(p.io);
        defer p.mutex.unlock(p.io);
        while (!p.closed) {
            const now = clock(p.io);
            for (p.servers.items) |srv| for (srv.sessions.items) |s| {
                // no streams for long: closed under this lock, so no flow
                // is just being put onto it
                if (s.load == 0 and (s.retired or now - s.idle_since >= idle_ms)) {
                    s.retired = true;
                    s.hangup();
                    continue;
                }
                list.append(gpa, s) catch continue;
                s.ref();
            };
            p.next_ms.store(now + quiet_ms, .monotonic);
            p.mutex.unlock(p.io);
            var next: i64 = never;
            for (list.items) |s| {
                next = @min(next, s.check(now));
                s.unref();
            }
            list.clearRetainingCapacity();
            p.mutex.lockUncancelable(p.io);
            // from here on a writer wakes us, once we let go of the lock
            p.next_ms.store(never, .seq_cst);
            for (p.servers.items) |srv| for (srv.sessions.items) |s| {
                if (s.load == 0) next = @min(next, s.idle_since + idle_ms);
                // written since it was looked at
                const e = s.expect_ms.load(.seq_cst);
                if (e != 0) next = @min(next, e + quiet_ms);
            };
            if (p.closed) return;
            p.next_ms.store(next, .seq_cst);
            const left = @max(next - clock(p.io), 10);
            if (next == never) p.wake.waitUncancelable(p.io, &p.mutex) else waitFor(&p.wake, p.io, &p.mutex, left);
        }
    }
};

const Session = struct {
    pool: *Pool,
    srv: *Server,
    io: Io,
    /// its reading thread, every stream, and whoever looks at it
    refs: std.atomic.Value(u32) = .init(1),

    up: proxy.Upstream,
    sr: tls13.StreamReader = undefined,
    sw: tls13.StreamWriter = undefined,
    srb: [64]u8 = undefined,
    in: *Io.Reader = undefined,
    out: *Io.Writer = undefined,

    // under the pool's mutex
    /// streams on it, or being put onto it
    load: u32 = 1,
    /// takes no new streams, closes with its last one
    retired: bool = false,
    /// requests it still takes, and until when
    left: u32,
    until: i64,
    idle_since: i64,

    limit: std.atomic.Value(u32) = .init(most_streams),
    over: std.atomic.Value(bool) = .init(false),

    /// when a frame last came
    heard_ms: std.atomic.Value(i64),
    /// something was sent then and nothing came since; 0: nothing awaited
    expect_ms: std.atomic.Value(i64) = .init(0),
    /// a PING was due then and nothing came since
    asked_ms: std.atomic.Value(i64) = .init(0),
    /// about one round trip, from the TCP handshake
    rtt_ms: i64,

    /// Writing: `out`, stream numbers, the frames' order.
    wm: Io.Mutex = .init,
    next_id: u31 = 1,
    out_failed: bool = false,

    /// The rest: what follows, and the fields of the streams.
    m: Io.Mutex = .init,
    dead: ?Error = null,
    send_conn: i64 = 65535,
    peer_initial: u32 = 65535,
    peer_max_frame: u32 = 16384,
    streams: std.AutoHashMapUnmanaged(u31, *Stream) = .empty,
    /// a writer waits here for flow-control credit
    credit: Io.Condition = .init,
    /// PINGs answered
    pongs: u32 = 0,
    ponged: Io.Condition = .init,
    /// streams given up whose RST_STREAM did not go out yet
    resets: std.ArrayList(u31) = .empty,
    has_resets: std.atomic.Value(bool) = .init(false),

    // reading thread only
    got_settings: bool = false,
    unacked: u32 = 0,
    decoder: hpack.Decoder(4096) = .{},
    block: [16 * 1024]u8 = undefined,

    /// Connect to the server; the caller counts as its first stream.
    fn dial(p: *Pool, srv: *Server, f: *const proxy.Flow, ob: *const outbound.Outbound, v: *const outbound.Via, fault: *proxy.Fault) !*Session {
        const io = p.io;
        const s = try gpa.create(Session);
        errdefer gpa.destroy(s);
        const now = clock(io);
        var seed: [8]u8 = undefined;
        io.random(&seed);
        var prng: std.Random.DefaultPrng = .init(std.mem.readInt(u64, &seed, .little));
        const rand = prng.random();
        s.* = .{
            .pool = p,
            .srv = srv,
            .io = io,
            .up = undefined,
            .left = rand.intRangeAtMost(u32, 600, 900),
            .until = now + rand.intRangeAtMost(i64, 1800, 3000) * 1000,
            .idle_since = now,
            .heard_ms = .init(now),
            .rtt_ms = 1,
        };
        f.secure(ob, v, &s.up) catch |err| {
            fault.* = s.up.fault;
            return err;
        };
        errdefer s.up.stream.close(io);
        s.rtt_ms = @max(s.up.connect_ms, 1);
        s.in = &s.up.ur.interface;
        s.out = &s.up.uw.interface;
        if (s.up.tls) {
            s.sr = .init(&s.up.rr, &s.srb);
            s.sw = .init(&s.up.rw, &.{});
            s.in = &s.sr.interface;
            s.out = &s.sw.interface;
        }
        s.heard_ms.store(clock(io), .monotonic);
        // it leaves with the first request
        s.preface() catch {
            fault.* = .handshake;
            return error.WriteFailed;
        };
        s.refs.store(2, .monotonic);
        _ = p.alive.fetchAdd(1, .acq_rel);
        errdefer _ = p.alive.fetchSub(1, .acq_rel);
        const th = try std.Thread.spawn(.{ .stack_size = sys.stackSize(128 * 1024) }, run, .{s});
        th.detach();
        return s;
    }

    fn preface(s: *Session) Io.Writer.Error!void {
        const w = s.out;
        try w.writeAll(h2.preface);
        var b: [12]u8 = undefined;
        std.mem.writeInt(u16, b[0..2], 0x2, .big); // ENABLE_PUSH
        std.mem.writeInt(u32, b[2..6], 0, .big);
        std.mem.writeInt(u16, b[6..8], 0x4, .big); // INITIAL_WINDOW_SIZE
        std.mem.writeInt(u32, b[8..12], first_window, .big);
        try h2.writeHeader(w, b.len, .settings, 0, 0);
        try w.writeAll(&b);
        var inc: [4]u8 = undefined;
        std.mem.writeInt(u32, &inc, session_window - 65535, .big);
        try h2.writeHeader(w, 4, .window_update, 0, 0);
        try w.writeAll(&inc);
    }

    fn ref(s: *Session) void {
        _ = s.refs.fetchAdd(1, .monotonic);
    }

    fn unref(s: *Session) void {
        if (s.refs.fetchSub(1, .acq_rel) != 1) return;
        const p = s.pool;
        s.up.stream.close(s.io);
        s.streams.deinit(gpa);
        s.resets.deinit(gpa);
        gpa.destroy(s);
        _ = p.alive.fetchSub(1, .acq_rel);
    }

    /// Under the pool's mutex.
    fn usable(s: *Session, now: i64) bool {
        if (s.over.load(.acquire)) return false;
        if (!s.retired and (s.left == 0 or now >= s.until)) s.retire();
        // asked, and silent so far: not for a new flow
        return !s.retired and s.asked_ms.load(.monotonic) == 0;
    }

    /// Under the pool's mutex.
    fn retire(s: *Session) void {
        s.retired = true;
        if (s.load == 0) s.hangup();
    }

    /// End the connection: the reading thread sees it and does the rest.
    fn hangup(s: *Session) void {
        s.up.stream.shutdown(s.io, .both) catch {};
    }

    // ------------------------------------------------------------ liveness

    fn heard(s: *Session) void {
        s.heard_ms.store(clock(s.io), .monotonic);
        s.expect_ms.store(0, .monotonic);
        s.asked_ms.store(0, .monotonic);
    }

    /// The watcher's look; returns when to look again.
    fn check(s: *Session, now: i64) i64 {
        if (s.over.load(.acquire)) return never;
        const asked = s.asked_ms.load(.monotonic);
        if (asked != 0) {
            if (now - asked < dead_ms) return asked + dead_ms;
            s.m.lockUncancelable(s.io);
            const n = s.streams.count();
            s.m.unlock(s.io);
            log.warn("a connection went silent: closed with its {d} flows", .{n});
            s.fail(error.ConnectionClosed);
            s.hangup();
            return never;
        }
        const expect = s.expect_ms.load(.monotonic);
        const due = if (expect != 0) expect + quiet_ms else s.heard_ms.load(.monotonic) + keepalive_ms;
        if (now < due) return due;
        s.asked_ms.store(now, .monotonic);
        s.ping();
        return now + dead_ms;
    }

    /// Ask for an answer, unless that would have to wait: a connection
    /// that takes no bytes is as silent as one that answers none.
    fn ping(s: *Session) void {
        if (!s.wm.tryLock()) return;
        defer s.endWrite();
        if (!sys.waitFd(s.up.stream.socket.handle, true, 0)) return;
        s.put(.ping, 0, 0, &@as([8]u8, @splat(0))) catch return;
        s.out.flush() catch s.broke();
    }

    /// Whether the server answers a PING within `doubt_wait_ms`.
    fn answers(s: *Session) bool {
        s.m.lockUncancelable(s.io);
        const seen = s.pongs;
        s.m.unlock(s.io);
        s.ping();
        const t0 = Io.Clock.awake.now(s.io).toMilliseconds();
        s.m.lockUncancelable(s.io);
        defer s.m.unlock(s.io);
        while (s.pongs == seen) {
            const left = t0 + doubt_wait_ms - Io.Clock.awake.now(s.io).toMilliseconds();
            if (left <= 0 or s.dead != null) return false;
            waitFor(&s.ponged, s.io, &s.m, left);
        }
        return s.dead == null;
    }

    // ------------------------------------------------------------ writing

    /// Let go of `wm`, after the resets that wait for whoever holds it.
    fn endWrite(s: *Session) void {
        while (true) {
            if (s.has_resets.load(.acquire)) s.sendResets();
            s.wm.unlock(s.io);
            if (!s.has_resets.load(.acquire) or !s.wm.tryLock()) return;
        }
    }

    fn sendResets(s: *Session) void {
        while (true) {
            s.m.lockUncancelable(s.io);
            const id = s.resets.pop();
            if (id == null) s.has_resets.store(false, .release);
            s.m.unlock(s.io);
            const i = id orelse break;
            var code: [4]u8 = undefined;
            std.mem.writeInt(u32, &code, h2.code_cancel, .big);
            s.put(.rst_stream, 0, i, &code) catch {};
        }
        if (!s.out_failed) s.out.flush() catch s.broke();
    }

    /// One frame; the caller holds `wm`.
    fn put(s: *Session, t: h2.Type, flags: u8, id: u31, payload: []const u8) error{WriteFailed}!void {
        if (s.out_failed) return error.WriteFailed;
        errdefer s.broke();
        try h2.writeHeader(s.out, payload.len, t, flags, id);
        try s.out.writeAll(payload);
    }

    fn putU32(s: *Session, t: h2.Type, id: u31, v: u32) error{WriteFailed}!void {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .big);
        return s.put(t, 0, id, &b);
    }

    /// Send what was put; an answer of some kind is awaited from now on.
    fn flushOut(s: *Session) error{WriteFailed}!void {
        if (s.out_failed) return error.WriteFailed;
        if (s.expect_ms.load(.monotonic) == 0) {
            const now = clock(s.io);
            // seq_cst here and in `watch`: one of the two sees the other
            s.expect_ms.store(now, .seq_cst);
            s.pool.watchBy(now + quiet_ms);
        }
        s.out.flush() catch {
            s.broke();
            return error.WriteFailed;
        };
    }

    /// `out` failed: the reading thread ends the session.
    fn broke(s: *Session) void {
        s.out_failed = true;
        s.hangup();
    }

    fn openStream(s: *Session, st: *Stream, head: []const Field) Error!void {
        var len: usize = 0;
        for (head) |f| len += hpack.fieldLen(f);
        if (len > 16384) return error.HeadersTooLarge;
        s.wm.lockUncancelable(s.io);
        defer s.endWrite();
        if (s.out_failed or s.next_id > h2.max_window - 2) return error.Refused;
        {
            s.m.lockUncancelable(s.io);
            defer s.m.unlock(s.io);
            if (s.dead != null) return error.Refused;
            st.id = s.next_id;
            st.send_window = s.peer_initial;
            s.streams.put(gpa, st.id, st) catch return error.Refused;
        }
        s.next_id += 2;
        errdefer s.drop(st);
        h2.writeHeader(s.out, len, .headers, h2.end_headers, st.id) catch return s.headFailed();
        for (head) |f| hpack.writeField(s.out, f) catch return s.headFailed();
    }

    fn headFailed(s: *Session) Error {
        s.broke();
        return error.Refused;
    }

    /// The stream takes nothing more from the reading thread.
    fn drop(s: *Session, st: *Stream) void {
        s.m.lockUncancelable(s.io);
        defer s.m.unlock(s.io);
        _ = s.streams.remove(st.id);
    }

    // ------------------------------------------------------------ reading

    fn run(s: *Session) void {
        s.fail(s.read());
        s.over.store(true, .release);
        s.pool.forget(s);
        s.unref();
    }

    /// Everything on the connection is over, because of `e`.
    fn fail(s: *Session, e: Error) void {
        s.m.lockUncancelable(s.io);
        defer s.m.unlock(s.io);
        if (s.dead == null) s.dead = e;
        s.over.store(true, .release);
        var it = s.streams.valueIterator();
        while (it.next()) |st| st.*.end(e);
        s.credit.broadcast(s.io);
        s.ponged.broadcast(s.io);
    }

    /// Frames until the connection ends; returns why it did.
    fn read(s: *Session) Error {
        while (true) s.frame() catch |e| return e;
    }

    fn take(s: *Session, comptime n: usize) Error!*[n]u8 {
        return s.in.takeArray(n) catch |e| return ended(e);
    }

    fn skip(s: *Session, n: usize) Error!void {
        s.in.discardAll(n) catch |e| return ended(e);
    }

    fn ended(e: Io.Reader.Error) Error {
        return switch (e) {
            error.EndOfStream => error.ConnectionClosed,
            error.ReadFailed => error.ReadFailed,
        };
    }

    fn header(s: *Session) Error!h2.Header {
        const b = try s.take(9);
        const h: h2.Header = .{
            .len = std.mem.readInt(u24, b[0..3], .big),
            .type = @fromBackingInt(b[3]),
            .flags = b[4],
            .stream = @truncate(std.mem.readInt(u32, b[5..9], .big)),
        };
        if (h.len > h2.max_frame) return error.FrameSizeError;
        return h;
    }

    fn frame(s: *Session) Error!void {
        const h = try s.header();
        s.heard();
        if (!s.got_settings and (h.type != .settings or h.flags & h2.ack != 0)) return error.ProtocolError;
        switch (h.type) {
            .data => try s.onData(h),
            .headers => try s.onHeaders(h),
            .rst_stream => {
                if (h.len != 4) return error.FrameSizeError;
                const code = std.mem.readInt(u32, try s.take(4), .big);
                s.m.lockUncancelable(s.io);
                defer s.m.unlock(s.io);
                const st = s.streams.get(h.stream) orelse return;
                // after a whole answer this only says "send no more"
                st.reset = true;
                st.end(if (code == h2.code_no_error) error.Closed else error.StreamReset);
                s.credit.broadcast(s.io);
            },
            .settings => try s.onSettings(h),
            .ping => {
                if (h.len != 8) return error.FrameSizeError;
                const payload = (try s.take(8)).*;
                if (h.flags & h2.ack != 0) {
                    s.m.lockUncancelable(s.io);
                    defer s.m.unlock(s.io);
                    s.pongs +%= 1;
                    s.ponged.broadcast(s.io);
                    return;
                }
                s.wm.lockUncancelable(s.io);
                defer s.endWrite();
                try s.put(.ping, h2.ack, 0, &payload);
                s.out.flush() catch return error.WriteFailed;
            },
            .goaway => {
                if (h.len < 8) return error.FrameSizeError;
                const last = std.mem.readInt(u32, (try s.take(8))[0..4], .big) & h2.max_window;
                try s.skip(h.len - 8);
                {
                    s.pool.mutex.lockUncancelable(s.io);
                    defer s.pool.mutex.unlock(s.io);
                    s.retire();
                }
                // streams the server took on may still complete
                s.m.lockUncancelable(s.io);
                defer s.m.unlock(s.io);
                var it = s.streams.valueIterator();
                while (it.next()) |st| if (st.*.id > last) st.*.end(error.Refused);
                s.credit.broadcast(s.io);
            },
            .window_update => {
                if (h.len != 4) return error.FrameSizeError;
                const inc = std.mem.readInt(u32, try s.take(4), .big) & h2.max_window;
                if (inc == 0) return error.ProtocolError;
                s.m.lockUncancelable(s.io);
                defer s.m.unlock(s.io);
                if (h.stream == 0) {
                    s.send_conn += inc;
                    if (s.send_conn > h2.max_window) return error.FlowControlError;
                } else if (s.streams.get(h.stream)) |st| {
                    st.send_window += inc;
                    if (st.send_window > h2.max_window) return error.FlowControlError;
                }
                s.credit.broadcast(s.io);
            },
            .push_promise, .continuation => return error.ProtocolError,
            .priority => try s.skip(h.len),
            _ => try s.skip(h.len),
        }
    }

    fn onData(s: *Session, h: h2.Header) Error!void {
        if (h.stream == 0) return error.ProtocolError;
        var len = h.len;
        var pad: u32 = 0;
        if (h.flags & h2.padded != 0) {
            if (len == 0) return error.FrameSizeError;
            pad = (try s.take(1))[0];
            len -= 1;
            if (pad > len) return error.ProtocolError;
            len -= pad;
        }
        // a stream given up a moment ago: its data is passed over
        const wanted = blk: {
            s.m.lockUncancelable(s.io);
            defer s.m.unlock(s.io);
            const st = s.streams.get(h.stream) orelse break :blk false;
            if (st.status == 0) return error.ProtocolError;
            // 6.9.1: the whole payload counts, padding included
            st.recv_window -= h.len;
            if (st.recv_window < 0) return error.FlowControlError;
            // padding is consumed as it comes
            st.unacked += h.len - len;
            break :blk true;
        };
        if (wanted and len > 0) try s.deliver(h.stream, len) else try s.skip(len);
        try s.skip(pad);
        if (h.flags & h2.end_stream != 0) {
            s.m.lockUncancelable(s.io);
            defer s.m.unlock(s.io);
            if (s.streams.get(h.stream)) |st| st.finish();
            s.credit.broadcast(s.io);
        }
        // the connection's credit is given back whoever read the data
        s.unacked += h.len;
        if (s.unacked < session_window / 2) return;
        const inc = s.unacked;
        s.unacked = 0;
        s.wm.lockUncancelable(s.io);
        defer s.endWrite();
        try s.putU32(.window_update, 0, inc);
        s.out.flush() catch return error.WriteFailed;
    }

    /// `len` bytes of payload into the queue of stream `id`.
    fn deliver(s: *Session, id: u31, len: u32) Error!void {
        var small: [1024]u8 = undefined;
        if (len <= small.len) {
            s.in.readSliceAll(small[0..len]) catch |e| return ended(e);
            s.m.lockUncancelable(s.io);
            defer s.m.unlock(s.io);
            const st = s.streams.get(id) orelse return;
            // small pieces share a block
            if (st.last) |c| if (c.room() >= len) {
                @memcpy(c.bytes()[c.len..][0..len], small[0..len]);
                c.len += len;
                return st.ready.signal(s.io);
            };
            const c = Chunk.create(4096) catch return error.ReadFailed;
            @memcpy(c.bytes()[0..len], small[0..len]);
            c.len = len;
            return st.push(c);
        }
        const c = Chunk.create(len) catch return error.ReadFailed;
        s.in.readSliceAll(c.bytes()[0..len]) catch |e| {
            c.destroy();
            return ended(e);
        };
        c.len = len;
        s.m.lockUncancelable(s.io);
        defer s.m.unlock(s.io);
        if (s.streams.get(id)) |st| st.push(c) else c.destroy();
    }

    fn onHeaders(s: *Session, first: h2.Header) Error!void {
        if (first.stream == 0) return error.ProtocolError;
        var h = first;
        var len = h.len;
        var pad: u32 = 0;
        if (h.flags & h2.padded != 0) {
            if (len < 1) return error.FrameSizeError;
            pad = (try s.take(1))[0];
            len -= 1;
        }
        if (h.flags & h2.priority != 0) {
            if (len < 5) return error.FrameSizeError;
            try s.skip(5);
            len -= 5;
        }
        if (pad > len) return error.ProtocolError;
        len -= pad;
        // the whole block first: the frames of one never mix with others
        var n: usize = 0;
        while (true) {
            if (len > s.block.len - n) return error.HeadersTooLarge;
            s.in.readSliceAll(s.block[n..][0..len]) catch |e| return ended(e);
            n += len;
            try s.skip(pad);
            pad = 0;
            if (h.flags & h2.end_headers != 0) break;
            h = try s.header();
            if (h.type != .continuation or h.stream != first.stream) return error.ProtocolError;
            len = h.len;
        }
        // decoded even when nobody waits for it: the table is shared
        var text: [1024]u8 = undefined;
        var fields: [4]Field = undefined;
        var list: hpack.List = .init(&text, &fields);
        var r: Io.Reader = .fixed(s.block[0..n]);
        s.decoder.decode(&r, &list) catch return error.CompressionError;
        s.m.lockUncancelable(s.io);
        defer s.m.unlock(s.io);
        const st = s.streams.get(first.stream) orelse return;
        if (st.status == 0) {
            const got = list.slice();
            if (got.len == 0 or !std.mem.eql(u8, got[0].name, ":status")) return error.ProtocolError;
            const status = std.fmt.parseInt(u16, got[0].value, 10) catch return error.ProtocolError;
            // 1xx: the final head follows
            if (status >= 200) st.status = status;
            if (status >= 200 and status != 200) st.end(error.Rejected);
        }
        if (first.flags & h2.end_stream != 0) st.finish();
        st.ready.signal(s.io);
        s.credit.broadcast(s.io);
    }

    fn onSettings(s: *Session, h: h2.Header) Error!void {
        if (h.stream != 0) return error.ProtocolError;
        if (h.flags & h2.ack != 0) return if (h.len != 0) error.FrameSizeError;
        if (h.len % 6 != 0) return error.FrameSizeError;
        s.got_settings = true;
        var left = h.len;
        while (left > 0) : (left -= 6) {
            const b = try s.take(6);
            const v = std.mem.readInt(u32, b[2..6], .big);
            switch (std.mem.readInt(u16, b[0..2], .big)) {
                0x3 => s.limit.store(@max(@min(v, most_streams), 1), .monotonic),
                0x4 => {
                    if (v > h2.max_window) return error.FlowControlError;
                    s.m.lockUncancelable(s.io);
                    defer s.m.unlock(s.io);
                    // 6.9.2: open streams move by the difference
                    var it = s.streams.valueIterator();
                    while (it.next()) |st| st.*.send_window += @as(i64, v) - s.peer_initial;
                    s.peer_initial = v;
                    s.credit.broadcast(s.io);
                },
                0x5 => {
                    if (v < 16384 or v > 16777215) return error.ProtocolError;
                    s.m.lockUncancelable(s.io);
                    defer s.m.unlock(s.io);
                    s.peer_max_frame = v;
                },
                else => {},
            }
        }
        s.wm.lockUncancelable(s.io);
        defer s.endWrite();
        try s.put(.settings, h2.ack, 0, "");
        s.out.flush() catch return error.WriteFailed;
    }
};

/// Received payload waiting for its flow; the bytes follow the struct.
const Chunk = struct {
    next: ?*Chunk = null,
    cap: u32,
    len: u32 = 0,

    fn create(cap: u32) error{OutOfMemory}!*Chunk {
        const mem = try gpa.alignedAlloc(u8, .of(Chunk), @sizeOf(Chunk) + cap);
        const c: *Chunk = @ptrCast(mem.ptr);
        c.* = .{ .cap = cap };
        return c;
    }

    fn destroy(c: *Chunk) void {
        const mem: [*]align(@alignOf(Chunk)) u8 = @ptrCast(c);
        gpa.free(mem[0 .. @sizeOf(Chunk) + c.cap]);
    }

    fn bytes(c: *Chunk) []u8 {
        const mem: [*]u8 = @ptrCast(c);
        return mem[@sizeOf(Chunk)..][0..c.cap];
    }

    fn room(c: *const Chunk) u32 {
        return c.cap - c.len;
    }
};

/// One flow's request and answer. `reader()` for one thread, `writer()` and
/// `closeWrite()` for another, `close()` from any; `release` when no thread
/// uses it any more.
pub const Stream = struct {
    s: *Session,
    /// 0: nothing was asked yet
    id: u31 = 0,
    /// TrustTunnel's CONNECT, not XHTTP's POST
    tunnel: bool = false,

    // under the session's `m`
    status: u16 = 0,
    err: ?Error = null,
    /// END_STREAM received, sent
    remote_done: bool = false,
    local_done: bool = false,
    /// given up by either side: no frame of it leaves any more
    reset: bool = false,
    /// given up here: nobody reads what is queued
    closed: bool = false,
    send_window: i64 = 0,
    recv_window: i64 = first_window,
    /// consumed and not given back yet
    unacked: u32 = 0,
    window: u32 = first_window,
    credited_ms: i64 = 0,
    first: ?*Chunk = null,
    last: ?*Chunk = null,
    ready: Io.Condition = .init,

    // reading thread only
    cur: ?*Chunk = null,
    at: u32 = 0,
    /// why `reader()` failed
    read_err: ?Error = null,
    body_in: Io.Reader,

    // writing thread only
    body_out: Io.Writer,

    fn init(st: *Stream, s: *Session, read_buffer: []u8, write_buffer: []u8) void {
        st.* = .{
            .s = s,
            .body_in = .{ .vtable = &.{ .stream = bodyStream }, .buffer = read_buffer, .seek = 0, .end = 0 },
            .body_out = .{ .vtable = &.{ .drain = bodyDrain, .flush = bodyFlush }, .buffer = write_buffer },
        };
    }

    /// TrustTunnel's CONNECT to `to`. It leaves at once; the answer shows
    /// on the first read, and data may follow before it.
    pub fn connect(st: *Stream, t: *const trusttunnel.TrustTunnel, to: []const u8, agent: []const u8) Error!void {
        const s = st.s;
        var ab: [trusttunnel.auth_max]u8 = undefined;
        try s.openStream(st, &trusttunnel.request(t, to, agent, &ab));
        s.wm.lockUncancelable(s.io);
        defer s.endWrite();
        try s.flushOut();
    }

    pub fn reader(st: *Stream) *Io.Reader {
        return &st.body_in;
    }

    pub fn writer(st: *Stream) *Io.Writer {
        return &st.body_out;
    }

    /// End the upload after what is buffered.
    pub fn closeWrite(st: *Stream) Io.Writer.Error!void {
        try st.send(st.body_out.buffered(), true, true);
        st.body_out.end = 0;
    }

    /// Give the stream up: both sides of the flow wake, the server is told
    /// unless it was through anyway. Never waits. Twice does no harm.
    pub fn close(st: *Stream) void {
        const s = st.s;
        {
            s.m.lockUncancelable(s.io);
            defer s.m.unlock(s.io);
            const through = st.reset or (st.local_done and st.remote_done);
            st.reset = true;
            st.closed = true;
            st.end(error.Closed);
            s.credit.broadcast(s.io);
            if (through or st.id == 0 or s.dead != null) return;
            s.resets.append(gpa, st.id) catch return;
            s.has_resets.store(true, .release);
        }
        // whoever holds it sends the reset when done
        if (s.wm.tryLock()) s.endWrite();
    }

    /// Let go of the connection and of what was not read.
    pub fn release(st: *Stream) void {
        st.close();
        st.s.drop(st);
        if (st.cur) |c| c.destroy();
        while (st.first) |c| {
            st.first = c.next;
            c.destroy();
        }
        st.s.pool.giveBack(st.s);
    }

    // under `m`

    fn end(st: *Stream, e: Error) void {
        if (st.err == null and !st.remote_done) st.err = e;
        st.ready.broadcast(st.s.io);
    }

    fn finish(st: *Stream) void {
        st.remote_done = true;
        st.ready.broadcast(st.s.io);
    }

    fn push(st: *Stream, c: *Chunk) void {
        if (st.last) |l| l.next = c else st.first = c;
        st.last = c;
        st.ready.signal(st.s.io);
    }

    // reading

    fn next(st: *Stream) Error!?*Chunk {
        const s = st.s;
        s.m.lockUncancelable(s.io);
        defer s.m.unlock(s.io);
        while (true) {
            // what came before a failure is still good
            if (!st.closed) if (st.first) |c| {
                st.first = c.next;
                if (c.next == null) st.last = null;
                return c;
            };
            if (st.err) |e| return e;
            if (st.remote_done) return null;
            st.ready.waitUncancelable(s.io, &s.m);
        }
    }

    fn bodyStream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const st: *Stream = @alignCast(@fieldParentPtr("body_in", r));
        if (st.read_err != null) return error.ReadFailed;
        if (st.cur == null) {
            const c = st.next() catch |e| {
                st.read_err = e;
                return error.ReadFailed;
            };
            st.cur = c orelse return error.EndOfStream;
            st.at = 0;
        }
        const c = st.cur.?;
        const n = try w.write(limit.slice(c.bytes()[st.at..c.len]));
        st.at += @intCast(n);
        if (st.at == c.len) {
            const len = c.len;
            c.destroy();
            st.cur = null;
            st.consumed(len);
        }
        return n;
    }

    /// Give credit back once half the window is used up, and more of it to
    /// a stream that goes through the window about as fast as word of it
    /// can travel: there the window is what limits the speed.
    fn consumed(st: *Stream, n: u32) void {
        const s = st.s;
        var inc: u32 = 0;
        {
            s.m.lockUncancelable(s.io);
            defer s.m.unlock(s.io);
            st.unacked += n;
            if (st.unacked < st.window / 2 or st.remote_done or st.reset or s.dead != null) return;
            const now = clock(s.io);
            inc = st.unacked;
            st.unacked = 0;
            if (st.window < most_window and now - st.credited_ms <= 2 * s.rtt_ms + 5) {
                inc += st.window;
                st.window *= 2;
            }
            st.credited_ms = now;
            st.recv_window += inc;
        }
        s.wm.lockUncancelable(s.io);
        defer s.endWrite();
        s.putU32(.window_update, st.id, inc) catch return;
        s.out.flush() catch s.broke();
    }

    // writing

    /// Room for up to `want` bytes of DATA, taken from both windows; waits
    /// for it if `wait`, else 0 when there is none.
    fn reserve(st: *Stream, want: usize, wait: bool) Error!usize {
        const s = st.s;
        s.m.lockUncancelable(s.io);
        defer s.m.unlock(s.io);
        while (true) {
            if (s.dead) |e| return e;
            if (st.err) |e| return e;
            if (st.reset or st.local_done) return error.Closed;
            const room = @min(s.send_conn, st.send_window);
            if (room > 0) {
                const n = @min(want, @as(usize, @intCast(room)), s.peer_max_frame, 16384);
                s.send_conn -= @intCast(n);
                st.send_window -= @intCast(n);
                return n;
            }
            // the answer is complete: the server takes no more
            if (st.remote_done) return error.Closed;
            if (!wait) return 0;
            s.credit.waitUncancelable(s.io, &s.m);
        }
    }

    fn send(st: *Stream, bytes: []const u8, fin: bool, flush: bool) Io.Writer.Error!void {
        const s = st.s;
        var rest = bytes;
        while (true) {
            var n: usize = 0;
            if (rest.len > 0) {
                n = st.reserve(rest.len, false) catch return error.WriteFailed;
                if (n == 0) {
                    // credit comes only for data that reached the server
                    s.wm.lockUncancelable(s.io);
                    s.flushOut() catch {};
                    s.endWrite();
                    n = st.reserve(rest.len, true) catch return error.WriteFailed;
                }
            }
            const all = n == rest.len;
            s.wm.lockUncancelable(s.io);
            defer s.endWrite();
            if (n > 0 or (fin and all)) {
                {
                    s.m.lockUncancelable(s.io);
                    defer s.m.unlock(s.io);
                    // given up meanwhile: its RST_STREAM must stay the last
                    if (st.reset or s.dead != null) return error.WriteFailed;
                    if (fin and all) st.local_done = true;
                }
                try s.put(.data, if (fin and all) h2.end_stream else 0, st.id, rest[0..n]);
            }
            if (all) {
                if (flush) try s.flushOut();
                return;
            }
            rest = rest[n..];
        }
    }

    fn bodyDrain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const st: *Stream = @alignCast(@fieldParentPtr("body_out", w));
        if (w.end > 0) try st.send(w.buffered(), false, false);
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            if (d.len > 0) try st.send(d, false, false);
            n += d.len;
        }
        const pattern = data[data.len - 1];
        if (pattern.len > 0) for (0..splat) |_| {
            try st.send(pattern, false, false);
            n += pattern.len;
        };
        return n;
    }

    fn bodyFlush(w: *Io.Writer) Io.Writer.Error!void {
        const st: *Stream = @alignCast(@fieldParentPtr("body_out", w));
        try st.send(w.buffered(), false, true);
        w.end = 0;
    }
};

// ---------------------------------------------------------------- tests

const testing = std.testing;
const net = Io.net;

/// An HTTP/2 server without TLS that sends every upload back. The path says
/// what else a stream gets: "/404/" that status, "/cut/" some data and then
/// RST_STREAM, "/none/" no answer at all.
const TestServer = struct {
    io: Io,
    server: net.Server,
    port: u16,
    /// SETTINGS_MAX_CONCURRENT_STREAMS
    limit: u32 = 100,
    /// connections taken, and those still served
    taken: std.atomic.Value(u32) = .init(0),
    live: std.atomic.Value(u32) = .init(0),
    resets: std.atomic.Value(u32) = .init(0),
    /// reads on and says nothing more
    mute: std.atomic.Value(bool) = .init(false),
    /// connections beyond this many are closed at once
    most: std.atomic.Value(u32) = .init(1000),
    stopping: std.atomic.Value(bool) = .init(false),
    thread: std.Thread = undefined,

    fn start(t: *TestServer, limit: u32) !void {
        const address: net.IpAddress = .{ .ip4 = .loopback(0) };
        const server = try address.listen(testing.io, .{ .reuse_address = true });
        t.* = .{ .io = testing.io, .server = server, .port = server.socket.address.getPort(), .limit = limit };
        t.thread = try std.Thread.spawn(.{}, acceptLoop, .{t});
    }

    /// Once the pool is gone: its connections have ended.
    fn stop(t: *TestServer) void {
        t.stopping.store(true, .release);
        const address: net.IpAddress = .{ .ip4 = .loopback(t.port) };
        if (address.connect(t.io, .{ .mode = .stream })) |s| s.close(t.io) else |_| {}
        t.thread.join();
        while (t.live.load(.acquire) > 0) t.io.sleep(.fromMilliseconds(1), .awake) catch {};
        t.server.deinit(t.io);
    }

    fn acceptLoop(t: *TestServer) void {
        while (true) {
            const s = t.server.accept(t.io) catch return;
            if (t.stopping.load(.acquire)) return s.close(t.io);
            if (t.taken.fetchAdd(1, .acq_rel) >= t.most.load(.acquire)) {
                s.close(t.io);
                continue;
            }
            _ = t.live.fetchAdd(1, .acq_rel);
            const th = std.Thread.spawn(.{}, serve, .{ t, s }) catch {
                _ = t.live.fetchSub(1, .acq_rel);
                s.close(t.io);
                continue;
            };
            th.detach();
        }
    }

    fn serve(t: *TestServer, s: net.Stream) void {
        t.talk(s) catch {};
        s.close(t.io);
        _ = t.live.fetchSub(1, .acq_rel);
    }

    fn talk(t: *TestServer, s: net.Stream) !void {
        var rb: [20_000]u8 = undefined;
        var wb: [20_000]u8 = undefined;
        var sr = s.reader(t.io, &rb);
        var sw = s.writer(t.io, &wb);
        const r = &sr.interface;
        const w = &sw.interface;
        if (!std.mem.eql(u8, try r.takeArray(h2.preface.len), h2.preface)) return error.BadPreface;
        try h2.writeHeader(w, 6, .settings, 0, 0);
        try w.writeInt(u16, 0x3, .big);
        try w.writeInt(u32, t.limit, .big);
        try w.flush();
        var d: hpack.Decoder(4096) = .{};
        while (true) {
            const b = (try r.takeArray(9)).*;
            const len = std.mem.readInt(u24, b[0..3], .big);
            const id: u31 = @truncate(std.mem.readInt(u32, b[5..9], .big));
            const payload = try r.take(len);
            if (t.mute.load(.acquire)) continue;
            switch (@as(h2.Type, @fromBackingInt(b[3]))) {
                .headers => {
                    var text: [2048]u8 = undefined;
                    var fields: [32]Field = undefined;
                    var list: hpack.List = .init(&text, &fields);
                    var hr: Io.Reader = .fixed(payload);
                    try d.decode(&hr, &list);
                    var path: []const u8 = "";
                    for (list.slice()) |f| {
                        if (std.mem.eql(u8, f.name, ":path")) path = f.value;
                    }
                    if (std.mem.startsWith(u8, path, "/none/")) continue;
                    const bad = std.mem.startsWith(u8, path, "/404/");
                    const status: Field = .{ .name = ":status", .value = if (bad) "404" else "200" };
                    try h2.writeHeader(w, hpack.fieldLen(status), .headers, if (bad) h2.end_headers | h2.end_stream else h2.end_headers, id);
                    try hpack.writeField(w, status);
                    if (std.mem.startsWith(u8, path, "/cut/")) {
                        try h2.writeHeader(w, 4, .data, 0, id);
                        try w.writeAll("part");
                        try h2.writeHeader(w, 4, .rst_stream, 0, id);
                        try w.writeInt(u32, 2, .big);
                    }
                },
                .data => {
                    if (len > 0) for ([_]u31{ 0, id }) |to| {
                        try h2.writeHeader(w, 4, .window_update, 0, to);
                        try w.writeInt(u32, len, .big);
                    };
                    try h2.writeHeader(w, len, .data, b[4] & h2.end_stream, id);
                    try w.writeAll(payload);
                },
                .ping => if (b[4] & h2.ack == 0) {
                    try h2.writeHeader(w, 8, .ping, h2.ack, 0);
                    try w.writeAll(payload);
                },
                .rst_stream => _ = t.resets.fetchAdd(1, .acq_rel),
                else => {},
            }
            try w.flush();
        }
    }
};

/// One flow of a test.
const TestFlow = struct {
    st: Stream = undefined,
    up: proxy.Upstream = undefined,
    rb: [4096]u8 = undefined,
    wb: [4096]u8 = undefined,

    fn open(p: *Pool, port: u16, path: []const u8) !*TestFlow {
        const x = try gpa.create(TestFlow);
        errdefer gpa.destroy(x);
        x.* = .{};
        const f: proxy.Flow = .{ .io = p.io };
        const ob: outbound.Outbound = .{ .direct = {} };
        const v: outbound.Via = .{ .host = "127.0.0.1", .port = port };
        try p.open(&f, &ob, &v, &x.up, &x.st, &x.rb, &x.wb, .{ .host = "example.com", .path = path });
        return x;
    }

    fn end(x: *TestFlow) void {
        x.st.release();
        gpa.destroy(x);
    }

    fn say(x: *TestFlow, text: []const u8) !void {
        try x.st.writer().writeAll(text);
        try x.st.writer().flush();
        try testing.expectEqualStrings(text, try x.st.reader().take(text.len));
    }

    /// `total` bytes up and back, both directions at once.
    fn echo(x: *TestFlow, seed: usize, total: usize) !void {
        const sender = try std.Thread.spawn(.{}, send, .{ x, seed, total });
        defer sender.join();
        var got: usize = 0;
        while (true) {
            const b = x.st.reader().peekGreedy(1) catch |e| switch (e) {
                error.EndOfStream => break,
                else => return e,
            };
            for (b, got..) |c, i| if (c != at(seed, i)) return error.WrongByte;
            got += b.len;
            x.st.reader().toss(b.len);
        }
        try testing.expectEqual(total, got);
    }

    fn at(seed: usize, i: usize) u8 {
        return @truncate((i *% 31 +% seed *% 7) ^ (i >> 8));
    }

    fn send(x: *TestFlow, seed: usize, total: usize) void {
        var b: [5000]u8 = undefined;
        var sent: usize = 0;
        while (sent < total) {
            const n = @min(total - sent, 1 + (sent *% 17 +% seed) % b.len);
            for (b[0..n], sent..) |*c, i| c.* = at(seed, i);
            x.st.writer().writeAll(b[0..n]) catch return;
            sent += n;
        }
        x.st.closeWrite() catch {};
    }
};

/// Run `one` on `n` threads at once; the first error of any.
fn together(comptime n: usize, ctx: anytype, comptime one: fn (@TypeOf(ctx), usize) anyerror!void) !void {
    const Ctx = @TypeOf(ctx);
    const Run = struct {
        fn run(c: Ctx, i: usize, err: *?anyerror) void {
            one(c, i) catch |e| {
                err.* = e;
            };
        }
    };
    var errs: [n]?anyerror = @splat(null);
    var threads: [n]std.Thread = undefined;
    for (&threads, 0..) |*t, i| t.* = try std.Thread.spawn(.{}, Run.run, .{ ctx, i, &errs[i] });
    for (threads) |t| t.join();
    for (errs) |e| if (e) |err| return err;
}

fn eventually(ctx: anytype, comptime ok: fn (@TypeOf(ctx)) bool) !void {
    for (0..500) |_| {
        if (ok(ctx)) return;
        testing.io.sleep(.fromMilliseconds(10), .awake) catch {};
    }
    return error.NeverHappened;
}

const Pair = struct { p: *Pool, t: *TestServer };

test "flows that start together share one dial and get their own bytes" {
    var t: TestServer = undefined;
    try t.start(100);
    defer t.stop();
    var p: Pool = .{ .io = testing.io };
    defer p.deinit();
    try together(crowded, Pair{ .p = &p, .t = &t }, struct {
        fn one(c: Pair, i: usize) !void {
            const x = try TestFlow.open(c.p, c.t.port, "/a/");
            defer x.end();
            try x.echo(i, 300_000 + i * 1001);
        }
    }.one);
    try testing.expectEqual(1, t.taken.load(.acquire));
    try testing.expectEqual(1, p.count());
}

test "a crowd gets a few connections, not one each" {
    var t: TestServer = undefined;
    try t.start(100);
    defer t.stop();
    var p: Pool = .{ .io = testing.io };
    defer p.deinit();
    try together(60, Pair{ .p = &p, .t = &t }, struct {
        fn one(c: Pair, i: usize) !void {
            const x = try TestFlow.open(c.p, c.t.port, "/a/");
            defer x.end();
            try x.echo(i, 20_000);
        }
    }.one);
    try testing.expect(t.taken.load(.acquire) <= most_sessions);
}

test "a full connection and a server that takes no other: the flow fails, the rest goes on" {
    var t: TestServer = undefined;
    try t.start(1);
    defer t.stop();
    t.most.store(1, .release);
    var p: Pool = .{ .io = testing.io };
    defer p.deinit();
    const a = try TestFlow.open(&p, t.port, "/a/");
    // the server's limit is known once it answered
    try a.say("one");
    // the second connection opens and is closed at once; the flow on it ends
    if (TestFlow.open(&p, t.port, "/a/")) |b| {
        defer b.end();
        try testing.expect(std.meta.isError(b.say("two")));
    } else |_| {}
    try a.say("three");
    a.end();
    // room again, on the connection there is
    const c = try TestFlow.open(&p, t.port, "/a/");
    defer c.end();
    try c.say("four");
}

test "no server: every waiting flow learns of it, none dials on and on" {
    var t: TestServer = undefined;
    try t.start(100);
    t.stop();
    var p: Pool = .{ .io = testing.io };
    defer p.deinit();
    try together(6, Pair{ .p = &p, .t = &t }, struct {
        fn one(c: Pair, _: usize) !void {
            const f: proxy.Flow = .{ .io = c.p.io };
            const x = try gpa.create(TestFlow);
            defer gpa.destroy(x);
            const ob: outbound.Outbound = .{ .direct = {} };
            const v: outbound.Via = .{ .host = "127.0.0.1", .port = c.t.port };
            try testing.expect(std.meta.isError(c.p.open(&f, &ob, &v, &x.up, &x.st, &x.rb, &x.wb, .{ .host = "example.com", .path = "/" })));
            try testing.expectEqual(proxy.Fault.unreachable_server, x.up.fault);
        }
    }.one);
    try testing.expectEqual(0, p.count());
}

test "a refusal, a cut and a flow given up touch no other flow" {
    var t: TestServer = undefined;
    try t.start(100);
    defer t.stop();
    var p: Pool = .{ .io = testing.io };
    defer p.deinit();
    const a = try TestFlow.open(&p, t.port, "/a/");
    defer a.end();
    try a.say("before");
    {
        const x = try TestFlow.open(&p, t.port, "/404/");
        defer x.end();
        x.st.writer().flush() catch {};
        try testing.expectError(error.ReadFailed, x.st.reader().takeByte());
        try testing.expectEqual(error.Rejected, x.st.read_err.?);
        try testing.expectEqual(404, x.st.status);
    }
    {
        const x = try TestFlow.open(&p, t.port, "/cut/");
        defer x.end();
        x.st.writer().flush() catch {};
        // what came before the reset is still delivered
        try testing.expectEqualStrings("part", try x.st.reader().take(4));
        try testing.expectError(error.ReadFailed, x.st.reader().takeByte());
        try testing.expectEqual(error.StreamReset, x.st.read_err.?);
    }
    {
        const x = try TestFlow.open(&p, t.port, "/none/");
        defer x.end();
        try x.st.writer().flush();
        const closer = try std.Thread.spawn(.{}, struct {
            fn run(st: *Stream) void {
                testing.io.sleep(.fromMilliseconds(30), .awake) catch {};
                st.close();
            }
        }.run, .{&x.st});
        defer closer.join();
        try testing.expectError(error.ReadFailed, x.st.reader().takeByte());
        try testing.expectEqual(error.Closed, x.st.read_err.?);
    }
    try a.say("after");
    // the refused one, whose upload was still open, and the one given up
    try eventually(&t, struct {
        fn ok(s: *TestServer) bool {
            return s.resets.load(.acquire) == 2;
        }
    }.ok);
    try testing.expectEqual(1, t.taken.load(.acquire));
}

test "a connection that goes silent ends with its flows, the next flow dials" {
    var t: TestServer = undefined;
    try t.start(100);
    defer t.stop();
    var p: Pool = .{ .io = testing.io };
    defer p.deinit();
    const a = try TestFlow.open(&p, t.port, "/a/");
    defer a.end();
    try a.say("hello");
    // idle is not silent: nothing is expected, nothing is closed
    testing.io.sleep(.fromMilliseconds(quiet_ms + dead_ms + 200), .awake) catch {};
    try a.say("still here");
    t.mute.store(true, .release);
    const t0 = clock(testing.io);
    try a.st.writer().writeAll("anyone?");
    try a.st.writer().flush();
    try testing.expectError(error.ReadFailed, a.st.reader().takeByte());
    try testing.expect(clock(testing.io) - t0 >= quiet_ms + dead_ms - 50);
    t.mute.store(false, .release);
    const b = try TestFlow.open(&p, t.port, "/a/");
    defer b.end();
    try b.say("again");
    try testing.expectEqual(2, t.taken.load(.acquire));
}

test "renew: open flows stay, new ones get a fresh connection, the old one closes" {
    var t: TestServer = undefined;
    try t.start(100);
    defer t.stop();
    var p: Pool = .{ .io = testing.io };
    defer p.deinit();
    const a = try TestFlow.open(&p, t.port, "/a/");
    try a.say("old");
    p.renew();
    const b = try TestFlow.open(&p, t.port, "/a/");
    defer b.end();
    try b.say("new");
    try a.say("old, still");
    try testing.expectEqual(2, p.count());
    a.end();
    try eventually(&p, struct {
        fn ok(q: *Pool) bool {
            return q.count() == 1;
        }
    }.ok);
    try b.say("new, still");
}

test "the pool ends while flows wait for the server" {
    var t: TestServer = undefined;
    try t.start(100);
    defer t.stop();
    var p: Pool = .{ .io = testing.io };
    const Wait = struct {
        fn run(x: *TestFlow) void {
            _ = x.st.reader().takeByte() catch {};
            x.end();
        }
    };
    var threads: [3]std.Thread = undefined;
    for (&threads) |*th| {
        const x = try TestFlow.open(&p, t.port, "/none/");
        try x.st.writer().flush();
        th.* = try std.Thread.spawn(.{}, Wait.run, .{x});
    }
    p.deinit();
    for (threads) |th| th.join();
}

test "servers known differently are never one connection" {
    const v: outbound.Via = .{ .host = "a.example", .port = 443 };
    var w = v;
    w.port = 8443;
    const direct: outbound.Outbound = .{ .direct = {} };
    try testing.expectEqual(keyOf(&direct, &v), keyOf(&direct, &v));
    try testing.expect(!std.meta.eql(keyOf(&direct, &v), keyOf(&direct, &w)));
    var one: trusttunnel.TrustTunnel = .{ .host = "a.example", .port = 443, .tls = .{} };
    const a: outbound.Outbound = .{ .trusttunnel = one };
    one.pin_count = 1;
    one.pins[0] = @splat(7);
    const b: outbound.Outbound = .{ .trusttunnel = one };
    try testing.expect(!std.meta.eql(keyOf(&a, &v), keyOf(&b, &v)));
    try testing.expect(!std.meta.eql(keyOf(&a, &v), keyOf(&direct, &v)));
}
