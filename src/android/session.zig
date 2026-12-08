//! BLACKWALL on Android: the core behind the Java shell.
//!
//! The shell (android/java) owns what only Android can give: the VpnService
//! and its TUN descriptor, the consent dialog, the list of installed
//! applications, downloads over the system's trust store. Everything else
//! lives here, in the same process: the configuration, the subscriptions,
//! the routes and the data plane.
//!
//! The two talk over one socket pair, a line of JSON per message, so the
//! native interface is a single function taking a descriptor (lib.zig) and
//! this file runs and is tested on any POSIX system.
//!
//! Shell -> core ("cmd"):
//!   init {dir}                    configuration folder; answered with the state
//!   state                         ask for the state again
//!   net {dns:[ip]}                resolvers of the network under the VPN
//!   add {text}                    subscription address or pasted keys
//!   body {id, text?}              a subscription's download (no text: it failed)
//!   refresh                       download every subscription again
//!   remove {id}                   forget a subscription
//!   select {id}                   server for the main route (0: the fastest)
//!   star {id}                     toggle a server's place in the reserve
//!   rule {app, name, route, id}   route of an application: default, vpn,
//!                                 direct, dpi, block, server (+ id)
//!   site {name, route, id}        a site's rule (made when new; route as
//!                                 for "rule"); answered with the state
//!   unsite {name}                 forget a site's rule
//!   set {key, on | value}         failover, guard, exitcheck, rudirect, ruapps,
//!                                 simple, ipv6
//!   installed {apps:[package]}    the applications on the device (for the
//!                                 Russian ones that stay out of the VPN)
//!   ping                          measure every server
//!   connect / disconnect          the user's switch; answered with a plan
//!   up {fd, mtu}                  the TUN the shell established for the plan
//!   down                          the plan needs no TUN: close the one in use
//!   stop                          the VPN was revoked: nothing is held any more
//!   owner {q, apps:[package]}     answer to an "owner" question
//!
//! Core -> shell ("ev"):
//!   state    servers, subscriptions, rules, settings (no links, no
//!            subscription addresses: the shell never needs the secrets)
//!   plan     what the VpnService must look like now: need, standby, only /
//!            except (packages), ipv6, mtu
//!   fetch    {id, url}: download this subscription and send its body
//!   status   once a second while the TUN is up: counters, server in use
//!            and where it exits ("exit", a country code once seen); in the
//!            simple mode also "checked" (a real request went through the
//!            server in use) and "dead" (the whole list was asked and none
//!            carries traffic)
//!   owner    {q, udp, la, lp, ra, rp}: which application owns this flow
//!   note     {kind, n, skipped}: something to tell the user once
//!
//! How Android's own per-application VPN does most of the routing work:
//! applications sent "direct" are left out of the VPN altogether, and while
//! the VPN is off but applications must stay held (standby), only those
//! applications are let in, where everything is refused. The owner of a
//! flow is asked for only when rules differ inside the tunnel (a pinned
//! server, no network, the DPI bypass). The DPI bypass happens inside the
//! tunnel, so applications on it enter the VPN; so does everything while
//! there are rules for sites, which only the tunnel can see.
//!
//! The simple mode (model.Settings.simple, how a new installation starts):
//! nobody chooses a server. The tunnel's group is the best of the whole
//! list (State.pool); what its checks find is kept with the servers
//! (`followPool`), the server that works stays the main one, and when none
//! of the group does the next ones of the list are brought (`nextBatch`).

const std = @import("std");
const builtin = @import("builtin");
const core = @import("core");
const routes = @import("routes");

const Io = std.Io;
const c = std.c;
const model = core.model;
const tunnel = core.tunnel;
const proxy = core.proxy;
const packet = core.ipstack.packet;
const dns = core.ipstack.dns;
const rulist = core.rulist;

/// The ids of the shell's "fetch" for the Russian lists, not a subscription's.
const ru_fetch_id = 2_000_000_000;
const ru_apps_fetch_id = 2_000_000_001;

const log = std.log.scoped(.android);

const Cmd = struct {
    cmd: []const u8,
    dir: []const u8 = "",
    text: ?[]const u8 = null,
    id: u32 = 0,
    app: []const u8 = "",
    apps: []const []const u8 = &.{},
    name: []const u8 = "",
    route: []const u8 = "",
    key: []const u8 = "",
    on: bool = false,
    value: []const u8 = "",
    fd: i32 = -1,
    mtu: u16 = 1500,
    dns: []const []const u8 = &.{},
    q: u32 = 0,
    // a subscription's headers, as the shell got them (see sublink.metaFromHeaders)
    title: ?[]const u8 = null,
    interval: ?[]const u8 = null,
    announce: ?[]const u8 = null,
    support: ?[]const u8 = null,
};

/// Questions to the shell about who owns a flow, and what it answered.
const Owners = struct {
    mutex: Io.Mutex = .init,
    cond: Io.Condition = .init,
    next: u32 = 1,
    /// lookups return at once: the tunnel is going away
    closed: bool = true,
    slots: [slot_count]Slot = @splat(.{}),
    cache: [cache_count]Known = @splat(.{}),
    cache_next: usize = 0,

    const slot_count = 16;
    const cache_count = 64;
    const wait_ms = 300;
    /// a source port is not reused by another application this quickly
    const keep_ms = 5000;
    const id_max = 512;

    const Slot = struct {
        q: u32 = 0,
        done: bool = false,
        len: u16 = 0,
        id: [id_max]u8 = undefined,
    };

    const Known = struct {
        udp: bool = false,
        port: u16 = 0,
        until_ms: i64 = 0,
        len: u16 = 0,
        id: [id_max]u8 = undefined,
    };

    fn cached(o: *Owners, udp: bool, port: u16, now: i64) ?*const Known {
        for (&o.cache) |*k| {
            if (k.until_ms > now and k.port == port and k.udp == udp) return k;
        }
        return null;
    }

    fn remember(o: *Owners, udp: bool, port: u16, now: i64, id: []const u8) void {
        const k = &o.cache[o.cache_next];
        o.cache_next = (o.cache_next + 1) % cache_count;
        k.* = .{ .udp = udp, .port = port, .until_ms = now + keep_ms, .len = @intCast(id.len) };
        @memcpy(k.id[0..id.len], id);
    }
};

pub const Session = struct {
    gpa: std.mem.Allocator,
    io: Io,
    /// the socket to the shell
    fd: c.fd_t,
    out_mutex: Io.Mutex = .init,
    /// the state and the tunnel
    mutex: Io.Mutex = .init,
    dir: []u8 = &.{},
    /// the last try to fetch the Russian list
    ru_tried: i64 = 0,
    ru_apps_tried: i64 = 0,
    /// the applications on the device, as the shell said (packages)
    installed: std.ArrayList([]u8) = .empty,
    /// the Russian applications' list in use (loaded when first needed)
    ru_apps: ?[]u8 = null,

    // the simple mode
    /// what of the group's checks was taken over already
    pool_stamp: u32 = 0,
    pool_exhausted: u32 = 0,
    /// when the round over the list began in which no server worked yet
    /// (unix seconds; 0: none under way)
    round_unix: i64 = 0,
    /// a whole round found no server that carries traffic
    all_dead: bool = false,
    /// the subscriptions were last downloaded again because of that
    refetched: i64 = 0,
    /// Connect waits this long (awake clock, ms) for the connection times
    /// when no server is known to work; 0: not waiting
    connect_at: i64 = 0,
    state: model.State,
    /// the user wants the VPN (or its guard) up; plans follow the changes
    active: bool = false,
    /// the plan the shell was last given, to tell when it must set up anew
    plan_hash: u64 = 0,

    t: ?*tunnel.Tunnel = null,
    device: tunnel.Device = undefined,
    device_thread: ?std.Thread = null,
    built: ?routes.Built = null,
    tun_fd: c.fd_t = -1,

    upstream: [4]packet.Endpoint = undefined,
    upstream_len: usize = 0,

    owners: Owners = .{},
    /// some rule differs inside the tunnel, so flows are asked about; it
    /// follows the rules while the tunnel is up
    ask_owners: std.atomic.Value(bool) = .init(false),
    probing: bool = false,
    ticker: ?std.Thread = null,
    stopping: std.atomic.Value(bool) = .init(false),
    /// the window is on screen and shows the time connected: a status every
    /// second; otherwise only when something changed
    watching: std.atomic.Value(bool) = .init(false),

    pub fn init(gpa: std.mem.Allocator, io: Io, fd: c.fd_t) Session {
        return .{ .gpa = gpa, .io = io, .fd = fd, .state = .init(gpa) };
    }

    /// Serve the shell until it closes the socket.
    pub fn run(s: *Session) void {
        s.ticker = std.Thread.spawn(.{ .stack_size = core.sys.stackSize(256 * 1024) }, tick, .{s}) catch null;
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(s.gpa);
        var chunk: [16 * 1024]u8 = undefined;
        reading: while (true) {
            const n = c.read(s.fd, &chunk, chunk.len);
            if (n < 0 and c.errno(n) == .INTR) continue;
            if (n <= 0) break;
            buf.appendSlice(s.gpa, chunk[0..@intCast(n)]) catch break;
            while (std.mem.indexOfScalar(u8, buf.items, '\n')) |end| {
                s.handle(buf.items[0..end]);
                const rest = buf.items.len - end - 1;
                std.mem.copyForwards(u8, buf.items[0..rest], buf.items[end + 1 ..]);
                buf.shrinkRetainingCapacity(rest);
            }
            // a pasted subscription can be large; nothing honest is larger
            if (buf.items.len > line_max) break :reading;
        }
        s.stopping.store(true, .release);
        if (s.ticker) |th| th.join();
        s.mutex.lockUncancelable(s.io);
        s.tearDown();
        s.mutex.unlock(s.io);
    }

    const line_max = 8 << 20;

    pub fn deinit(s: *Session) void {
        s.state.deinit();
        s.gpa.free(s.dir);
        for (s.installed.items) |p| s.gpa.free(p);
        s.installed.deinit(s.gpa);
        if (s.ru_apps) |t| s.gpa.free(t);
    }

    // ------------------------------------------------------------ output

    fn emit(s: *Session, value: anytype) void {
        const line = std.json.Stringify.valueAlloc(s.gpa, value, .{}) catch return;
        defer s.gpa.free(line);
        s.out_mutex.lockUncancelable(s.io);
        defer s.out_mutex.unlock(s.io);
        writeAll(s.fd, line);
        writeAll(s.fd, "\n");
    }

    fn writeAll(fd: c.fd_t, bytes: []const u8) void {
        var off: usize = 0;
        while (off < bytes.len) {
            const n = c.send(fd, bytes.ptr + off, bytes.len - off, send_flags);
            if (n < 0 and c.errno(n) == .INTR) continue;
            if (n <= 0) return;
            off += @intCast(n);
        }
    }

    /// A shell that is gone must not take the process down with SIGPIPE.
    const send_flags: u32 = if (builtin.os.tag == .linux) c.MSG.NOSIGNAL else 0;

    fn note(s: *Session, kind: []const u8, n: usize, skipped: usize) void {
        s.emit(.{ .ev = "note", .kind = kind, .n = n, .skipped = skipped });
    }

    // ------------------------------------------------------------ commands

    fn handle(s: *Session, line: []const u8) void {
        const parsed = std.json.parseFromSlice(Cmd, s.gpa, line, .{ .ignore_unknown_fields = true }) catch {
            log.warn("a message from the shell was not understood", .{});
            return;
        };
        defer parsed.deinit();
        const m = parsed.value;
        const is = struct {
            fn f(a: []const u8, b: []const u8) bool {
                return std.mem.eql(u8, a, b);
            }
        }.f;

        // answers to the tunnel's questions must not wait behind the state
        if (is(m.cmd, "owner")) return s.answer(m.q, m.apps);

        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        if (is(m.cmd, "init")) {
            s.gpa.free(s.dir);
            s.dir = s.gpa.dupe(u8, m.dir) catch &.{};
            if (core.store.load(s.gpa, s.io, s.dir, &s.state)) |_| {
                // the phone starts simple, a new installation and one that
                // comes from a version without the mode alike: once, and
                // then the switch in the settings is its user's
                if (!s.state.settings.simple_met) {
                    s.state.settings.simple = true;
                    s.state.settings.simple_met = true;
                    s.save();
                }
            } else |err| log.warn("configuration not readable: {t}", .{err});
            // what was up when the process went away is the shell's to restore
            s.refreshCarried();
            s.sendState();
        } else if (is(m.cmd, "state")) {
            s.sendState();
        } else if (is(m.cmd, "watch")) {
            s.watching.store(m.on, .release);
        } else if (is(m.cmd, "net")) {
            s.setUpstream(m.dns);
        } else if (is(m.cmd, "add")) {
            s.add(m.text orelse "");
        } else if (is(m.cmd, "body")) {
            if (m.id == ru_fetch_id) return s.applyList(m.text);
            if (m.id == ru_apps_fetch_id) return s.applyApps(m.text);
            var arena: std.heap.ArenaAllocator = .init(s.gpa);
            defer arena.deinit();
            const headers = core.sublink.metaFromHeaders(arena.allocator(), m.title, m.interval, m.announce, m.support) catch null;
            s.applyFetched(m.id, m.text, headers);
        } else if (is(m.cmd, "refresh")) {
            // one subscription, or all of them
            for (s.state.subs.items) |sub| {
                if (sub.url.len > 0 and (m.id == 0 or m.id == sub.id)) s.emit(.{ .ev = "fetch", .id = sub.id, .url = sub.url });
            }
        } else if (is(m.cmd, "clip")) {
            s.clip(m.key, m.id);
        } else if (is(m.cmd, "dropserver")) {
            s.state.removeServer(m.id);
            s.changed();
        } else if (is(m.cmd, "remove")) {
            s.state.removeSubscription(m.id);
            s.changed();
        } else if (is(m.cmd, "select")) {
            s.state.settings.selected_server = if (m.id == 0) null else m.id;
            s.changed();
        } else if (is(m.cmd, "star")) {
            if (s.state.serverById(m.id)) |sv| sv.favorite = !sv.favorite;
            s.changed();
        } else if (is(m.cmd, "rule")) {
            s.setRule(m);
        } else if (is(m.cmd, "site")) {
            const d = s.state.addDomain(m.name) catch return s.sendState();
            d.route = routeOf(m);
            s.changed();
        } else if (is(m.cmd, "unsite")) {
            var buf: [253]u8 = undefined;
            const name = model.normalizeDomain(m.name, &buf) orelse return;
            for (s.state.domains.items, 0..) |d, i| if (std.mem.eql(u8, d.name, name)) {
                s.state.removeDomain(i);
                break;
            };
            s.changed();
        } else if (is(m.cmd, "set")) {
            s.setSetting(m);
        } else if (is(m.cmd, "ping")) {
            s.probeAll();
            s.sendState();
        } else if (is(m.cmd, "installed")) {
            s.setInstalled(m.apps);
        } else if (is(m.cmd, "connect")) {
            s.active = true;
            s.state.settings.standby = false;
            if (s.state.settings.simple) {
                // a new connection starts with the best server of the list,
                // not with the one the last connection ended on
                s.state.settings.auto_server = null;
                s.all_dead = false;
                s.round_unix = 0;
                if (s.t == null and !s.knowsWorking()) {
                    // nothing is known to work: the connection times say
                    // whom to ask first, and the fast servers answer in a
                    // moment; nobody waits for the slow ones
                    s.probeAll();
                    if (s.probing) s.connect_at = Io.Clock.awake.now(s.io).toMilliseconds() + connect_wait_ms;
                }
            }
            s.save();
            if (s.connect_at == 0) _ = s.sendPlan(true);
            s.sendState();
        } else if (is(m.cmd, "disconnect")) {
            s.connect_at = 0;
            // a chosen server that left its subscription while in use goes now
            _ = s.state.dropVanishedChoice();
            // applications that may only use the VPN stay held after it
            const hold = s.state.settings.protect_when_off and s.state.hasProtectedApps();
            s.active = hold;
            s.state.settings.standby = hold;
            s.save();
            _ = s.sendPlan(true);
            s.sendState();
        } else if (is(m.cmd, "up")) {
            s.up(m.fd, m.mtu);
        } else if (is(m.cmd, "stop")) {
            // the VPN was taken away (another VPN, the system's switch):
            // nothing can be held, and nothing is set up again
            s.active = false;
            s.connect_at = 0;
            s.state.settings.standby = false;
            s.plan_hash = 0;
            s.save();
            s.tearDown();
            s.emit(.{ .ev = "status", .up = false });
            s.sendState();
        } else if (is(m.cmd, "down")) {
            s.tearDown();
            s.emit(.{ .ev = "status", .up = false });
        } else {
            log.warn("unknown message from the shell: {s}", .{m.cmd});
        }
    }

    /// The state changed: keep it, show it, and bring the VPN in line.
    fn changed(s: *Session) void {
        s.save();
        // a change the VpnService itself must reflect ends in a new TUN;
        // anything else is only a new routing table
        if (s.active and !s.sendPlan(false)) s.applyRoutes();
        // last: what the shell shows is already in force
        s.sendState();
    }

    /// A downloaded Russian list: kept beside the configuration when it is
    /// one, and in force at once.
    fn applyList(s: *Session, body: ?[]const u8) void {
        const text = body orelse return;
        if (!rulist.valid(text) or s.dir.len == 0) return;
        var d = std.Io.Dir.cwd().openDir(s.io, s.dir, .{}) catch return;
        defer d.close(s.io);
        d.writeFile(s.io, .{ .sub_path = rulist.file_name, .data = text }) catch |err| return log.warn("list not saved: {t}", .{err});
        s.state.settings.ru_list_unix = Io.Clock.real.now(s.io).toSeconds();
        s.changed();
    }

    /// The Russian applications' list, downloaded: as `applyList`.
    fn applyApps(s: *Session, body: ?[]const u8) void {
        const text = body orelse return;
        if (!rulist.appsValid(text) or s.dir.len == 0) return;
        var d = std.Io.Dir.cwd().openDir(s.io, s.dir, .{}) catch return;
        defer d.close(s.io);
        d.writeFile(s.io, .{ .sub_path = rulist.apps_file, .data = text }) catch |err| return log.warn("list not saved: {t}", .{err});
        if (s.ru_apps) |old| s.gpa.free(old);
        s.ru_apps = null;
        s.state.settings.ru_apps_unix = Io.Clock.real.now(s.io).toSeconds();
        s.changed();
    }

    fn setInstalled(s: *Session, apps: []const []const u8) void {
        for (s.installed.items) |p| s.gpa.free(p);
        s.installed.clearRetainingCapacity();
        for (apps) |p| {
            if (p.len == 0 or p.len > Owners.id_max) continue;
            const copy = s.gpa.dupe(u8, p) catch return;
            s.installed.append(s.gpa, copy) catch return s.gpa.free(copy);
        }
        // only the plan can change, and the list the shell shows
        if (s.active) _ = s.sendPlan(false);
        s.sendState();
    }

    /// Whether the installed application `id` is left out of the VPN as a
    /// Russian one: on the list, the setting on, and no rule of its own.
    fn ruApp(s: *Session, id: []const u8) bool {
        if (!s.state.settings.ru_apps) return false;
        if (s.state.appById(id)) |app| if (app.route != .default) return false;
        if (s.ru_apps == null) s.ru_apps = rulist.loadApps(s.gpa, s.io, s.dir) catch return false;
        return rulist.appListed(s.ru_apps.?, id);
    }

    /// A real request went through some server of the list, as far as the
    /// kept checks say.
    fn knowsWorking(s: *Session) bool {
        for (s.state.servers.items) |sv| {
            if (sv.available and sv.carried and sv.check.state == .ok) return true;
        }
        return false;
    }

    const connect_wait_ms = 3000;

    fn save(s: *Session) void {
        if (s.dir.len == 0) return;
        core.store.save(s.gpa, s.io, s.dir, &s.state) catch |err| log.warn("configuration not saved: {t}", .{err});
    }

    fn refreshCarried(s: *Session) void {
        for (s.state.servers.items) |*sv| sv.carried = proxy.carries(sv);
    }

    fn setUpstream(s: *Session, list: []const []const u8) void {
        s.upstream_len = 0;
        for (list) |text| {
            if (s.upstream_len == s.upstream.len) break;
            const ip = Io.net.IpAddress.parse(text, 53) catch continue;
            const a, _ = core.sys.fromIpAddress(ip);
            // the tunnel's resolver speaks IPv4
            if (!packet.isV4(&a)) continue;
            s.upstream[s.upstream_len] = .{ .addr = a, .port = 53 };
            s.upstream_len += 1;
        }
    }

    fn add(s: *Session, raw: []const u8) void {
        const input = std.mem.trim(u8, raw, " \t\r\n");
        if (input.len == 0) return s.note("empty", 0, 0);
        const is_url = std.ascii.startsWithIgnoreCase(input, "https://") or std.ascii.startsWithIgnoreCase(input, "http://");
        if (is_url) {
            // an address that is already there is downloaded again, not added twice
            for (s.state.subs.items) |old| {
                if (std.mem.eql(u8, old.url, input)) return s.emit(.{ .ev = "fetch", .id = old.id, .url = old.url });
            }
            const sub = s.state.addSubscription(hostOf(input), input) catch return;
            const id = sub.id;
            s.save();
            s.sendState();
            s.emit(.{ .ev = "fetch", .id = id, .url = input });
            return;
        }
        var parsed = core.sublink.parseBody(s.gpa, input) catch return s.note("empty", 0, 0);
        defer parsed.deinit();
        var sub_id: ?u32 = null;
        for (s.state.subs.items) |sub| {
            if (sub.url.len == 0) sub_id = sub.id;
        }
        if (sub_id == null) sub_id = (s.state.addSubscription("", "") catch return).id;
        for (parsed.servers) |n| _ = s.state.addServer(sub_id.?, n) catch return;
        s.refreshCarried();
        s.note("added", parsed.servers.len, parsed.unsupported + parsed.malformed);
        s.probeAll();
        s.changed();
    }

    /// Text for the clipboard, asked for when the user copies it (links are
    /// secrets: they are in no state message): a subscription's link, a
    /// server's links (a group's, one a line) or its Xray JSON.
    fn clip(s: *Session, what: []const u8, id: u32) void {
        if (std.mem.eql(u8, what, "sub")) {
            const sub = s.state.subById(id) orelse return;
            return s.emit(.{ .ev = "clip", .text = sub.url });
        }
        const sv = s.state.serverById(id) orelse return;
        const links = sv.linksOf(s.gpa) catch return;
        defer s.gpa.free(links);
        if (std.mem.eql(u8, what, "json")) {
            const json = core.xrayjson.config(s.gpa, sv.name, links) catch return s.emit(.{ .ev = "clip", .failed = true });
            defer s.gpa.free(json);
            return s.emit(.{ .ev = "clip", .text = json });
        }
        const text = std.mem.join(s.gpa, "\n", links) catch return;
        defer s.gpa.free(text);
        s.emit(.{ .ev = "clip", .text = text });
    }

    /// A downloaded subscription: its servers, and what the provider says
    /// about it (in the body's comment lines, overridden by its headers).
    fn applyFetched(s: *Session, sub_id: u32, body: ?[]const u8, headers: ?model.SubMeta) void {
        const sub = s.state.subById(sub_id) orelse return;
        const bytes = body orelse {
            sub.last_error = true;
            s.note("failed", 0, 0);
            return s.sendState();
        };
        var parsed = core.sublink.parseBody(s.gpa, bytes) catch {
            sub.last_error = true;
            s.note("empty", 0, 0);
            return s.sendState();
        };
        defer parsed.deinit();
        s.state.applySubscription(sub_id, parsed.servers) catch return;
        s.state.applyMeta(sub_id, parsed.meta) catch {};
        if (headers) |h| s.state.applyMeta(sub_id, h) catch {};
        s.refreshCarried();
        if (s.state.subById(sub_id)) |s2| {
            s2.last_error = false;
            s2.updated_unix = Io.Clock.real.now(s.io).toSeconds();
        }
        s.note("updated", parsed.servers.len, parsed.unsupported + parsed.malformed);
        s.probeAll();
        s.changed();
    }

    fn routeOf(m: Cmd) model.Route {
        return if (std.mem.eql(u8, m.route, "vpn"))
            .auto
        else if (std.mem.eql(u8, m.route, "direct"))
            .direct
        else if (std.mem.eql(u8, m.route, "dpi"))
            .dpi
        else if (std.mem.eql(u8, m.route, "block"))
            .block
        else if (std.mem.eql(u8, m.route, "server"))
            .{ .server = m.id }
        else
            .default;
    }

    fn routeName(r: model.Route) []const u8 {
        return switch (r) {
            .default => "default",
            .auto => "vpn",
            .direct => "direct",
            .dpi => "dpi",
            .block => "block",
            .server => "server",
        };
    }

    fn setRule(s: *Session, m: Cmd) void {
        if (m.app.len == 0) return;
        const app = s.state.addApp(m.app, if (m.name.len > 0) m.name else m.app, "") catch return;
        app.route = routeOf(m);
        s.changed();
    }

    fn setSetting(s: *Session, m: Cmd) void {
        const st = &s.state.settings;
        if (std.mem.eql(u8, m.key, "failover")) {
            st.failover = m.on;
        } else if (std.mem.eql(u8, m.key, "guard")) {
            st.protect_when_off = m.on;
        } else if (std.mem.eql(u8, m.key, "exitcheck")) {
            st.check_exit = m.on;
        } else if (std.mem.eql(u8, m.key, "ipv6")) {
            st.ipv6 = std.meta.stringToEnum(model.Ipv6Mode, m.value) orelse return;
        } else if (std.mem.eql(u8, m.key, "rudirect")) {
            st.ru_direct = m.on;
        } else if (std.mem.eql(u8, m.key, "ruapps")) {
            st.ru_apps = m.on;
        } else if (std.mem.eql(u8, m.key, "simple")) {
            st.simple = m.on;
            // the other mode starts from its own choice
            st.auto_server = null;
            s.all_dead = false;
            s.round_unix = 0;
        } else if (std.mem.eql(u8, m.key, "default")) {
            st.default_route = if (std.mem.eql(u8, m.value, "direct")) .direct else .auto;
        } else return;
        s.changed();
    }

    // ------------------------------------------------------------ state for the shell

    fn sendState(s: *Session) void {
        var arena: std.heap.ArenaAllocator = .init(s.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        // group: how many servers a provider's "Auto" chooses among, 0 for a server;
        // cc: the country to show, seen at its exit (seen) or as the provider
        // says (said)
        const Sv = struct { id: u32, sub: u32, name: []const u8, proto: []const u8, cc: []const u8, seen: bool, said: []const u8, ping: ?u16, pinging: bool, star: bool, ok: bool, group: usize };
        const Sub = struct { id: u32, name: []const u8, link: bool, failed: bool, updated: i64, announce: []const u8, support: []const u8 };
        const Rule = struct { app: []const u8, route: []const u8, id: u32 };
        const Site = struct { name: []const u8, route: []const u8, id: u32 };
        var servers: std.ArrayList(Sv) = .empty;
        var subs: std.ArrayList(Sub) = .empty;
        var rules: std.ArrayList(Rule) = .empty;
        var sites: std.ArrayList(Site) = .empty;
        for (s.state.domains.items) |d| sites.append(a, .{
            .name = d.name,
            .route = routeName(d.route),
            .id = if (d.route == .server) d.route.server else 0,
        }) catch return;
        for (s.state.servers.items) |*sv| servers.append(a, .{
            .id = sv.id,
            .sub = sv.sub_id,
            .name = sv.name,
            .proto = sv.protocol.label(),
            .cc = a.dupe(u8, &sv.shownCountry()) catch return,
            .seen = model.knownCountry(sv.exit),
            .said = &sv.country,
            .ping = sv.ping_ms,
            .pinging = sv.ping_state == .testing,
            .star = sv.favorite,
            .ok = sv.available and sv.carried,
            .group = sv.members.len,
        }) catch return;
        for (s.state.subs.items) |sub| subs.append(a, .{
            .id = sub.id,
            .name = sub.name,
            .link = sub.url.len > 0,
            .failed = sub.last_error,
            .updated = sub.updated_unix,
            .announce = sub.announce,
            .support = sub.support_url,
        }) catch return;
        for (s.state.apps.items) |app| {
            if (app.route == .default) continue;
            rules.append(a, .{
                .app = app.id,
                .route = routeName(app.route),
                .id = if (app.route == .server) app.route.server else 0,
            }) catch return;
        }
        const st = s.state.settings;
        const cur = s.state.currentServer();
        // the installed applications the Russian list keeps out of the VPN
        var outside: std.ArrayList([]const u8) = .empty;
        for (s.installed.items) |p| {
            if (s.ruApp(p)) outside.append(a, p) catch return;
        }
        s.emit(.{
            .ev = "state",
            .servers = servers.items,
            .subs = subs.items,
            .rules = rules.items,
            .sites = sites.items,
            .selected = st.selected_server orelse 0,
            .current = if (cur) |sv| sv.id else 0,
            .failover = st.failover,
            .guard = st.protect_when_off,
            .exitcheck = st.check_exit,
            .rudirect = st.ru_direct,
            .ruapps = st.ru_apps,
            .outside = outside.items,
            .simple = st.simple,
            .ipv6 = @tagName(st.ipv6),
            .direct = st.default_route == .direct,
            .standby = st.standby,
            .active = s.active,
            .probing = s.probing,
        });
    }

    /// What the VpnService must look like. Returns whether the shell was
    /// told to set up anew (always when `force`).
    fn sendPlan(s: *Session, force: bool) bool {
        var arena: std.heap.ArenaAllocator = .init(s.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const st = s.state.settings;
        var only: std.ArrayList([]const u8) = .empty;
        var except: std.ArrayList([]const u8) = .empty;
        // without a default through the VPN only the applications with a
        // rule of their own enter it, as in standby; sites are seen only
        // inside the tunnel, so with rules for them everything enters
        const sites = !st.standby and s.hasSites();
        const narrow = !sites and (st.standby or st.default_route == .direct or st.default_route == .dpi);
        for (s.state.apps.items) |app| switch (app.route) {
            .auto, .server, .block, .dpi => if (narrow) only.append(a, app.id) catch return false,
            // the bypass is done in the tunnel; direct is Android's own
            .direct => if (!narrow) except.append(a, app.id) catch return false,
            .default => {},
        };
        // the Russian applications without a rule of their own: outside
        // the VPN, where they see the ordinary network and nothing of ours
        if (!narrow) for (s.installed.items) |p| {
            if (s.ruApp(p)) except.append(a, p) catch return false;
        };
        const need = s.active and (!narrow or only.items.len > 0);
        // 9000 unless set: the tunnel ends inside this app, so the path to the
        // server never sees these packets; six times fewer of them to carry
        const mtu: u16 = if (st.mtu >= 1280) st.mtu else 9000;

        var h = std.hash.Wyhash.init(0);
        h.update(&.{ @intFromBool(need), @intFromBool(narrow), @backingInt(st.ipv6), @intFromBool(st.allow_lan) });
        h.update(std.mem.asBytes(&mtu));
        for (only.items) |p| {
            h.update(p);
            h.update(&.{0});
        }
        h.update(&.{1});
        for (except.items) |p| {
            h.update(p);
            h.update(&.{0});
        }
        const hash = h.final();
        if (!force and hash == s.plan_hash) return false;
        s.plan_hash = hash;
        s.emit(.{
            .ev = "plan",
            .need = need,
            .standby = st.standby,
            .only = only.items,
            .except = except.items,
            .ipv6 = @tagName(st.ipv6),
            .mtu = mtu,
            // the local network stays outside the VPN, as on a computer
            .lan = st.allow_lan,
        });
        return true;
    }

    // ------------------------------------------------------------ the tunnel

    /// Whether flows inside the tunnel are treated differently by application.
    fn hasSites(s: *Session) bool {
        for (s.state.domains.items) |d| if (d.route != .default) return true;
        return false;
    }

    fn needsOwners(s: *Session) bool {
        if (s.state.settings.standby) return false;
        const sites = s.hasSites();
        for (s.state.apps.items) |app| switch (app.route) {
            .server, .block, .dpi => return true,
            // an application's own rule wins over a site's
            .auto, .direct => if (sites) return true,
            .default => {},
        };
        // a default that goes direct lets in only applications with rules,
        // all of which use the main server unless the above said otherwise
        return false;
    }

    fn up(s: *Session, fd: c.fd_t, mtu: u16) void {
        s.tearDown();
        if (fd < 0) return;
        s.start(fd, mtu) catch |err| {
            log.err("tunnel not started: {t}", .{err});
            _ = c.close(fd);
            s.emit(.{ .ev = "status", .up = false, .failed = true });
        };
    }

    fn start(s: *Session, fd: c.fd_t, mtu: u16) !void {
        const ru = try rulist.load(s.gpa, s.io, s.dir);
        defer s.gpa.free(ru);
        // the simple mode: the server this tunnel starts with stays its
        // main one while nothing is seen against it, whatever the
        // connection times still coming in say
        if (s.state.settings.simple and !s.state.settings.standby and s.state.settings.auto_server == null) {
            var one: [1]u32 = undefined;
            const ids = s.state.pool(&one);
            if (ids.len > 0) s.state.settings.auto_server = ids[0];
        }
        var b = try routes.build(s.gpa, &s.state, ru);
        errdefer b.deinit();
        s.pool_stamp = 0;
        s.pool_exhausted = 0;
        s.ask_owners.store(s.needsOwners(), .release);
        const t = try tunnel.Tunnel.create(s.gpa, s.io, .{
            .mtu = mtu,
            // our own package is left out of the VPN, so plain sockets do
            .bind = .none,
            .upstream_dns = s.upstream[0..s.upstream_len],
            // always there: a rule made later must hold without a new tunnel
            .lookup = .{ .ctx = s, .find = findApp },
        });
        errdefer t.destroy();
        try t.setConfig(b.cfg);
        s.device = try .init(fd, false);
        errdefer s.device.deinit();
        s.owners.mutex.lockUncancelable(s.io);
        s.owners.closed = false;
        s.owners.mutex.unlock(s.io);
        s.device_thread = try std.Thread.spawn(.{ .stack_size = core.sys.stackSize(512 * 1024) }, tunnel.Tunnel.run, .{ t, &s.device });
        s.t = t;
        s.built = b;
        s.tun_fd = fd;
        if (s.state.settings.standby)
            log.info("tun up: standby, the applications with a rule are held", .{})
        else
            log.info("tun up: {d} servers, {d} rules, {d} in reserve, {d} not supported", .{ b.cfg.outbounds.len, b.cfg.rules.len, b.cfg.main.len -| 1, b.skipped });
    }

    fn tearDown(s: *Session) void {
        const t = s.t orelse return;
        // nobody waits for the shell while the tunnel is being stopped
        s.owners.mutex.lockUncancelable(s.io);
        s.owners.closed = true;
        s.owners.cond.broadcast(s.io);
        s.owners.mutex.unlock(s.io);
        t.stop();
        if (s.device_thread) |th| th.join();
        t.destroy();
        s.device.deinit();
        _ = c.close(s.tun_fd);
        if (s.built) |*b| b.deinit();
        s.t = null;
        s.built = null;
        s.device_thread = null;
        s.tun_fd = -1;
    }

    /// New routes for a tunnel that stays up.
    fn applyRoutes(s: *Session) void {
        const t = s.t orelse return;
        const ru = rulist.load(s.gpa, s.io, s.dir) catch return;
        defer s.gpa.free(ru);
        var b = routes.build(s.gpa, &s.state, ru) catch return;
        // before the routes: a rule that needs the owner must find it asked for
        if (s.needsOwners()) s.ask_owners.store(true, .release);
        t.setConfig(b.cfg) catch {
            b.deinit();
            return;
        };
        s.ask_owners.store(s.needsOwners(), .release);
        if (s.built) |*old| old.deinit();
        s.built = b;
    }

    /// What a status says, to tell whether there is anything new to say.
    const Seen = struct { down: u64 = 0, sent: u64 = 0, active: u32 = 0, server: u32 = 0, member: u16 = 0, exit: [2]u8 = "??".*, switches: u32 = 0, standby: bool = false, checked: bool = false, dead: bool = false };

    /// The plan Connect held back while the connection times came in.
    fn connectNow(s: *Session) void {
        s.connect_at = 0;
        if (!s.active) return;
        _ = s.sendPlan(true);
        s.sendState();
    }

    /// The simple mode, once a second while the tunnel is up: what the
    /// group's checks found is kept with the servers; the server in use,
    /// once a real request went through it, becomes the one to keep; and
    /// when no server of the group carries traffic, the next ones of the
    /// list are brought.
    fn followPool(s: *Session, t: *tunnel.Tunnel, now_s: i64) void {
        const b = s.built orelse return;
        const checks = t.mainChecks();
        var news = false;
        var rebuild = false;
        if (checks.stamp != s.pool_stamp) {
            s.pool_stamp = checks.stamp;
            const n = @min(checks.len, b.cfg.main.len);
            // a group of the provider's is as good as its best server:
            // the failures first, then what works over them
            for ([_]bool{ false, true }) |ok| {
                for (checks.marks[0..n], b.cfg.main[0..n]) |m, i| {
                    if (m.state == .unknown or (m.state == .ok) != ok) continue;
                    const cost: u32 = if (ok and m.reply_ms != 0) @intCast(@min(m.cost(), std.math.maxInt(u32))) else 0;
                    news = s.state.recordCheck(b.ids[i], if (ok) .ok else .failed, cost, now_s) or news;
                }
            }
        }
        const in_use = routes.inUse(&b, t);
        if (in_use.server != 0 and t.mainVerified()) {
            if (s.all_dead or s.round_unix != 0) news = true;
            s.all_dead = false;
            s.round_unix = 0;
            if (s.state.settings.auto_server != in_use.server) {
                s.state.settings.auto_server = in_use.server;
                news = true;
                rebuild = true;
            }
        }
        if (checks.exhausted != s.pool_exhausted) {
            s.pool_exhausted = checks.exhausted;
            rebuild = s.nextBatch(&b, now_s) or rebuild;
            news = true;
        }
        if (news) s.save();
        if (rebuild) s.applyRoutes();
        if (news) s.sendState();
    }

    /// No server of the group carries traffic. True when the list has
    /// servers this round did not ask yet: they are the next group. When it
    /// has none, the whole list said no: the subscriptions are downloaded
    /// again (not more often than every ten minutes), and the group keeps
    /// trying its own servers, waiting longer each time.
    fn nextBatch(s: *Session, b: *const routes.Built, now_s: i64) bool {
        if (s.round_unix == 0) s.round_unix = now_s;
        // a server that did not even accept a connection was not asked for
        // a page: it said no all the same
        for (b.cfg.main) |i| _ = s.state.recordCheck(b.ids[i], .failed, 0, now_s);
        s.state.settings.auto_server = null;
        for (s.state.servers.items) |sv| {
            if (!sv.available or !sv.carried or sv.link.len == 0) continue;
            if (sv.check.state != .failed or sv.check.unix < s.round_unix) return true;
        }
        log.warn("no server of the list carries traffic", .{});
        s.round_unix = 0;
        s.all_dead = true;
        if (now_s - s.refetched >= refetch_s) {
            s.refetched = now_s;
            for (s.state.subs.items) |sub| {
                if (sub.url.len > 0) s.emit(.{ .ev = "fetch", .id = sub.id, .url = sub.url });
            }
        }
        return false;
    }

    const refetch_s = 600;

    /// A status a second while something moves or the window watches; one
    /// more when it stops (the speed falls to zero); then silence, so an
    /// idle VPN costs the phone nothing but this thread's sleep.
    fn tick(s: *Session) void {
        var last: Seen = .{};
        var quiet = true;
        while (!s.stopping.load(.acquire)) {
            s.io.sleep(.fromMilliseconds(1000), .awake) catch {};
            s.mutex.lockUncancelable(s.io);
            defer s.mutex.unlock(s.io);
            // the provider's refresh period (profile-update-interval)
            const now_s = Io.Clock.real.now(s.io).toSeconds();
            if (s.state.dueForRefresh(now_s)) |sub| s.emit(.{ .ev = "fetch", .id = sub.id, .url = sub.url });
            // the Russian list, once a day (a failed try waits an hour)
            if (s.state.settings.ru_direct and now_s - s.state.settings.ru_list_unix >= rulist.refresh_s and now_s - s.ru_tried >= 3600) {
                s.ru_tried = now_s;
                s.emit(.{ .ev = "fetch", .id = ru_fetch_id, .url = rulist.url });
            }
            if (s.state.settings.ru_apps and now_s - s.state.settings.ru_apps_unix >= rulist.refresh_s and now_s - s.ru_apps_tried >= 3600) {
                s.ru_apps_tried = now_s;
                s.emit(.{ .ev = "fetch", .id = ru_apps_fetch_id, .url = rulist.apps_url });
            }
            // Connect waited for the connection times long enough
            if (s.connect_at != 0 and (!s.probing or Io.Clock.awake.now(s.io).toMilliseconds() >= s.connect_at)) s.connectNow();
            const t = s.t orelse continue;
            if (s.state.settings.simple and !s.state.settings.standby) s.followPool(t, now_s);
            const b = s.built orelse continue;
            const in_use = routes.inUse(&b, t);
            const now: Seen = .{
                .down = t.meter.down.load(.monotonic),
                .sent = t.meter.up.load(.monotonic),
                .active = t.meter.active.load(.monotonic),
                .server = in_use.server,
                .member = in_use.member,
                .exit = in_use.exit,
                .switches = t.mainSwitches(),
                .standby = s.state.settings.standby,
                .checked = t.mainVerified(),
                .dead = s.all_dead,
            };
            // where it exits, once a request through it said: kept with the server
            if (in_use.server != 0 and s.state.recordExit(in_use.server, in_use.member, in_use.exit)) {
                s.save();
                s.sendState();
            }
            const fault = t.meter.fault.swap(.none, .monotonic);
            const moved = !std.meta.eql(now, last) or fault != .none;
            if (moved or !quiet or s.watching.load(.acquire)) s.emit(.{
                .ev = "status",
                .up = true,
                .standby = now.standby,
                .down = now.down,
                .sent = now.sent,
                .active = now.active,
                .server = now.server,
                .member = now.member,
                .exit = if (model.knownCountry(now.exit)) &now.exit else "",
                .switches = now.switches,
                .checked = now.checked,
                .dead = now.dead,
                .fault = @tagName(fault),
            });
            quiet = !moved;
            last = now;
        }
    }

    // ------------------------------------------------------------ who owns a flow

    fn findApp(ctx: *anyopaque, udp: bool, local: packet.Endpoint, remote: packet.Endpoint, buf: []u8) ?[]u8 {
        const s: *Session = @ptrCast(@alignCast(ctx));
        // every flow is treated alike: nobody needs to be asked
        if (!s.ask_owners.load(.acquire)) return null;
        const o = &s.owners;
        const now = Io.Clock.awake.now(s.io).toMilliseconds();
        o.mutex.lockUncancelable(s.io);
        defer o.mutex.unlock(s.io);
        if (o.closed) return null;
        if (o.cached(udp, local.port, now)) |k| return copyOut(buf, k.id[0..k.len]);
        const slot = for (&o.slots) |*sl| {
            if (sl.q == 0) break sl;
        } else return null;
        const q = o.next;
        o.next +%= 1;
        if (o.next == 0) o.next = 1;
        slot.* = .{ .q = q };
        defer slot.q = 0;

        var la: [48]u8 = undefined;
        var ra: [48]u8 = undefined;
        o.mutex.unlock(s.io);
        s.emit(.{ .ev = "owner", .q = q, .udp = udp, .la = addrText(&la, &local.addr), .lp = local.port, .ra = addrText(&ra, &remote.addr), .rp = remote.port });
        o.mutex.lockUncancelable(s.io);

        const deadline = now + Owners.wait_ms;
        while (!slot.done and !o.closed) {
            const left = deadline - Io.Clock.awake.now(s.io).toMilliseconds();
            if (left <= 0) break;
            o.cond.waitTimeout(s.io, &o.mutex, .{ .duration = .{ .raw = .fromMilliseconds(left), .clock = .awake } }) catch {};
        }
        if (!slot.done) return null;
        const id = slot.id[0..slot.len];
        o.remember(udp, local.port, now, id);
        return copyOut(buf, id);
    }

    fn copyOut(buf: []u8, id: []const u8) ?[]u8 {
        if (id.len == 0 or id.len > buf.len) return null;
        @memcpy(buf[0..id.len], id);
        return buf[0..id.len];
    }

    /// The shell's answer: the packages of the flow's owner (none when it
    /// does not know), kept as the identity chain the tunnel's rules read.
    fn answer(s: *Session, q: u32, apps: []const []const u8) void {
        const o = &s.owners;
        o.mutex.lockUncancelable(s.io);
        defer o.mutex.unlock(s.io);
        for (&o.slots) |*sl| {
            if (sl.q != q or q == 0) continue;
            var len: usize = 0;
            for (apps) |p| {
                if (p.len == 0 or len + p.len + 1 > sl.id.len) continue;
                if (len > 0) {
                    sl.id[len] = 0;
                    len += 1;
                }
                @memcpy(sl.id[len..][0..p.len], p);
                len += p.len;
            }
            sl.len = @intCast(len);
            sl.done = true;
            o.cond.broadcast(s.io);
            return;
        }
    }

    // ------------------------------------------------------------ latency

    const ProbeJob = struct {
        s: *Session,
        targets: []model.State.ProbeTarget,
        next: std.atomic.Value(usize) = .init(0),
        left: std.atomic.Value(usize),
        servers: [4]packet.Endpoint,
        servers_len: usize,
    };

    const probe_workers = 4;
    const probe_timeout_ms = 2500;

    /// Time to connect to every server, a few at a time. Our own sockets
    /// never enter the VPN, so this measures the servers themselves.
    fn probeAll(s: *Session) void {
        if (s.probing) return;
        // a group's servers each, so that its time is its best one's
        const targets = s.state.probeTargets(s.gpa) catch return;
        if (targets.len == 0) return s.gpa.free(targets);
        const job = s.gpa.create(ProbeJob) catch {
            for (targets) |t| s.gpa.free(t.host);
            return s.gpa.free(targets);
        };
        const n = @min(probe_workers, targets.len);
        job.* = .{ .s = s, .targets = targets, .left = .init(n), .servers = s.upstream, .servers_len = s.upstream_len };
        s.probing = true;
        for (0..n) |_| {
            const th = std.Thread.spawn(.{ .stack_size = core.sys.stackSize(256 * 1024) }, probeThread, .{job}) catch {
                finishWorker(job);
                continue;
            };
            th.detach();
        }
    }

    fn probeThread(job: *ProbeJob) void {
        const s = job.s;
        var resolver: dns.Resolver = .{ .gpa = s.gpa, .io = s.io, .servers = job.servers[0..job.servers_len] };
        defer resolver.deinit();
        while (true) {
            const i = job.next.fetchAdd(1, .monotonic);
            if (i >= job.targets.len) break;
            const tg = job.targets[i];
            const ms = probe(s.io, &resolver, tg.host, tg.port);
            s.mutex.lockUncancelable(s.io);
            s.state.recordPing(tg.id, tg.member, ms);
            s.mutex.unlock(s.io);
        }
        finishWorker(job);
    }

    fn finishWorker(job: *ProbeJob) void {
        if (job.left.fetchSub(1, .acq_rel) != 1) return;
        const s = job.s;
        for (job.targets) |tg| s.gpa.free(tg.host);
        s.gpa.free(job.targets);
        s.gpa.destroy(job);
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        s.probing = false;
        if (s.state.settings.simple) {
            // the order of the reserve follows the times; the server in use stays
            if (s.connect_at != 0) s.connectNow() else s.applyRoutes();
        } else if (s.t == null or s.state.settings.auto_server == null) {
            // "the fastest" is settled while nothing is carried: a connection
            // must not hop between servers because a measurement moved
            const id: ?u32 = if (s.state.fastest()) |sv| sv.id else null;
            if (id != s.state.settings.auto_server) {
                s.state.settings.auto_server = id;
                s.save();
                s.applyRoutes();
            }
        }
        s.sendState();
    }

    fn probe(io: Io, resolver: *dns.Resolver, host: []const u8, port: u16) ?u16 {
        const addr: packet.Addr = if (Io.net.IpAddress.parse(host, port)) |ip| blk: {
            const a, _ = core.sys.fromIpAddress(ip);
            break :blk a;
        } else |_| resolver.resolve(host) catch return null;
        const began = Io.Clock.awake.now(io).toMilliseconds();
        const stream = core.sys.connectTcp(&addr, port, .none, probe_timeout_ms) catch return null;
        stream.close(io);
        const ms = Io.Clock.awake.now(io).toMilliseconds() - began;
        return @intCast(std.math.clamp(ms, 1, 9999));
    }
};

fn hostOf(url: []const u8) []const u8 {
    const start = (std.mem.indexOf(u8, url, "://") orelse return url) + 3;
    var end = url.len;
    for (url[start..], start..) |ch, i| {
        if (ch == '/' or ch == '?' or ch == ':' or ch == '#') {
            end = i;
            break;
        }
    }
    const host = url[start..end];
    return if (host.len == 0) url else host;
}

/// An address the way java.net.InetAddress reads it.
fn addrText(buf: []u8, a: *const packet.Addr) []const u8 {
    if (packet.isV4(a)) return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ a[12], a[13], a[14], a[15] }) catch "";
    var w: Io.Writer = .fixed(buf);
    for (0..8) |i| {
        if (i > 0) w.writeByte(':') catch return "";
        w.print("{x}", .{std.mem.readInt(u16, a[i * 2 ..][0..2], .big)}) catch return "";
    }
    return w.buffered();
}

// ---------------------------------------------------------------- tests

const Shell = struct {
    fd: c.fd_t,
    buf: std.ArrayList(u8) = .empty,
    gpa: std.mem.Allocator,

    fn say(sh: *Shell, line: []const u8) void {
        _ = c.write(sh.fd, line.ptr, line.len);
        _ = c.write(sh.fd, "\n", 1);
    }

    /// The next message of kind `ev`; others before it are skipped.
    fn expect(sh: *Shell, ev: []const u8) !std.json.Parsed(std.json.Value) {
        while (true) {
            while (std.mem.indexOfScalar(u8, sh.buf.items, '\n')) |end| {
                const parsed = try std.json.parseFromSlice(std.json.Value, sh.gpa, sh.buf.items[0..end], .{ .allocate = .alloc_always });
                const rest = sh.buf.items.len - end - 1;
                std.mem.copyForwards(u8, sh.buf.items[0..rest], sh.buf.items[end + 1 ..]);
                sh.buf.shrinkRetainingCapacity(rest);
                if (std.mem.eql(u8, parsed.value.object.get("ev").?.string, ev)) return parsed;
                parsed.deinit();
            }
            if (!core.sys.waitFd(sh.fd, false, 5000)) return error.Timeout;
            var chunk: [4096]u8 = undefined;
            const n = c.read(sh.fd, &chunk, chunk.len);
            if (n <= 0) return error.Closed;
            try sh.buf.appendSlice(sh.gpa, chunk[0..@intCast(n)]);
        }
    }

    /// Skip states until one has (or no longer has) a rule for `app`:
    /// states from earlier commands may still be on their way.
    fn untilRule(sh: *Shell, app: []const u8, present: bool) !void {
        while (true) {
            const st = try sh.expect("state");
            defer st.deinit();
            var found = false;
            for (st.value.object.get("rules").?.array.items) |r| {
                if (std.mem.eql(u8, r.object.get("app").?.string, app)) found = true;
            }
            if (found == present) return;
        }
    }
};

const test_link = "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:9?type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.microsoft.com&pbk=jFuNsxsFdIt0Xig5jM1PAOIpJPKvJg9nU2PAMD5dPm8&sid=ab12#NL";

test "the shell's side of a session: keys, rules, plans" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];

    var fds: [2]c.fd_t = undefined;
    try std.testing.expectEqual(0, c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &fds));
    var s: Session = .init(gpa, io, fds[0]);
    defer s.deinit();
    const th = try std.Thread.spawn(.{}, Session.run, .{&s});
    // the session ends before its state goes, also when an expectation fails
    var ended = false;
    defer if (!ended) {
        _ = c.close(fds[1]);
        th.join();
        _ = c.close(fds[0]);
    };
    var sh: Shell = .{ .fd = fds[1], .gpa = gpa };
    defer sh.buf.deinit(gpa);
    var line: [1024]u8 = undefined;

    sh.say(try std.fmt.bufPrint(&line, "{{\"cmd\":\"init\",\"dir\":\"{s}\"}}", .{dir}));
    {
        // a new installation starts in the simple mode
        const st = try sh.expect("state");
        defer st.deinit();
        try std.testing.expect(st.value.object.get("simple").?.bool);
    }
    // this test is about the full one
    sh.say("{\"cmd\":\"set\",\"key\":\"simple\",\"on\":false}");
    {
        const st = try sh.expect("state");
        defer st.deinit();
        try std.testing.expect(!st.value.object.get("simple").?.bool);
    }

    sh.say("{\"cmd\":\"add\",\"text\":\"" ++ test_link ++ "\\nwireguard://x\"}");
    {
        const n = try sh.expect("note");
        defer n.deinit();
        try std.testing.expectEqualStrings("added", n.value.object.get("kind").?.string);
        try std.testing.expectEqual(1, n.value.object.get("n").?.integer);
    }
    {
        const st = try sh.expect("state");
        defer st.deinit();
        const sv = st.value.object.get("servers").?.array.items[0].object;
        try std.testing.expectEqualStrings("NL", sv.get("name").?.string);
        try std.testing.expect(sv.get("ok").?.bool);
        // the secrets stay in the core
        try std.testing.expect(sv.get("link") == null);
        // not seen at its exit yet: the country its name says
        try std.testing.expect(!sv.get("seen").?.bool);
        try std.testing.expectEqualStrings(sv.get("said").?.string, sv.get("cc").?.string);
        try std.testing.expect(st.value.object.get("exitcheck").?.bool);
    }

    // off: nothing to set up
    sh.say("{\"cmd\":\"rule\",\"app\":\"org.direct\",\"route\":\"direct\"}");
    sh.say("{\"cmd\":\"rule\",\"app\":\"org.held\",\"route\":\"vpn\"}");
    sh.say("{\"cmd\":\"connect\"}");
    {
        const p = try sh.expect("plan");
        defer p.deinit();
        try std.testing.expect(p.value.object.get("need").?.bool);
        try std.testing.expect(!p.value.object.get("standby").?.bool);
        try std.testing.expectEqual(0, p.value.object.get("only").?.array.items.len);
        try std.testing.expectEqualStrings("org.direct", p.value.object.get("except").?.array.items[0].string);
    }

    // a TUN that carries nothing: the tunnel starts and reports
    var tun: [2]c.fd_t = undefined;
    try std.testing.expectEqual(0, c.socketpair(c.AF.UNIX, c.SOCK.DGRAM, 0, &tun));
    defer _ = c.close(tun[1]);
    sh.say(try std.fmt.bufPrint(&line, "{{\"cmd\":\"up\",\"fd\":{d},\"mtu\":1500}}", .{tun[0]}));
    {
        const st = try sh.expect("status");
        defer st.deinit();
        try std.testing.expect(st.value.object.get("up").?.bool);
        try std.testing.expect(st.value.object.get("server").?.integer != 0);
        // a server that carries nothing says nothing of where it exits
        try std.testing.expectEqualStrings("", st.value.object.get("exit").?.string);
    }

    // a rule the VpnService must reflect ends in a new plan
    sh.say("{\"cmd\":\"rule\",\"app\":\"org.other\",\"route\":\"direct\"}");
    {
        const p = try sh.expect("plan");
        defer p.deinit();
        try std.testing.expectEqual(2, p.value.object.get("except").?.array.items.len);
    }

    // a rule that differs inside the tunnel: from now on flows are asked
    // about, without a new TUN
    try std.testing.expect(!s.ask_owners.load(.acquire));
    sh.say("{\"cmd\":\"rule\",\"app\":\"org.blocked\",\"route\":\"block\"}");
    try sh.untilRule("org.blocked", true);
    try std.testing.expect(s.ask_owners.load(.acquire));
    sh.say("{\"cmd\":\"rule\",\"app\":\"org.blocked\",\"route\":\"default\"}");
    try sh.untilRule("org.blocked", false);
    try std.testing.expect(!s.ask_owners.load(.acquire));

    // the DPI bypass is done in the tunnel: that application stays in the
    // VPN, and flows are asked about
    sh.say("{\"cmd\":\"rule\",\"app\":\"org.direct\",\"route\":\"dpi\"}");
    {
        const p = try sh.expect("plan");
        defer p.deinit();
        try std.testing.expectEqual(1, p.value.object.get("except").?.array.items.len);
    }
    // the shell sets the VpnService up anew for the plan
    var tun2: [2]c.fd_t = undefined;
    try std.testing.expectEqual(0, c.socketpair(c.AF.UNIX, c.SOCK.DGRAM, 0, &tun2));
    defer _ = c.close(tun2[1]);
    sh.say(try std.fmt.bufPrint(&line, "{{\"cmd\":\"up\",\"fd\":{d},\"mtu\":1500}}", .{tun2[0]}));
    (try sh.expect("status")).deinit();
    try std.testing.expect(s.ask_owners.load(.acquire));
    sh.say("{\"cmd\":\"rule\",\"app\":\"org.direct\",\"route\":\"direct\"}");
    (try sh.expect("plan")).deinit();

    // a site: in the state, and with the default going direct everything
    // still enters the VPN, where the site is seen
    sh.say("{\"cmd\":\"set\",\"key\":\"default\",\"value\":\"direct\"}");
    {
        const p = try sh.expect("plan");
        defer p.deinit();
        // only the applications with a rule for the VPN
        try std.testing.expect(p.value.object.get("only").?.array.items.len > 0);
    }
    sh.say("{\"cmd\":\"site\",\"name\":\"*.YouTube.com\",\"route\":\"vpn\"}");
    {
        const p = try sh.expect("plan");
        defer p.deinit();
        try std.testing.expectEqual(0, p.value.object.get("only").?.array.items.len);
    }
    {
        const st = try sh.expect("state");
        defer st.deinit();
        const sites = st.value.object.get("sites").?.array.items;
        try std.testing.expectEqual(1, sites.len);
        try std.testing.expectEqualStrings("youtube.com", sites[0].object.get("name").?.string);
        try std.testing.expectEqualStrings("vpn", sites[0].object.get("route").?.string);
    }
    sh.say("{\"cmd\":\"unsite\",\"name\":\"youtube.com\"}");
    {
        const p = try sh.expect("plan");
        defer p.deinit();
        try std.testing.expect(p.value.object.get("only").?.array.items.len > 0);
    }
    sh.say("{\"cmd\":\"set\",\"key\":\"default\",\"value\":\"vpn\"}");
    (try sh.expect("plan")).deinit();

    // disconnect: the application that may only use the VPN stays held
    sh.say("{\"cmd\":\"disconnect\"}");
    {
        const p = try sh.expect("plan");
        defer p.deinit();
        try std.testing.expect(p.value.object.get("need").?.bool);
        try std.testing.expect(p.value.object.get("standby").?.bool);
        try std.testing.expectEqualStrings("org.held", p.value.object.get("only").?.array.items[0].string);
    }
    // without the guard nothing is needed
    sh.say("{\"cmd\":\"set\",\"key\":\"guard\",\"on\":false}");
    sh.say("{\"cmd\":\"disconnect\"}");
    {
        const p = try sh.expect("plan");
        defer p.deinit();
        try std.testing.expect(!p.value.object.get("need").?.bool);
    }
    sh.say("{\"cmd\":\"down\"}");
    // reports from before the TUN went may still be on their way
    while (true) {
        const st = try sh.expect("status");
        defer st.deinit();
        if (!st.value.object.get("up").?.bool) break;
    }

    _ = c.close(fds[1]);
    th.join();
    _ = c.close(fds[0]);
    ended = true;

    // what was set survives
    var again: model.State = .init(gpa);
    defer again.deinit();
    try std.testing.expect(try core.store.load(gpa, io, dir, &again));
    try std.testing.expectEqual(1, again.servers.items.len);
    try std.testing.expectEqual(3, again.apps.items.len); // the one back on "default" is no rule
    try std.testing.expect(!again.settings.protect_when_off);
}

test "an address added twice is one subscription, downloaded again" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];

    var fds: [2]c.fd_t = undefined;
    try std.testing.expectEqual(0, c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &fds));
    var s: Session = .init(gpa, io, fds[0]);
    defer s.deinit();
    const th = try std.Thread.spawn(.{}, Session.run, .{&s});
    defer {
        _ = c.close(fds[1]);
        th.join();
        _ = c.close(fds[0]);
    }
    var sh: Shell = .{ .fd = fds[1], .gpa = gpa };
    defer sh.buf.deinit(gpa);
    var line: [1024]u8 = undefined;

    sh.say(try std.fmt.bufPrint(&line, "{{\"cmd\":\"init\",\"dir\":\"{s}\"}}", .{dir}));
    (try sh.expect("state")).deinit();

    // typed, or from a blackwall:// link (the shell takes the address out of it)
    sh.say("{\"cmd\":\"add\",\"text\":\"https://example.invalid/s/token\"}");
    const first = try sh.expect("fetch");
    defer first.deinit();
    const id = first.value.object.get("id").?.integer;
    try std.testing.expectEqualStrings("https://example.invalid/s/token", first.value.object.get("url").?.string);

    sh.say("{\"cmd\":\"add\",\"text\":\" https://example.invalid/s/token\\n\"}");
    const second = try sh.expect("fetch");
    defer second.deinit();
    try std.testing.expectEqual(id, second.value.object.get("id").?.integer);

    // another address is another subscription
    sh.say("{\"cmd\":\"add\",\"text\":\"https://example.invalid/s/other\"}");
    const third = try sh.expect("fetch");
    defer third.deinit();
    try std.testing.expect(third.value.object.get("id").?.integer != id);

    sh.say("{\"cmd\":\"state\"}");
    while (true) {
        const st = try sh.expect("state");
        defer st.deinit();
        const subs = st.value.object.get("subs").?.array.items;
        if (subs.len < 2) continue;
        try std.testing.expectEqual(2, subs.len);
        break;
    }
}

test "an owner's answer reaches the flow that asked; no answer is no owner" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var fds: [2]c.fd_t = undefined;
    try std.testing.expectEqual(0, c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &fds));
    defer _ = c.close(fds[0]);
    var s: Session = .init(gpa, io, fds[0]);
    defer s.deinit();
    const th = try std.Thread.spawn(.{}, Session.run, .{&s});
    var ended = false;
    defer if (!ended) {
        _ = c.close(fds[1]);
        th.join();
    };
    var sh: Shell = .{ .fd = fds[1], .gpa = gpa };
    defer sh.buf.deinit(gpa);
    s.owners.closed = false;
    s.ask_owners.store(true, .release);

    const Ask = struct {
        fn f(ss: *Session, port: u16, out: *?[]u8, buf: []u8) void {
            out.* = Session.findApp(ss, false, .{ .addr = packet.v4(.{ 10, 0, 0, 2 }), .port = port }, .{ .addr = packet.v4(.{ 1, 2, 3, 4 }), .port = 443 }, buf);
        }
    }.f;
    var buf: [256]u8 = undefined;
    var got: ?[]u8 = null;
    const asker = try std.Thread.spawn(.{}, Ask, .{ &s, 4000, &got, &buf });
    var line: [128]u8 = undefined;
    {
        const q = try sh.expect("owner");
        defer q.deinit();
        try std.testing.expectEqualStrings("10.0.0.2", q.value.object.get("la").?.string);
        try std.testing.expectEqual(4000, q.value.object.get("lp").?.integer);
        sh.say(try std.fmt.bufPrint(&line, "{{\"cmd\":\"owner\",\"q\":{d},\"apps\":[\"org.a\",\"org.b\"]}}", .{q.value.object.get("q").?.integer}));
    }
    asker.join();
    try std.testing.expectEqualStrings("org.a\x00org.b", got.?);

    // the same source port again: answered from memory, nothing is asked
    got = null;
    Ask(&s, 4000, &got, &buf);
    try std.testing.expectEqualStrings("org.a\x00org.b", got.?);

    // a shell that does not answer: the flow goes on as nobody's
    got = buf[0..1];
    Ask(&s, 4001, &got, &buf);
    try std.testing.expect(got == null);

    _ = c.close(fds[1]);
    th.join();
    ended = true;
}

test "the simple mode: Russian applications stay outside the VPN, Connect needs no choice" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];

    var fds: [2]c.fd_t = undefined;
    try std.testing.expectEqual(0, c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &fds));
    var s: Session = .init(gpa, io, fds[0]);
    defer s.deinit();
    const th = try std.Thread.spawn(.{}, Session.run, .{&s});
    defer {
        _ = c.close(fds[1]);
        th.join();
        _ = c.close(fds[0]);
    }
    var sh: Shell = .{ .fd = fds[1], .gpa = gpa };
    defer sh.buf.deinit(gpa);
    var line: [1024]u8 = undefined;

    sh.say(try std.fmt.bufPrint(&line, "{{\"cmd\":\"init\",\"dir\":\"{s}\"}}", .{dir}));
    (try sh.expect("state")).deinit();
    sh.say("{\"cmd\":\"installed\",\"apps\":[\"ru.sberbankmobile\",\"com.android.chrome\",\"com.yandex.browser\",\"ru.ozon.app.android\"]}");
    {
        const st = try sh.expect("state");
        defer st.deinit();
        try std.testing.expectEqual(2, st.value.object.get("outside").?.array.items.len);
        try std.testing.expect(st.value.object.get("ruapps").?.bool);
    }
    // a rule of the user's own wins over the list
    sh.say("{\"cmd\":\"rule\",\"app\":\"ru.ozon.app.android\",\"route\":\"vpn\"}");
    try sh.untilRule("ru.ozon.app.android", true);
    sh.say("{\"cmd\":\"add\",\"text\":\"" ++ test_link ++ "\"}");
    (try sh.expect("note")).deinit();
    // no server is known to work: Connect asks for the connection times
    // first, and the plan follows them
    sh.say("{\"cmd\":\"connect\"}");
    {
        const p = try sh.expect("plan");
        defer p.deinit();
        try std.testing.expect(p.value.object.get("need").?.bool);
        const except = p.value.object.get("except").?.array.items;
        try std.testing.expectEqual(1, except.len);
        try std.testing.expectEqualStrings("ru.sberbankmobile", except[0].string);
    }
    var tun: [2]c.fd_t = undefined;
    try std.testing.expectEqual(0, c.socketpair(c.AF.UNIX, c.SOCK.DGRAM, 0, &tun));
    defer _ = c.close(tun[1]);
    sh.say(try std.fmt.bufPrint(&line, "{{\"cmd\":\"up\",\"fd\":{d},\"mtu\":1500}}", .{tun[0]}));
    {
        const st = try sh.expect("status");
        defer st.deinit();
        try std.testing.expect(st.value.object.get("up").?.bool);
        // nothing went through the server yet
        try std.testing.expect(!st.value.object.get("checked").?.bool);
        try std.testing.expect(!st.value.object.get("dead").?.bool);
    }
    // the list off: nobody is left out
    sh.say("{\"cmd\":\"set\",\"key\":\"ruapps\",\"on\":false}");
    {
        const p = try sh.expect("plan");
        defer p.deinit();
        try std.testing.expectEqual(0, p.value.object.get("except").?.array.items.len);
    }
}

test "the simple mode comes once over an older configuration, and a switch off is kept" {
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    {
        // what a version without the mode left: a server chosen by hand
        var old: core.model.State = .init(gpa);
        defer old.deinit();
        const sb = try old.addSubscription("Keys", "");
        const sv = try old.addServer(sb.id, .{ .name = "NL", .host = "nl.example", .port = 443, .protocol = .vless, .security = .reality });
        old.settings.selected_server = sv.id;
        try core.store.save(gpa, io, dir, &old);
    }
    for ([_]bool{ true, false }) |simple| {
        var fds: [2]c.fd_t = undefined;
        try std.testing.expectEqual(0, c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &fds));
        var s: Session = .init(gpa, io, fds[0]);
        defer s.deinit();
        const th = try std.Thread.spawn(.{}, Session.run, .{&s});
        defer {
            _ = c.close(fds[1]);
            th.join();
            _ = c.close(fds[0]);
        }
        var sh: Shell = .{ .fd = fds[1], .gpa = gpa };
        defer sh.buf.deinit(gpa);
        var line: [1024]u8 = undefined;
        sh.say(try std.fmt.bufPrint(&line, "{{\"cmd\":\"init\",\"dir\":\"{s}\"}}", .{dir}));
        {
            const st = try sh.expect("state");
            defer st.deinit();
            try std.testing.expectEqual(simple, st.value.object.get("simple").?.bool);
        }
        // the choice made in the full window is still there
        try std.testing.expect(s.state.settings.selected_server != null);
        if (!simple) break;
        sh.say("{\"cmd\":\"set\",\"key\":\"simple\",\"on\":false}");
        const st = try sh.expect("state");
        defer st.deinit();
        try std.testing.expect(!st.value.object.get("simple").?.bool);
    }
}

test "the simple mode: when no server of the group works the next ones come, and a whole round ends in a wait" {
    const gpa = std.testing.allocator;
    // nobody listens: what the session says goes nowhere
    var s: Session = .init(gpa, std.testing.io, -1);
    defer s.deinit();
    const sub = try s.state.addSubscription("t", "");
    const tpl = "vless://11111111-2222-3333-4444-555555555555@s{d}.example:443?type=tcp&security=reality&flow=xtls-rprx-vision&sni=www.microsoft.com&pbk=jFuNsxsFdIt0Xig5jM1PAOIpJPKvJg9nU2PAMD5dPm8&sid=ab12#X";
    var link: [256]u8 = undefined;
    var host: [32]u8 = undefined;
    for (0..15) |i| _ = try s.state.addServer(sub.id, .{ .name = "x", .host = try std.fmt.bufPrint(&host, "s{d}.example", .{i}), .port = 443, .protocol = .vless, .link = try std.fmt.bufPrint(&link, tpl, .{i}) });
    s.state.settings.simple = true;
    s.state.settings.auto_server = s.state.servers.items[0].id;

    var b = try routes.build(gpa, &s.state, "");
    try std.testing.expectEqual(core.failover.max_members, b.cfg.main.len);
    // the eleven said no: four are left to ask
    try std.testing.expect(s.nextBatch(&b, 1000));
    try std.testing.expect(s.state.settings.auto_server == null and !s.all_dead);
    b.deinit();
    b = try routes.build(gpa, &s.state, "");
    defer b.deinit();
    for (b.cfg.main[0..4]) |i| try std.testing.expect(s.state.serverById(b.ids[i]).?.check.state == .unknown);
    // they say no as well: the whole list did
    try std.testing.expect(!s.nextBatch(&b, 1010));
    try std.testing.expect(s.all_dead);
    try std.testing.expectEqual(0, s.round_unix);
    // the next round asks everybody again, the longest silent first
    try std.testing.expect(s.nextBatch(&b, 1300));
}

test "the simple mode against real servers: the one that carries traffic is found and kept" {
    // BLACKWALL_POOL_E2E: links, one a line, of which only the one named
    // GOOD works (a local Xray, say); skipped without it.
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const env = std.c.getenv("BLACKWALL_POOL_E2E") orelse return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];

    var fds: [2]c.fd_t = undefined;
    try std.testing.expectEqual(0, c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &fds));
    var s: Session = .init(gpa, io, fds[0]);
    defer s.deinit();
    const th = try std.Thread.spawn(.{}, Session.run, .{&s});
    defer {
        _ = c.close(fds[1]);
        th.join();
        _ = c.close(fds[0]);
    }
    var sh: Shell = .{ .fd = fds[1], .gpa = gpa };
    defer sh.buf.deinit(gpa);
    var line: [8192]u8 = undefined;

    sh.say(try std.fmt.bufPrint(&line, "{{\"cmd\":\"init\",\"dir\":\"{s}\"}}", .{dir}));
    (try sh.expect("state")).deinit();
    const add = try std.json.Stringify.valueAlloc(gpa, .{ .cmd = "add", .text = std.mem.span(env) }, .{});
    defer gpa.free(add);
    sh.say(add);
    (try sh.expect("note")).deinit();
    sh.say("{\"cmd\":\"connect\"}");
    (try sh.expect("plan")).deinit();
    var tun: [2]c.fd_t = undefined;
    try std.testing.expectEqual(0, c.socketpair(c.AF.UNIX, c.SOCK.DGRAM, 0, &tun));
    defer _ = c.close(tun[1]);
    sh.say(try std.fmt.bufPrint(&line, "{{\"cmd\":\"up\",\"fd\":{d},\"mtu\":1500}}", .{tun[0]}));
    sh.say("{\"cmd\":\"watch\",\"on\":true}");
    const began = Io.Clock.awake.now(io).toMilliseconds();
    const server: u32 = while (true) {
        const st = try sh.expect("status");
        defer st.deinit();
        if (st.value.object.get("checked").?.bool) break @intCast(st.value.object.get("server").?.integer);
        if (Io.Clock.awake.now(io).toMilliseconds() - began > 90_000) return error.Timeout;
    };
    std.debug.print("a working server was in use after {d} ms\n", .{Io.Clock.awake.now(io).toMilliseconds() - began});
    s.mutex.lockUncancelable(io);
    defer s.mutex.unlock(io);
    const sv = s.state.serverById(server).?;
    try std.testing.expectEqualStrings("GOOD", sv.name);
    try std.testing.expect(sv.check.state == .ok);
    for (s.state.servers.items) |other| {
        std.debug.print("{s}: {t}, connects in {?d} ms\n", .{ other.name, other.check.state, other.ping_ms });
        if (other.id != server) try std.testing.expect(other.check.state != .ok);
    }
}
