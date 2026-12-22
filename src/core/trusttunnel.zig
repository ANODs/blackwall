//! TrustTunnel outbound, AdGuard's open VPN protocol (tt:// links): the
//! link, the ClientHello random a server may check, the HTTP/2 CONNECT
//! stream a flow rides in, and the UDP framing.
//!
//! A connection is TLS with Chrome's ClientHello and ALPN h2 (http/1.1
//! offered too, as Chrome and the official client do), then HTTP/2. A TCP
//! flow gets one stream: CONNECT to the destination with the link's user
//! and password (`proxy-authorization: Basic`), and after a 200 the stream
//! is the TCP connection both ways. UDP is one CONNECT to the pseudo-host
//! `_udp2`, whose stream carries datagrams framed with both ends' addresses.
//! Flows share connections, as in the official client (mux.zig); the server
//! takes one connection per flow as well (`Conn`), which is how a server is
//! checked.
//!
//! A server may also check the ClientHello's random (its rules.toml): with
//! an auth key it must be R || AES-128(HKDF-SHA256(key, salt R, "tls13
//! encryption context"), first half of SHA-256(SNI)) for 16 random bytes R;
//! with a prefix it must start with that prefix under its mask. A
//! connection that fails the check is dropped during the handshake.
//!
//! Sources: TrustTunnel's DEEP_LINK.md (version 2) and PROTOCOL.md (1.0);
//! where they are silent, the endpoint (lib/src/rules.rs,
//! http_udp_codec.rs, http_downstream.rs) and the client
//! (net/src/tls_client_random_auth_key.cpp, trusttunnel/src/client.cpp).

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const h2 = @import("h2.zig");
const outbound = @import("outbound.zig");

const Target = outbound.Target;
const Text = outbound.Text;

// ---------------------------------------------------------------- link

pub const max_pins = 4;

/// A TrustTunnel server as its link describes it. `host` points into the
/// host passed to `fromLink`; everything else is kept by value.
pub const TrustTunnel = struct {
    host: []const u8,
    port: u16,
    /// SNI: the link's custom SNI, else its hostname
    tls: outbound.Tls,
    /// The name the certificate must carry when a custom SNI is sent (the
    /// hostname); empty: the SNI.
    verify_name: Text(255) = .{},
    user: Text(255) = .{},
    password: Text(255) = .{},
    /// client_random_auth_key, decoded
    auth_key: [64]u8 = undefined,
    auth_key_len: u8 = 0,
    /// client_random_prefix, decoded, and its mask (all ones without one)
    prefix: [32]u8 = undefined,
    mask: [32]u8 = undefined,
    prefix_len: u8 = 0,
    /// SHA-256 of the certificates the link carries (a self-signed server's)
    pins: [max_pins][32]u8 = undefined,
    pin_count: u8 = 0,
    /// Where names that UDP goes to are resolved, through the server: the
    /// link's first plain IPv4 DNS upstream.
    dns: [4]u8 = .{ 1, 1, 1, 1 },

    pub fn verifyName(t: *const TrustTunnel) ?[]const u8 {
        return if (t.verify_name.len > 0) t.verify_name.slice() else null;
    }

    pub fn pinned(t: *const TrustTunnel) []const [32]u8 {
        return t.pins[0..t.pin_count];
    }

    /// The random of a new ClientHello, when the server checks it.
    pub fn clientRandom(t: *const TrustTunnel, io: Io) ?[32]u8 {
        var r: [32]u8 = undefined;
        io.random(&r);
        if (t.auth_key_len > 0) return authRandom(t.auth_key[0..t.auth_key_len], t.tls.server_name.slice(), r[0..16].*);
        if (t.prefix_len == 0) return null;
        for (r[0..t.prefix_len], t.prefix[0..t.prefix_len], t.mask[0..t.prefix_len]) |*b, p, m| b.* = (b.* & ~m) | (p & m);
        return r;
    }

    /// The `proxy-authorization` value: Basic, user:password in base64.
    pub fn authorization(t: *const TrustTunnel, buf: *[auth_max]u8) []const u8 {
        var plain: [255 + 1 + 255]u8 = undefined;
        const up = std.fmt.bufPrint(&plain, "{s}:{s}", .{ t.user.slice(), t.password.slice() }) catch unreachable;
        @memcpy(buf[0..6], "Basic ");
        return buf[0 .. 6 + std.base64.standard.Encoder.encode(buf[6..], up).len];
    }
};

pub const auth_max = 6 + std.base64.standard.Encoder.calcSize(255 + 1 + 255);

/// A ClientHello random that a server holding `key` accepts for `sni`:
/// `salt`, then the first half of SHA-256(sni) under AES-128 with a key
/// HKDF-SHA256 derives from `key` and `salt`.
pub fn authRandom(key: []const u8, sni: []const u8, salt: [16]u8) [32]u8 {
    const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
    var k: [16]u8 = undefined;
    Hkdf.expand(&k, "tls13 encryption context", Hkdf.extract(&salt, key));
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(sni, &digest, .{});
    var out: [32]u8 = undefined;
    out[0..16].* = salt;
    std.crypto.core.aes.Aes128.initEnc(k).encrypt(out[16..32], digest[0..16]);
    return out;
}

pub const LinkError = error{
    NotTrustTunnel,
    /// The payload does not decode, is of a newer version, or names no
    /// server (a link that only points at a subscription).
    BadLink,
    /// no user or password
    BadPassword,
};

/// The longest payload read: the spec asks for links of 8 KiB.
pub const link_max = 8 * 1024;

const tag_version = 0x00;
const tag_hostname = 0x01;
const tag_address = 0x02;
const tag_custom_sni = 0x03;
const tag_username = 0x05;
const tag_password = 0x06;
const tag_certificate = 0x08;
const tag_prefix = 0x0b;
const tag_name = 0x0c;
const tag_dns = 0x0d;
const tag_auth_key = 0x0f;
const max_version = 2;

/// What of a `tt://?<payload>` link this build can carry. `host` and
/// `port` are the server's, already taken from the link (`linkSummary`).
/// The link's protocol choice (HTTP/3) and anti-DPI flag are not taken:
/// the connection is always HTTP/2 over TCP, which every endpoint serves
/// next to HTTP/3. Its skip_verification flag is not either: the
/// certificate is always checked, against the system's roots or one the
/// link carries.
pub fn fromLink(link: []const u8, host: []const u8, port: u16) LinkError!TrustTunnel {
    if (!isLink(link)) return error.NotTrustTunnel;
    var buf: [link_max]u8 = undefined;
    const p = payload(link, &buf) orelse return error.BadLink;
    var out: TrustTunnel = .{ .host = host, .port = port, .tls = .{ .alpn = .h2_http11 } };
    var hostname: []const u8 = "";
    var sni: []const u8 = "";
    var it: Fields = .{ .b = p };
    while (try it.next()) |f| switch (f.tag) {
        tag_version => {
            var i: usize = 0;
            if (try varint(f.value, &i) > max_version) return error.BadLink;
        },
        tag_hostname => hostname = f.value,
        tag_custom_sni => sni = f.value,
        tag_username => if (!put(255, &out.user, f.value)) return error.BadPassword,
        tag_password => if (!put(255, &out.password, f.value)) return error.BadPassword,
        tag_certificate => out.pin_count = pinChain(f.value, &out.pins),
        tag_prefix => if (!setPrefix(&out, f.value)) return error.BadLink,
        tag_auth_key => {
            const n = hexInto(&out.auth_key, f.value) orelse return error.BadLink;
            out.auth_key_len = @intCast(n);
        },
        tag_dns => if (firstIp4(f.value)) |a| {
            out.dns = a;
        },
        else => {},
    };
    if (hostname.len == 0) return error.BadLink;
    if (out.user.len == 0 or out.password.len == 0) return error.BadPassword;
    if (!put(255, &out.tls.server_name, if (sni.len > 0) sni else hostname)) return error.BadLink;
    if (sni.len > 0 and !put(255, &out.verify_name, hostname)) return error.BadLink;
    return out;
}

pub fn isLink(link: []const u8) bool {
    return std.ascii.startsWithIgnoreCase(link, "tt://");
}

pub const Summary = struct {
    host: []const u8,
    port: u16,
    /// the link's display name, empty when it has none
    name: []const u8,
};

/// The server a link names, for the list: its first address (relays
/// left out) and its name. Slices point into `buf`.
pub fn linkSummary(link: []const u8, buf: *[link_max]u8) ?Summary {
    if (!isLink(link)) return null;
    const p = payload(link, buf) orelse return null;
    var out: Summary = .{ .host = "", .port = 443, .name = "" };
    var it: Fields = .{ .b = p };
    while (it.next() catch return null) |f| switch (f.tag) {
        tag_address => if (out.host.len == 0) {
            if (parseAddress(f.value)) |a| {
                out.host = a.host;
                out.port = a.port;
            }
        },
        tag_name => out.name = f.value,
        else => {},
    };
    return if (out.host.len > 0) out else null;
}

/// "host:port", "[v6]:port", or a host alone (port 443). A relay ("|...")
/// is not a server of its own.
fn parseAddress(text: []const u8) ?struct { host: []const u8, port: u16 } {
    if (text.len == 0 or text[0] == '|') return null;
    var host = text;
    var port: u16 = 443;
    if (text[0] == '[') {
        const close = std.mem.indexOfScalar(u8, text, ']') orelse return null;
        host = text[1..close];
        const rest = text[close + 1 ..];
        if (rest.len > 0) {
            if (rest[0] != ':') return null;
            port = std.fmt.parseInt(u16, rest[1..], 10) catch return null;
        }
    } else if (std.mem.lastIndexOfScalar(u8, text, ':')) |c| {
        // more than one colon and no brackets: an IPv6 address alone
        if (std.mem.indexOfScalar(u8, text, ':') == c) {
            host = text[0..c];
            port = std.fmt.parseInt(u16, text[c + 1 ..], 10) catch return null;
        }
    }
    if (host.len == 0 or port == 0) return null;
    return .{ .host = host, .port = port };
}

/// The TLV payload: base64 after "tt://?" (URL-safe, unpadded; the
/// standard alphabet and padding are taken too), decoded into `buf`.
fn payload(link: []const u8, buf: *[link_max]u8) ?[]const u8 {
    var rest = link["tt://".len..];
    if (rest.len > 0 and rest[0] == '?') rest = rest[1..];
    // a name some apps put after the link
    if (std.mem.indexOfScalar(u8, rest, '#')) |i| rest = rest[0..i];
    var acc: u32 = 0;
    var bits: u5 = 0;
    var n: usize = 0;
    for (rest) |c| {
        const v: u32 = switch (c) {
            'A'...'Z' => c - 'A',
            'a'...'z' => c - 'a' + 26,
            '0'...'9' => c - '0' + 52,
            '-', '+' => 62,
            '_', '/' => 63,
            '=', ' ', '\t', '\r', '\n' => continue,
            else => return null,
        };
        acc = acc << 6 | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n == buf.len) return null;
            buf[n] = @truncate(acc >> bits);
            n += 1;
            acc &= (@as(u32, 1) << bits) - 1;
        }
    }
    return if (n > 0) buf[0..n] else null;
}

const Field = struct { tag: u64, value: []const u8 };

/// Tag, length, value; tag and length are QUIC variable-length integers.
const Fields = struct {
    b: []const u8,
    i: usize = 0,

    fn next(f: *Fields) error{BadLink}!?Field {
        if (f.i == f.b.len) return null;
        const tag = try varint(f.b, &f.i);
        const len = try varint(f.b, &f.i);
        if (len > f.b.len - f.i) return error.BadLink;
        const value = f.b[f.i..][0..@intCast(len)];
        f.i += value.len;
        return .{ .tag = tag, .value = value };
    }
};

/// RFC 9000 16: the top two bits of the first byte give the length.
fn varint(b: []const u8, i: *usize) error{BadLink}!u64 {
    if (i.* >= b.len) return error.BadLink;
    const n = @as(usize, 1) << @intCast(b[i.*] >> 6);
    if (b.len - i.* < n) return error.BadLink;
    var v: u64 = b[i.*] & 0x3f;
    for (b[i.* + 1 .. i.* + n]) |c| v = v << 8 | c;
    i.* += n;
    return v;
}

fn put(comptime cap: usize, t: *Text(cap), s: []const u8) bool {
    if (s.len > cap) return false;
    @memcpy(t.buf[0..s.len], s);
    t.len = @intCast(s.len);
    return true;
}

/// Hex text into `out`; null if it is not hex, is empty or does not fit.
fn hexInto(out: []u8, text: []const u8) ?usize {
    if (text.len == 0 or text.len % 2 != 0 or text.len / 2 > out.len) return null;
    return (std.fmt.hexToBytes(out, text) catch return null).len;
}

/// "prefix[/mask]", both hex.
fn setPrefix(t: *TrustTunnel, text: []const u8) bool {
    const slash = std.mem.indexOfScalar(u8, text, '/');
    const p = hexInto(&t.prefix, text[0 .. slash orelse text.len]) orelse return false;
    @memset(&t.mask, 0xff);
    if (slash) |s| {
        var m: [32]u8 = undefined;
        const k = hexInto(&m, text[s + 1 ..]) orelse return false;
        @memset(&t.mask, 0);
        @memcpy(t.mask[0..k], m[0..k]);
    }
    t.prefix_len = @intCast(p);
    return true;
}

/// The certificates of a DER chain (concatenated, no separators), as
/// their SHA-256.
fn pinChain(der: []const u8, pins: *[max_pins][32]u8) u8 {
    var n: u8 = 0;
    var i: usize = 0;
    while (i < der.len and n < max_pins) {
        const len = derLength(der[i..]) orelse break;
        std.crypto.hash.sha2.Sha256.hash(der[i..][0..len], &pins[n], .{});
        n += 1;
        i += len;
    }
    return n;
}

/// The whole length of the SEQUENCE at the start of `b` (a certificate).
fn derLength(b: []const u8) ?usize {
    if (b.len < 2 or b[0] != 0x30) return null;
    var total: usize = undefined;
    if (b[1] < 0x80) {
        total = 2 + @as(usize, b[1]);
    } else {
        const k = b[1] & 0x7f;
        if (k == 0 or k > 3 or b.len < 2 + k) return null;
        var len: usize = 0;
        for (b[2..][0..k]) |c| len = len << 8 | c;
        total = 2 + k + len;
    }
    return if (total <= b.len) total else null;
}

/// The first DNS upstream that is a plain IPv4 address (port 53 if one
/// is given): what UDP can reach through the server. Others (DoH, DoT,
/// IPv6) are left to the official client.
fn firstIp4(list: []const u8) ?[4]u8 {
    var i: usize = 0;
    while (i < list.len) {
        const len = varint(list, &i) catch return null;
        if (len > list.len - i) return null;
        var s = list[i..][0..@intCast(len)];
        i += s.len;
        if (std.mem.indexOfScalar(u8, s, ':')) |c| {
            if (!std.mem.eql(u8, s[c + 1 ..], "53")) continue;
            s = s[0..c];
        }
        const a = std.Io.net.Ip4Address.parse(s, 53) catch continue;
        return a.bytes;
    }
    return null;
}

// ---------------------------------------------------------------- the stream

pub const Error = h2.Error || error{
    /// 4xx: the server does not take the link's user and password. It says
    /// so with 407, or with 403, 404 or 405 when set up to look like an
    /// ordinary web server.
    TtAuthFailed,
    /// Another status (502): the server could not reach the destination.
    TtRefused,
};

/// The `user-agent` the official client sends: its platform, then the
/// application (which nobody here is told), or the pseudo-host's name.
pub fn userAgent(comptime what: []const u8) []const u8 {
    const platform = switch (builtin.os.tag) {
        .windows => "Windows",
        .macos => "Mac",
        .ios => "iOS",
        .linux => if (builtin.abi.isAndroid()) "Android" else "Linux",
        else => "Linux",
    };
    return platform ++ " " ++ what;
}

/// The head of a CONNECT to `to`; `auth` holds one of its values.
pub fn request(t: *const TrustTunnel, to: []const u8, agent: []const u8, auth: *[auth_max]u8) [4]h2.Field {
    return .{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = to },
        .{ .name = "user-agent", .value = agent },
        .{ .name = "proxy-authorization", .value = t.authorization(auth) },
    };
}

/// The authority of a CONNECT to `t`: "1.2.3.4:443", "[2001:db8::1]:443",
/// "example.com:443".
pub fn authority(buf: *[authority_max]u8, t: *const Target) []const u8 {
    return switch (t.kind) {
        .ip4 => std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}:{d}", .{ t.bytes[0], t.bytes[1], t.bytes[2], t.bytes[3], t.port }),
        .ip6 => std.fmt.bufPrint(buf, "{f}", .{std.Io.net.Ip6Address{ .bytes = t.bytes[0..16].*, .port = t.port }}),
        .domain => std.fmt.bufPrint(buf, "{s}:{d}", .{ t.addr(), t.port }),
    } catch unreachable;
}

pub const authority_max = 255 + 1 + 5 + 2;

/// One CONNECT stream on its own HTTP/2 connection. Threads as in h2.zig:
/// `reader()` on one, `writer()` and `closeWrite()` on another, `close()`
/// from either; keep reading while writing, credit comes through the reader.
pub const Conn = struct {
    h2: h2.Conn,
    body_in: Io.Reader,
    /// The response status, once `reader()` has seen it.
    status: u16 = 0,
    /// Why `reader()` failed: TtAuthFailed, TtRefused, or the h2 error.
    read_err: ?Error = null,

    /// `in` and `out` are the stream inside TLS; `in` needs a buffer of at
    /// least 9 bytes. Nothing is sent before `connect`.
    pub fn init(c: *Conn, io: Io, in: *Io.Reader, out: *Io.Writer, read_buffer: []u8, write_buffer: []u8) void {
        c.* = .{
            .h2 = undefined,
            .body_in = .{ .vtable = &.{ .stream = bodyStream }, .buffer = read_buffer, .seek = 0, .end = 0 },
        };
        c.h2.init(io, in, out, &.{}, write_buffer, .{});
    }

    /// Send the HTTP/2 preface and the CONNECT. It does not wait for the
    /// answer: data may follow at once, and the status shows on the first
    /// read.
    pub fn connect(c: *Conn, t: *const TrustTunnel, to: []const u8, agent: []const u8) Error!void {
        var ab: [auth_max]u8 = undefined;
        try c.h2.start(&request(t, to, agent, &ab));
    }

    pub fn reader(c: *Conn) *Io.Reader {
        return &c.body_in;
    }

    pub fn writer(c: *Conn) *Io.Writer {
        return c.h2.writer();
    }

    /// END_STREAM: the server closes its side of the TCP connection.
    pub fn closeWrite(c: *Conn) Io.Writer.Error!void {
        return c.h2.closeWrite();
    }

    /// Reset the stream and say GOAWAY, from any thread; closing the
    /// transport next wakes a reader blocked in it.
    pub fn close(c: *Conn) void {
        c.h2.close();
    }

    fn failRead(c: *Conn, e: Error) error{ReadFailed} {
        if (c.read_err == null) c.read_err = e;
        return error.ReadFailed;
    }

    fn bodyStream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const c: *Conn = @alignCast(@fieldParentPtr("body_in", r));
        if (c.read_err != null) return error.ReadFailed;
        if (c.status == 0) {
            c.status = c.h2.response() catch |e| return c.failRead(e);
            if (c.status >= 400 and c.status < 500) return c.failRead(error.TtAuthFailed);
            if (c.status != 200) return c.failRead(error.TtRefused);
        }
        return c.h2.reader().stream(w, limit) catch |e| switch (e) {
            error.ReadFailed => c.failRead(c.h2.read_err orelse error.ReadFailed),
            else => |err| err,
        };
    }
};

// ---------------------------------------------------------------- UDP (_udp2)

/// Datagrams to the server: length (of what follows), source and
/// destination (16-byte address, port), the application's name (empty
/// here), payload. From the server the same without the name.
const header_up = 4 + 16 + 2 + 16 + 2 + 1;
const header_down_rest = 16 + 2 + 16 + 2;

/// IPv4 as the protocol writes it: 12 zero bytes, then the address.
fn writeAddr(w: *Io.Writer, t: *const Target) Io.Writer.Error!void {
    switch (t.kind) {
        .ip4 => {
            try w.splatByteAll(0, 12);
            try w.writeAll(t.bytes[0..4]);
        },
        .ip6 => try w.writeAll(t.bytes[0..16]),
        .domain => unreachable,
    }
    try w.writeInt(u16, t.port, .big);
}

fn readAddr(b: *const [18]u8) Target {
    const a = b[0..16];
    const port = std.mem.readInt(u16, b[16..18], .big);
    const zeros: [12]u8 = @splat(0);
    // ::1 is the one IPv6 address that would read as IPv4
    if (std.mem.eql(u8, a[0..12], &zeros) and !std.mem.eql(u8, a[12..16], &.{ 0, 0, 0, 1 })) {
        var t: Target = .{ .kind = .ip4, .len = 4, .port = port };
        @memcpy(t.bytes[0..4], a[12..16]);
        return t;
    }
    var t: Target = .{ .kind = .ip6, .len = 16, .port = port };
    @memcpy(t.bytes[0..16], a);
    return t;
}

/// One datagram from `src_port` (of no address: the server only tells
/// flows apart by it) to `to`, which is an address, not a name.
pub fn writeDatagram(w: *Io.Writer, src_port: u16, to: *const Target, payload_: []const u8) Io.Writer.Error!void {
    try w.writeInt(u32, @intCast(header_up - 4 + payload_.len), .big);
    const from: Target = .{ .kind = .ip4, .len = 4, .bytes = @splat(0), .port = src_port };
    try writeAddr(w, &from);
    try writeAddr(w, to);
    try w.writeByte(0); // no application name
    try w.writeAll(payload_);
}

pub const Datagram = struct {
    from: Target,
    /// the port it was sent to: ours
    to_port: u16,
    payload: []u8,
};

/// The next datagram; its payload lands in `buf`. Null for one that does
/// not fit there (skipped).
pub fn readDatagram(r: *Io.Reader, buf: []u8) (Io.Reader.Error || error{BadPacket})!?Datagram {
    const len = try r.takeInt(u32, .big);
    if (len < header_down_rest) return error.BadPacket;
    const head = try r.takeArray(header_down_rest);
    const from = readAddr(head[0..18]);
    const to_port = std.mem.readInt(u16, head[34..36], .big);
    const n = len - header_down_rest;
    if (n > buf.len) {
        try r.discardAll(n);
        return null;
    }
    try r.readSliceAll(buf[0..n]);
    return .{ .from = from, .to_port = to_port, .payload = buf[0..n] };
}

/// Names that UDP went to, resolved through the server, as the protocol
/// carries addresses only. Shared by every session: an application that
/// opens a socket per exchange (QUIC, voice) asks once.
pub const Names = struct {
    mutex: Io.Mutex = .init,
    entries: [32]Entry = @splat(.{}),

    const Entry = struct {
        name: [255]u8 = undefined,
        len: u8 = 0,
        addr: [4]u8 = undefined,
        expires_ms: i64 = 0,
    };

    pub fn get(n: *Names, io: Io, name: []const u8, now_ms: i64) ?[4]u8 {
        n.mutex.lockUncancelable(io);
        defer n.mutex.unlock(io);
        for (&n.entries) |*e| {
            if (e.expires_ms > now_ms and std.mem.eql(u8, e.name[0..e.len], name)) return e.addr;
        }
        return null;
    }

    /// Keep an answer for its TTL (at least a minute), in place of the
    /// entry that expires first.
    pub fn put(n: *Names, io: Io, name: []const u8, addr: [4]u8, ttl_s: u32, now_ms: i64) void {
        if (name.len > 255) return;
        n.mutex.lockUncancelable(io);
        defer n.mutex.unlock(io);
        var slot = &n.entries[0];
        for (&n.entries) |*e| {
            if (std.mem.eql(u8, e.name[0..e.len], name)) {
                slot = e;
                break;
            }
            if (e.expires_ms < slot.expires_ms) slot = e;
        }
        @memcpy(slot.name[0..name.len], name);
        slot.len = @intCast(name.len);
        slot.addr = addr;
        slot.expires_ms = now_ms + @as(i64, @max(ttl_s, 60)) * 1000;
    }
};

pub var names: Names = .{};

// ---------------------------------------------------------------- tests

const testing = std.testing;

// the link this support was written for, with its secrets replaced
fn testLink(buf: []u8, fields: []const struct { u8, []const u8 }) []const u8 {
    var raw: [2048]u8 = undefined;
    var n: usize = 0;
    for (fields) |f| {
        raw[n] = f[0];
        if (f[1].len < 64) {
            raw[n + 1] = @intCast(f[1].len);
            n += 2;
        } else {
            raw[n + 1] = 0x40 | @as(u8, @intCast(f[1].len >> 8));
            raw[n + 2] = @truncate(f[1].len);
            n += 3;
        }
        @memcpy(raw[n..][0..f[1].len], f[1]);
        n += f[1].len;
    }
    @memcpy(buf[0..6], "tt://?");
    return buf[0 .. 6 + std.base64.url_safe_no_pad.Encoder.encode(buf[6..], raw[0..n]).len];
}

test "a link: its server, its name, what the connection needs" {
    // version 2, hostname, user, password, address, auth key, name, DNS
    const key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    var lb: [4096]u8 = undefined;
    const link = testLink(&lb, &.{
        .{ 0x00, &.{2} },
        .{ 0x01, "sync.example.click" },
        .{ 0x05, "macbook" },
        .{ 0x06, "secret-password" },
        .{ 0x02, "191.0.2.245:443" },
        .{ 0x0f, key },
        .{ 0x0c, "Frankfurt DE Pro (H2)" },
        .{ 0x0d, &[_]u8{7} ++ "1.1.1.1".* ++ [_]u8{7} ++ "8.8.8.8".* },
    });
    var sb: [link_max]u8 = undefined;
    const sum = linkSummary(link, &sb).?;
    try testing.expectEqualStrings("191.0.2.245", sum.host);
    try testing.expectEqual(443, sum.port);
    try testing.expectEqualStrings("Frankfurt DE Pro (H2)", sum.name);

    const t = try fromLink(link, sum.host, sum.port);
    try testing.expectEqualStrings("sync.example.click", t.tls.server_name.slice());
    try testing.expectEqual(null, t.verifyName());
    try testing.expectEqualStrings("macbook", t.user.slice());
    try testing.expectEqual(32, t.auth_key_len);
    try testing.expectEqual(0x11, t.auth_key[1]);
    try testing.expectEqualSlices(u8, &.{ 1, 1, 1, 1 }, &t.dns);
    var ab: [auth_max]u8 = undefined;
    // base64("macbook:secret-password")
    try testing.expectEqualStrings("Basic bWFjYm9vazpzZWNyZXQtcGFzc3dvcmQ=", t.authorization(&ab));

    // the auth key's random: a server holding the key accepts it for the SNI
    const r = t.clientRandom(testing.io).?;
    try testing.expectEqualSlices(u8, &authRandom(t.auth_key[0..32], "sync.example.click", r[0..16].*), &r);

    // the standard alphabet, padding and a name after it are taken too
    var std_buf: [4096]u8 = undefined;
    var k: usize = 0;
    for (link) |c| {
        std_buf[k] = switch (c) {
            '-' => '+',
            '_' => '/',
            else => c,
        };
        k += 1;
    }
    @memcpy(std_buf[k..][0..8], "==#Named");
    try testing.expectEqualStrings("macbook", (try fromLink(std_buf[0 .. k + 8], "h", 443)).user.slice());
}

test "the auth key's random matches the official client's vectors" {
    const v1 = authRandom(
        &.{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99 },
        "abcd",
        .{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 },
    );
    try testing.expectEqualSlices(u8, &.{ 0x95, 0x91, 0x80, 0x72, 0x66, 0xc9, 0x01, 0xdf, 0xe8, 0xc7, 0x3c, 0x30, 0x40, 0xb1, 0xbd, 0x82 }, v1[16..]);
    const v2 = authRandom(
        &.{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff },
        "word.tips",
        .{ 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00 },
    );
    try testing.expectEqualSlices(u8, &.{ 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00 }, v2[0..16]);
    try testing.expectEqualSlices(u8, &.{ 0x1f, 0xdc, 0x0a, 0xe9, 0x7c, 0xd3, 0x6d, 0x55, 0x7d, 0xd4, 0x26, 0xc3, 0x45, 0x66, 0xe2, 0x34 }, v2[16..]);
}

test "custom SNI, prefix, certificates, and links that cannot be carried" {
    var lb: [4096]u8 = undefined;
    // the certificate is checked for the hostname, sent with the custom SNI
    const sni = try fromLink(testLink(&lb, &.{
        .{ 0x01, "vpn.example.com" }, .{ 0x02, "[2001:db8::1]:8443" }, .{ 0x03, "cdn.example.org" },
        .{ 0x05, "u" },               .{ 0x06, "p" },                  .{ 0x0b, "a0b0/f0f0" },
    }), "2001:db8::1", 8443);
    try testing.expectEqualStrings("cdn.example.org", sni.tls.server_name.slice());
    try testing.expectEqualStrings("vpn.example.com", sni.verifyName().?);
    var sb: [link_max]u8 = undefined;
    const sum = linkSummary(testLink(&lb, &.{ .{ 0x02, "|relay.example:443" }, .{ 0x02, "[2001:db8::1]:8443" } }), &sb).?;
    try testing.expectEqualStrings("2001:db8::1", sum.host);
    try testing.expectEqual(8443, sum.port);
    // the prefix under its mask, the rest random
    for (0..8) |_| {
        const r = sni.clientRandom(testing.io).?;
        try testing.expectEqual(0xa0, r[0] & 0xf0);
        try testing.expectEqual(0xb0, r[1] & 0xf0);
    }

    // a DER chain of two certificates: two pins
    const own = @embedFile("testdata/own.der");
    const chain = own ++ own;
    const pinned = try fromLink(testLink(&lb, &.{ .{ 0x01, "own.example" }, .{ 0x05, "u" }, .{ 0x06, "p" }, .{ 0x08, chain } }), "h", 443);
    try testing.expectEqual(2, pinned.pin_count);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(own, &digest, .{});
    try testing.expectEqualSlices(u8, &digest, &pinned.pinned()[0]);

    // no password, a newer version, a subscription alone, not base64
    try testing.expectError(error.BadPassword, fromLink(testLink(&lb, &.{ .{ 0x01, "h" }, .{ 0x05, "u" } }), "h", 443));
    try testing.expectError(error.BadLink, fromLink(testLink(&lb, &.{ .{ 0x00, &.{3} }, .{ 0x01, "h" }, .{ 0x05, "u" }, .{ 0x06, "p" } }), "h", 443));
    try testing.expectError(error.BadLink, fromLink(testLink(&lb, &.{ .{ 0x00, &.{2} }, .{ 0x0e, "https://sub.example/s" } }), "h", 443));
    try testing.expect(linkSummary(testLink(&lb, &.{ .{ 0x00, &.{2} }, .{ 0x0e, "https://sub.example/s" } }), &sb) == null);
    try testing.expectError(error.BadLink, fromLink("tt://?not*base64", "h", 443));
    try testing.expectError(error.BadLink, fromLink("tt://?AQ", "h", 443));
    try testing.expectError(error.NotTrustTunnel, fromLink("trojan://p@h:443", "h", 443));
}

test "CONNECT authorities and UDP datagrams both ways" {
    var buf: [authority_max]u8 = undefined;
    try testing.expectEqualStrings("1.2.3.4:443", authority(&buf, &Target.fromEndpoint(.{ .addr = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 2, 3, 4 }, .port = 443 })));
    try testing.expectEqualStrings("example.com:80", authority(&buf, &Target.fromDomain("example.com", 80)));
    var v6: Target = .{ .kind = .ip6, .len = 16, .port = 53 };
    v6.bytes[0..16].* = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    try testing.expectEqualStrings("[2001:db8::1]:53", authority(&buf, &v6));

    var out: [256]u8 = undefined;
    var w: Io.Writer = .fixed(&out);
    var to: Target = .{ .kind = .ip4, .len = 4, .port = 53 };
    to.bytes[0..4].* = .{ 8, 8, 4, 4 };
    try writeDatagram(&w, 40000, &to, "hi");
    const sent = w.buffered();
    try testing.expectEqual(4 + 37 + 2, sent.len);
    try testing.expectEqual(39, std.mem.readInt(u32, sent[0..4], .big));
    try testing.expectEqualSlices(u8, &(@as([16]u8, @splat(0))), sent[4..20]);
    try testing.expectEqual(40000, std.mem.readInt(u16, sent[20..22], .big));
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 4, 4, 0, 53, 0, 'h', 'i' }, sent[22..]);

    // the answer: the peer as source, our port as destination, no name
    var in: [256]u8 = undefined;
    var iw: Io.Writer = .fixed(&in);
    try iw.writeInt(u32, 36 + 3, .big);
    try writeAddr(&iw, &to);
    const back: Target = .{ .kind = .ip4, .len = 4, .bytes = @splat(0), .port = 40000 };
    try writeAddr(&iw, &back);
    try iw.writeAll("yes");
    // and one too long for the buffer, skipped
    try iw.writeInt(u32, 36 + 9, .big);
    try writeAddr(&iw, &to);
    try writeAddr(&iw, &back);
    try iw.writeAll("too long!");
    try iw.writeInt(u32, 36 + 1, .big);
    try writeAddr(&iw, &v6);
    try writeAddr(&iw, &back);
    try iw.writeAll("6");
    var r: Io.Reader = .fixed(iw.buffered());
    var pb: [4]u8 = undefined;
    const d = (try readDatagram(&r, &pb)).?;
    try testing.expectEqualStrings("yes", d.payload);
    try testing.expectEqual(40000, d.to_port);
    try testing.expectEqualSlices(u8, &.{ 8, 8, 4, 4 }, d.from.addr());
    try testing.expectEqual(53, d.from.port);
    try testing.expectEqual(null, try readDatagram(&r, &pb));
    const d6 = (try readDatagram(&r, &pb)).?;
    try testing.expect(d6.from.kind == .ip6);
    try testing.expectEqualStrings("6", d6.payload);
    try testing.expectError(error.EndOfStream, readDatagram(&r, &pb));
}

// ------------------------------------------------ a scripted HTTP/2 server

const hpack = @import("hpack.zig");

fn frame(w: *Io.Writer, t: u8, flags: u8, stream: u32, payload_: []const u8) !void {
    var h: [9]u8 = undefined;
    std.mem.writeInt(u24, h[0..3], @intCast(payload_.len), .big);
    h[3] = t;
    h[4] = flags;
    std.mem.writeInt(u32, h[5..9], stream, .big);
    try w.writeAll(&h);
    try w.writeAll(payload_);
}

/// SETTINGS, the ack of ours, then a response head of `status` (and its
/// end, unless it is 200).
fn script(buf: []u8, status: []const u8) ![]const u8 {
    var w: Io.Writer = .fixed(buf);
    try frame(&w, 0x4, 0, 0, &.{ 0, 4, 0, 2, 0, 0 }); // INITIAL_WINDOW_SIZE 128 KiB
    try frame(&w, 0x4, 0x1, 0, "");
    var hb: [64]u8 = undefined;
    var hw: Io.Writer = .fixed(&hb);
    try hpack.writeField(&hw, .{ .name = ":status", .value = status });
    const ok = std.mem.eql(u8, status, "200");
    try frame(&w, 0x1, 0x4 | @as(u8, if (ok) 0 else 0x1), 1, hw.buffered());
    return w.buffered();
}

const Scripted = struct {
    in: Io.Reader,
    out: Io.Writer,
    c: Conn,
    rbuf: [64]u8 = undefined,
    wbuf: [64]u8 = undefined,
    sbuf: [256]u8 = undefined,

    fn open(s: *Scripted, server: []const u8, out: []u8, t: *const TrustTunnel, to: []const u8) !void {
        s.in = .fixed(server);
        s.out = .fixed(out);
        s.c.init(testing.io, &s.in, &s.out, &s.rbuf, &s.wbuf);
        try s.c.connect(t, to, "Mac unknown");
    }
};

test "CONNECT over a scripted server: the request, then bytes both ways" {
    var lb: [512]u8 = undefined;
    const t = try fromLink(testLink(&lb, &.{ .{ 0x01, "vpn.example.com" }, .{ 0x05, "user" }, .{ 0x06, "pass" } }), "h", 443);
    var pre: [256]u8 = undefined;
    var sb: [512]u8 = undefined;
    var sw: Io.Writer = .fixed(&sb);
    try sw.writeAll(try script(&pre, "200"));
    try frame(&sw, 0x0, 0, 1, "HTTP/1.1 200 OK\r\n\r\nhi");
    try frame(&sw, 0x0, 0x1, 1, "");
    var out: [1024]u8 = undefined;
    var s: Scripted = undefined;
    try s.open(sw.buffered(), &out, &t, "example.com:80");
    try s.c.writer().writeAll("GET / HTTP/1.1\r\n\r\n");
    try s.c.writer().flush();
    try s.c.closeWrite();
    var got: [64]u8 = undefined;
    var gw: Io.Writer = .fixed(&got);
    _ = try s.c.reader().streamRemaining(&gw);
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\n\r\nhi", gw.buffered());
    try testing.expectEqual(200, s.c.status);

    // preface, SETTINGS, WINDOW_UPDATE, the CONNECT, the body, its end
    const sent = s.out.buffered();
    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    try testing.expectStringStartsWith(sent, preface);
    var rest = sent[preface.len..];
    var head: ?[]const u8 = null;
    var body: [64]u8 = undefined;
    var body_len: usize = 0;
    var ended = false;
    while (rest.len >= 9) {
        const len = std.mem.readInt(u24, rest[0..3], .big);
        const p = rest[9..][0..len];
        switch (rest[3]) {
            0x1 => head = p,
            0x0 => {
                @memcpy(body[body_len..][0..p.len], p);
                body_len += p.len;
                if (rest[4] & 0x1 != 0) ended = true;
            },
            else => {},
        }
        rest = rest[9 + len ..];
    }
    try testing.expect(ended);
    try testing.expectEqualStrings("GET / HTTP/1.1\r\n\r\n", body[0..body_len]);
    var fb: [1024]u8 = undefined;
    var fields: [8]h2.Field = undefined;
    var list: hpack.List = .init(&fb, &fields);
    var dec: hpack.Decoder(4096) = .{};
    var hr: Io.Reader = .fixed(head.?);
    try dec.decode(&hr, &list);
    const want = [_][2][]const u8{
        .{ ":method", "CONNECT" },
        .{ ":authority", "example.com:80" },
        .{ "user-agent", "Mac unknown" },
        // base64("user:pass")
        .{ "proxy-authorization", "Basic dXNlcjpwYXNz" },
    };
    try testing.expectEqual(want.len, list.slice().len);
    for (want, list.slice()) |w, f| {
        try testing.expectEqualStrings(w[0], f.name);
        try testing.expectEqualStrings(w[1], f.value);
    }
}

test "a refusal by the server, a destination it cannot reach" {
    var lb: [512]u8 = undefined;
    const t = try fromLink(testLink(&lb, &.{ .{ 0x01, "vpn.example.com" }, .{ 0x05, "user" }, .{ 0x06, "pass" } }), "h", 443);
    // 407, or what a server set up to look like a web site answers instead
    for ([_][]const u8{ "407", "404", "403", "502" }) |status| {
        var pre: [256]u8 = undefined;
        var out: [1024]u8 = undefined;
        var s: Scripted = undefined;
        try s.open(try script(&pre, status), &out, &t, "example.com:443");
        var b: [8]u8 = undefined;
        try testing.expectError(error.ReadFailed, s.c.reader().readSliceShort(&b));
        try testing.expectEqual(if (status[0] == '4') error.TtAuthFailed else error.TtRefused, s.c.read_err.?);
        try testing.expectEqual(try std.fmt.parseInt(u16, status, 10), s.c.status);
    }
}

test "names resolved for UDP are kept, the oldest make room" {
    var n: Names = .{};
    const io = testing.io;
    try testing.expectEqual(null, n.get(io, "a.example", 0));
    n.put(io, "a.example", .{ 1, 2, 3, 4 }, 10, 0);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, &n.get(io, "a.example", 59_000).?);
    try testing.expectEqual(null, n.get(io, "a.example", 60_000));
    var name: [16]u8 = undefined;
    for (0..40) |i| n.put(io, try std.fmt.bufPrint(&name, "n{d}.example", .{i}), .{ 9, 9, 9, @intCast(i) }, 600, @intCast(i));
    try testing.expectEqual(39, n.get(io, "n39.example", 100).?[3]);
    try testing.expectEqual(null, n.get(io, "n0.example", 100));
}
